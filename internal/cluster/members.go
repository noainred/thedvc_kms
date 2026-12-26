package cluster

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/identity"
	"github.com/noainred/thedvc_kms/internal/listen"
	"github.com/noainred/thedvc_kms/internal/storage"
	"github.com/noainred/thedvc_kms/internal/stream"
)

const (
	codeTTL   = time.Hour // assumed values
	maxVoters = 5
	near      = 200 // entries a member may be behind and still count as up to date
	slow      = 10 * time.Second

	// wrongTold is how many wrong codes are recorded. There is no limit to
	// them: a code cannot be guessed, and with a limit anybody who reaches
	// the port could keep key nodes from joining.
	wrongTold = 5

	// A member has this many records made at once, and then one each second.
	// Whoever took it over must not be able to fill the disks of all.
	recordsAtOnce = 200
	maxRecord     = 16 << 10
)

// Status is what a member says when another one asks.
type Status struct {
	Name string `json:"name"`
	Local
	Applied uint64 `json:"applied"` // the last entry of the replicated log it took
	Halted  string `json:"halted,omitempty"`
}

// sight is what the leader knows of another member.
type sight struct {
	status Status
	seen   time.Time // it answered
	full   bool      // it had all there was when it was last looked at
	goal   uint64    // an entry it has to reach
	goalAt time.Time // and since when
	wrong  string    // the kind of Event people were told of
	since  time.Time
}

// Seen is a member as the leader sees it.
type Seen struct {
	Member
	Leader  bool       `json:"leader,omitempty"`
	Status  *Status    `json:"status,omitempty"`
	At      *time.Time `json:"at,omitempty"` // of Status
	Trouble string     `json:"trouble,omitempty"`
	Reason  string     `json:"reason,omitempty"`
}

// View is the cluster.
type View struct {
	Name    string `json:"name"`             // who says this
	Leader  string `json:"leader,omitempty"` // empty: nobody leads
	Term    uint64 `json:"term,omitempty"`
	Halted  string `json:"halted,omitempty"`  // why the member that says this cannot follow
	Removed bool   `json:"removed,omitempty"` // it is not a member any more
	Full    bool   `json:"full"`              // it is what the leader says
	Members []Seen `json:"members"`
	// Refused names members that can be reached and do not let this one in,
	// although it is one as far as it knows: it was taken out while it was
	// off. Only looked at while nobody leads.
	Refused []string `json:"refused,omitempty"`
	// Anew names members at whose address somebody has another key now.
	Anew []string `json:"anew,omitempty"`
	// Invited is until when a code is good that lets a key node in.
	Invited *time.Time `json:"invited,omitempty"`
}

// Alone reports whether the member that says this has nobody beside it who
// has the same keys: it leads, or it is the only one there is.
func (v View) Alone() bool {
	return v.Leader == v.Name || !v.Removed && len(v.Members) == 1
}

// invitation is a code that lets one key node in.
type invitation struct {
	secret  [16]byte
	standby bool
	until   time.Time
	wrong   int
}

func (n *Node) status() Status {
	n.f.mu.Lock()
	s := Status{Name: n.cfg.Name, Applied: n.f.place}
	n.f.mu.Unlock()
	s.Applied = max(s.Applied, n.raft.AppliedIndex())
	s.Local = n.cfg.Local()
	if err := n.Halted(); err != nil {
		s.Halted = err.Error()
	}
	return s
}

// code returns the invitation that is good now. Sealing a key node ends it:
// whoever does that wants nothing more to come of what was going on.
func (n *Node) code() *invitation {
	n.mu.Lock()
	none := n.invited == nil
	n.mu.Unlock()
	if none {
		return nil
	}
	l := n.cfg.Local()
	n.mu.Lock()
	defer n.mu.Unlock()
	if in := n.invited; in != nil && (n.term == 0 || l.Sealed && l.Initialized || !time.Now().Before(in.until)) {
		n.invited = nil
	}
	return n.invited
}

// awaits reports whether a key node that is not a member may come in now.
func (n *Node) awaits() bool { return n.code() != nil }

// Invite returns a code that lets one key node in, until the time that is
// returned with it. An earlier one is void.
func (n *Node) Invite(standby bool) (identity.JoinCode, time.Time, error) {
	pin, err := hex.DecodeString(n.own.Pin)
	if err != nil {
		return identity.JoinCode{}, time.Time{}, err
	}
	in := &invitation{standby: standby, until: time.Now().Add(codeTTL).UTC()}
	if _, err := rand.Read(in.secret[:]); err != nil {
		return identity.JoinCode{}, time.Time{}, err
	}
	l := n.cfg.Local()
	sealed := l.Initialized && l.Sealed
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.term == 0 {
		return identity.JoinCode{}, time.Time{}, ErrNotLeader
	}
	if sealed {
		return identity.JoinCode{}, time.Time{}, invalid("this key node is sealed")
	}
	n.invited = in
	c := identity.JoinCode{Secret: in.secret}
	copy(c.Key[:], pin)
	return c, in.until, nil
}

type joinRequest struct {
	Secret  string `json:"secret"`
	Member  Member `json:"member"`
	Version string `json:"version"`
}

// Join makes a key node a member of the cluster whose leader made the code.
// Its own store and audit log are replaced by those of the cluster as soon
// as it runs. gives, if not nil, is the record of giving up what is here: it
// may then be in a cluster already, one it was taken out of or one it leaves
// without a word. Until the leader has taken it in nothing changes here. A
// leader refuses one that is a member still.
func Join(ctx context.Context, cfg Config, leader string, code identity.JoinCode, gives *audit.Event) (Member, error) {
	if err := errors.Join(cfg.defaults(), CheckAddress(leader)); err != nil {
		return Member{}, err
	}
	in, err := In(cfg.Dir)
	if err != nil || in && gives == nil {
		return Member{}, errors.Join(err, invalid("this key node is in a cluster already"))
	}
	// What waits to be recorded here waits for the new leader.
	var notes []audit.Event
	var owed []owing
	if in {
		log, err := openLog(filepath.Join(cfg.Dir, fileLog))
		if err == nil {
			notes, owed, err = log.waiting()
			log.Close()
		}
		if err != nil {
			// A damaged file is a reason to join again, and not one against it.
			cfg.Logf("cluster: what waited to be recorded here is lost: %v", err)
		}
	}
	// A key of its own each time: if somebody has a copy of what this key
	// node was before, that is no member with it.
	own, err := newOwn(cfg.Dir, cfg.Name)
	if err != nil {
		return Member{}, err
	}
	joined := false
	defer func() {
		// If what this one begins with is in its place already, the key is
		// what it needs, whatever went wrong after that.
		if !joined && !begunWith(cfg.Dir, own.Pin) {
			discard(filepath.Join(cfg.Dir, fileOwn+".new"))
		}
	}()
	pin := stream.PinText(code.Key)
	// The leader looks whether it can reach this key node before it takes
	// it in.
	ln := cfg.ln
	if ln == nil {
		if ln, err = net.Listen("tcp", cfg.Listen); err != nil {
			return Member{}, fmt.Errorf("cluster: %w", err)
		}
		defer ln.Close()
	}
	seen, stop := context.WithCancel(ctx)
	defer stop()
	go greet(seen, ln, own, pin)
	conn, err := (&peers{own: own}).dial(ctx, leader, pin, protoAsk)
	if err != nil {
		return Member{}, fmt.Errorf("%w: %v", errUnsent, err)
	}
	defer conn.Close()
	var a struct {
		Members roll   `json:"members"`
		Own     Member `json:"own"`
	}
	ask := joinRequest{Secret: hex.EncodeToString(code.Secret[:]), Member: Member{Name: cfg.Name, Address: cfg.Address, Pin: own.Pin}, Version: cfg.Local().Version}
	if err := exchange(ctx, conn, leader, http.MethodPost, "/v1/join", ask, &a); err != nil {
		return Member{}, fmt.Errorf("cluster: the leader did not take this key node in: %w", err)
	}
	if _, ok := byPin(a.Members.Members, own.Pin); !ok || a.Own.Pin != own.Pin {
		return Member{}, errors.New("cluster: the leader's answer does not name this key node")
	}
	if err := create(cfg.Dir, gives != nil, func(tx *bolt.Tx) error {
		err := errors.Join(tx.Bucket(bucketMeta).Put(keyOwn, []byte(own.Pin)), writeMeta(tx, keyMembers, a.Members))
		if gives != nil {
			// In the log of the cluster too, as soon as this one follows.
			err = errors.Join(err, writeMeta(tx, keyNotes, append(notes, *gives)))
			if len(owed) > 0 {
				err = errors.Join(err, writeMeta(tx, keyOwed, owed))
			}
		}
		return err
	}); err != nil {
		return Member{}, err
	}
	joined = true
	return a.Own, takeNew(cfg.Dir)
}

// begunWith reports whether the replicated log that is in its place belongs
// to the key.
func begunWith(dir, pin string) bool {
	if in, err := In(dir); err != nil || !in {
		return err != nil // rather too many keys than one too few
	}
	l, err := openLog(filepath.Join(dir, fileLog))
	if err != nil {
		return true
	}
	defer l.Close()
	var own string
	err = l.view(func(tx *bolt.Tx) error { own = string(tx.Bucket(bucketMeta).Get(keyOwn)); return nil })
	return err != nil || own == pin
}

// greet shows the leader that this key node can be reached.
func greet(ctx context.Context, ln net.Listener, own Own, pin string) {
	if l, ok := ln.(*net.TCPListener); ok {
		defer context.AfterFunc(ctx, func() { l.SetDeadline(time.Now()) })()
		defer l.SetDeadline(time.Time{})
	}
	c := stream.TLS(own.Cert, func(got [32]byte) error {
		if stream.PinText(got) != pin {
			return stream.ErrPeer
		}
		return nil
	})
	c.NextProtos = []string{protoAsk}
	// Others may come too, and say nothing.
	door := (&listen.Door{Total: conns, PerAddr: connsPer, Logf: func(string, ...any) {}}).Wrap(ln)
	var all sync.WaitGroup
	defer all.Wait()
	for ctx.Err() == nil {
		raw, err := door.Accept()
		if err != nil {
			return
		}
		all.Go(func() {
			defer raw.Close()
			raw.SetDeadline(time.Now().Add(shake))
			tls.Server(raw, c).HandshakeContext(ctx)
		})
	}
}

// admit takes in the key node that came with a code.
func (n *Node) admit(ctx context.Context, pin, from string, in joinRequest) (a any, err error) {
	inv := n.code()
	if !n.IsLeader() {
		return nil, ErrNotLeader
	}
	if inv == nil {
		return nil, invalid("there is no code that is good now")
	}
	secret, _ := hex.DecodeString(in.Secret)
	if subtle.ConstantTimeCompare(secret, inv.secret[:]) != 1 {
		n.mu.Lock()
		inv.wrong++
		wrong := inv.wrong
		n.mu.Unlock()
		if wrong <= wrongTold {
			n.cfg.Audit.Append(audit.Event{Actor: "system", Source: from, Action: "cluster.join.refused", Target: n.cfg.Name, Outcome: audit.OutcomeDenied,
				Detail: map[string]string{"error": "wrong code", "time": strconv.Itoa(wrong)}})
		}
		return nil, invalid("the code is not the one that was made here")
	}
	m := Member{Name: in.Member.Name, Address: in.Member.Address, Pin: pin, Standby: inv.standby}
	if err := m.check(); err != nil {
		return nil, invalid("%v", err)
	}
	list, err := n.log.roll()
	if err != nil {
		return nil, err
	}
	for _, o := range list.Members {
		if o.Name == m.Name || o.Address == m.Address || o.Pin == m.Pin {
			return nil, invalid("%s at %s is a member already; if it is to be replaced, take it out first", o.Name, o.Address)
		}
	}
	if conn, err := n.peers.dial(ctx, m.Address, m.Pin, protoAsk); err != nil {
		return nil, invalid("the leader cannot reach the key node at %s: %v", m.Address, err)
	} else {
		conn.Close()
	}
	// It is good once. Whoever else came with it in the meantime is late.
	n.code()
	n.mu.Lock()
	if n.invited != inv {
		n.mu.Unlock()
		return nil, invalid("the code was used already, or is not good any more")
	}
	n.invited = nil
	n.mu.Unlock()
	detail := map[string]string{"address": m.Address, "key": m.Pin, "kind": kind(m), "version": in.Version}
	if _, err := n.cfg.Audit.Append(audit.Event{Actor: "system", Action: "cluster.join", Target: m.Name, Outcome: audit.OutcomeOK, Detail: detail}); err != nil {
		return nil, err
	}
	added := n.raft.AddNonvoter(m.id(), m.target(), 0, slow)
	if err := undecided(added.Error()); err != nil {
		// If the lead was lost over it, the next leader may still take it in
		// and will tell people. This one will not get to know that it did.
		n.cfg.Audit.Append(audit.Event{Actor: "system", Action: storage.Undone("cluster.join", err), Target: m.Name, Outcome: audit.OutcomeError, Detail: map[string]string{"error": err.Error(), "key": m.Pin}})
		return nil, fmt.Errorf("cluster: taking it in: %w", err)
	}
	// The list as it was decided. The last one in the log may be of a
	// change that never comes about.
	if list, err = n.log.rollAt(added.Index()); err != nil {
		return nil, err
	}
	n.cfg.Logf("cluster: %s at %s came in", m.Name, m.Address)
	return map[string]any{"members": list, "own": m}, nil
}

func kind(m Member) string {
	if m.Standby {
		return "standby"
	}
	return "member"
}

// CanRemove says what speaks against taking a member out, if anything
// does.
func (n *Node) CanRemove(name string) error {
	if !n.IsLeader() {
		return ErrNotLeader
	}
	if name == n.cfg.Name {
		return invalid("this key node leads; hand the lead over first and take it out there")
	}
	list, err := n.log.roll()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(list.Members, func(m Member) bool { return m.Name == name })
	if i < 0 {
		return invalid("there is no member %q", name)
	}
	if list.Members[i].Voter {
		// Without a majority of those that remain nothing can be done any
		// more, this included.
		here, all := 1, 0
		n.mu.Lock()
		for _, m := range list.Members {
			if !m.Voter || m.Name == name {
				continue
			}
			all++
			if s := n.view[m.Pin]; s != nil && time.Since(s.seen) < 5*n.pace.look && s.status.Halted == "" {
				here++
			}
		}
		n.mu.Unlock()
		if here <= all/2 {
			return invalid("of the %d members that would remain only %d can be reached; the cluster would stop", all, here)
		}
	}
	return nil
}

// Remove takes a member out. Whatever it holds stays there. If the lead is
// lost over it, the error is ErrUnsettled and the next leader may still do
// it.
func (n *Node) Remove(name string) error {
	if err := n.CanRemove(name); err != nil {
		return err
	}
	list, err := n.log.roll()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(list.Members, func(m Member) bool { return m.Name == name })
	if i < 0 {
		return invalid("there is no member %q", name)
	}
	m := list.Members[i]
	if err := undecided(n.raft.RemoveServer(m.id(), 0, slow).Error()); err != nil {
		return fmt.Errorf("cluster: taking %s out: %w", name, err)
	}
	n.mu.Lock()
	delete(n.view, m.Pin)
	n.mu.Unlock()
	n.cfg.Logf("cluster: %s was taken out", name)
	return nil
}

// HandOver gives the lead to another member, or to the one that is named.
func (n *Node) HandOver(to string) (string, error) {
	if !n.IsLeader() {
		return "", ErrNotLeader
	}
	open := !n.cfg.Local().Sealed
	list, err := n.log.roll()
	if err != nil {
		return "", err
	}
	n.mu.Lock()
	target, found := Member{}, false
	for _, m := range list.Members {
		if m.Name == n.cfg.Name || to != "" && m.Name != to || !n.fit(m) {
			continue
		}
		if open && n.view[m.Pin].status.Sealed {
			continue
		}
		target, found = m, true
		break
	}
	n.mu.Unlock()
	if !found {
		if to == "" {
			return "", invalid("there is no other member that could take over: it has to vote, to be up to date and, as this one is, unsealed")
		}
		return "", invalid("%s cannot take over: it has to be a member that votes, up to date and, as this one is, unsealed", to)
	}
	if err := n.raft.LeadershipTransferToServer(target.id(), target.target()).Error(); err != nil {
		return "", fmt.Errorf("cluster: handing the lead over: %w", err)
	}
	return target.Name, nil
}

// fit reports whether a member could lead. The caller holds mu.
func (n *Node) fit(m Member) bool {
	s := n.view[m.Pin]
	return m.Voter && s != nil && time.Since(s.seen) < 3*n.pace.look && s.status.Halted == "" && s.status.Applied+near >= n.raft.AppliedIndex()
}

// look is what the leader does about the others, until ctx is done.
func (n *Node) look(ctx context.Context) {
	t := time.NewTicker(n.pace.look)
	defer t.Stop()
	began := time.Now()
	for told := uint64(0); ; {
		list, err := n.log.roll()
		if err != nil {
			n.cfg.Logf("%v", err)
		}
		if list.Index != told && n.raft.CommitIndex() >= list.Index {
			told = list.Index
			n.cfg.Members(list.Members)
		}
		n.code() // forgets one that is over
		var all sync.WaitGroup
		for _, m := range list.Members {
			if m.Name == n.cfg.Name {
				continue
			}
			all.Go(func() {
				ask, stop := context.WithTimeout(ctx, n.pace.look)
				defer stop()
				var s Status
				err := n.peers.ask(ask, m, http.MethodGet, "/v1/status", nil, &s)
				if ctx.Err() != nil {
					return
				}
				if e := n.judge(m, s, err, began); e != nil {
					n.cfg.Logf("cluster: %s: %s %s", e.Node, e.What, e.Reason)
					n.cfg.Tell(*e)
				}
			})
		}
		all.Wait()
		if ctx.Err() != nil {
			return
		}
		n.enlist(ctx, list.Members)
		n.yield(list.Members)
		select {
		case <-t.C:
		case <-ctx.Done():
			return
		}
	}
}

// judge takes a member's answer, or that there was none, and returns what
// people are to hear.
func (n *Node) judge(m Member, s Status, err error, began time.Time) *Event {
	now, mine := time.Now(), n.raft.AppliedIndex()
	n.mu.Lock()
	defer n.mu.Unlock()
	v := n.view[m.Pin]
	if v == nil {
		v = &sight{seen: began, goal: mine, goalAt: now}
		n.view[m.Pin] = v
	}
	wrong, reason, since := "", "", time.Time{}
	if err == nil {
		v.seen, v.status, v.full = now, s, s.Applied >= v.goal
		if v.full {
			v.goal, v.goalAt = mine, now
		}
		switch {
		case s.Halted != "":
			wrong, reason, since = EventHalted, s.Halted, now
		case now.Sub(v.goalAt) >= n.pace.away:
			wrong, since = EventBehind, v.goalAt
		}
	} else if v.goalAt, v.full = now, false; now.Sub(v.seen) >= n.pace.away {
		wrong, reason, since = EventAway, "", v.seen
	} else if v.wrong != "" {
		return nil // it may be on its way to being well, or not
	}
	if wrong == v.wrong {
		return nil
	}
	e := &Event{What: wrong, Node: m.Name, Reason: reason, At: now.UTC(), Since: since.UTC()}
	if wrong == "" {
		e.What, e.Since = EventBack, v.since.UTC()
	} else {
		v.since = since
	}
	v.wrong = wrong
	return e
}

// enlist gives members a vote once they are up to date. The number of those
// that vote stays odd: with two, either of them stops the cluster, and that
// is worse than one.
func (n *Node) enlist(ctx context.Context, list []Member) {
	voters := 0
	var ready []Member
	n.mu.Lock()
	for _, m := range list {
		if m.Voter {
			voters++
			continue
		}
		s := n.view[m.Pin]
		if !m.Standby && s != nil && time.Since(s.seen) < 2*n.pace.look && s.status.Halted == "" && s.status.Initialized && s.full {
			ready = append(ready, m)
		}
	}
	n.mu.Unlock()
	take := 1 + voters%2 // one makes an even number odd, two keep an odd one so
	if len(ready) < take || voters+take > maxVoters {
		return
	}
	for i, m := range ready[:take] {
		if _, err := n.cfg.Audit.Append(audit.Event{Actor: "system", Action: "cluster.member.vote", Target: m.Name, Outcome: audit.OutcomeOK}); err != nil {
			n.cfg.Logf("cluster: %v", err)
			return
		}
		f := n.raft.AddVoter(m.id(), m.target(), 0, slow)
		if err := f.Error(); err != nil {
			n.cfg.Logf("cluster: giving %s a vote: %v", m.Name, err)
			return
		}
		n.cfg.Logf("cluster: %s is up to date and has a vote from now on", m.Name)
		// The next one has to know that before its own vote counts. If the
		// leader were gone in between, it would not vote for a member that
		// has no vote as far as it knows, and nobody could lead.
		for _, next := range ready[i+1 : take] {
			if !n.reaches(ctx, next, f.Index()) {
				return // the next look goes on from here
			}
		}
	}
}

// reaches waits until a member has an entry.
func (n *Node) reaches(ctx context.Context, m Member, index uint64) bool {
	ctx, stop := context.WithTimeout(ctx, slow)
	defer stop()
	for ; ctx.Err() == nil; pause(ctx, n.pace.look/20) {
		var s Status
		if n.peers.ask(ctx, m, http.MethodGet, "/v1/status", nil, &s) == nil && s.Applied >= index {
			return true
		}
	}
	return false
}

func pause(ctx context.Context, d time.Duration) {
	select {
	case <-time.After(d):
	case <-ctx.Done():
	}
}

// yield gives the lead to a member that is unsealed if this one is sealed:
// it could do nothing.
func (n *Node) yield(list []Member) {
	if l := n.cfg.Local(); !l.Initialized || !l.Sealed {
		return
	}
	n.mu.Lock()
	i := slices.IndexFunc(list, func(m Member) bool { return n.fit(m) && !n.view[m.Pin].status.Sealed })
	n.mu.Unlock()
	if i < 0 {
		return
	}
	n.cfg.Logf("cluster: this key node is sealed and %s is not; it is to lead", list[i].Name)
	if err := n.raft.LeadershipTransferToServer(list[i].id(), list[i].target()).Error(); err != nil {
		n.cfg.Logf("cluster: %v", err)
	}
}

// View returns the cluster as the leader sees it, or without a leader as
// this member does.
func (n *Node) View(ctx context.Context) View {
	if n.IsLeader() {
		return n.view1(n.glance(ctx))
	}
	if to, ok := n.Leader(); ok && to.Name != n.cfg.Name && n.Halted() == nil {
		var v View
		ctx, stop := context.WithTimeout(ctx, n.pace.look)
		defer stop()
		if err := n.peers.ask(ctx, to, http.MethodGet, "/v1/view", nil, &v); err == nil {
			v.Name = n.cfg.Name
			return v
		}
	}
	list := n.peers.list()
	v := View{Name: n.cfg.Name}
	if to, ok := n.Leader(); ok {
		v.Leader = to.Name
	}
	if err := n.Halted(); err != nil {
		v.Halted = err.Error()
	}
	_, in := byPin(list.Members, n.own.Pin)
	v.Removed = !in
	for _, m := range list.Members {
		s := Seen{Member: m, Leader: m.Name == v.Leader}
		if m.Name == n.cfg.Name {
			now, st := time.Now().UTC(), n.status()
			s.At, s.Status = &now, &st
		}
		v.Members = append(v.Members, s)
	}
	if v.Leader == "" && in && n.Halted() == nil {
		ctx, stop := context.WithTimeout(ctx, n.pace.look)
		defer stop()
		a := n.Around(ctx)
		v.Refused, v.Anew = a.Refuse, a.Anew
	}
	return v
}

// glance looks at the others now, between the usual times. Whoever takes
// them down one after the other goes by what is said here, and must not be
// told of how it was before the last one stopped. It returns those that did
// not answer.
func (n *Node) glance(ctx context.Context) map[string]bool {
	list := n.peers.list().Members
	ctx, stop := context.WithTimeout(ctx, n.pace.look/2)
	defer stop()
	silent := map[string]bool{}
	var mu sync.Mutex
	var all sync.WaitGroup
	for _, m := range list {
		if m.Name == n.cfg.Name {
			continue
		}
		all.Go(func() {
			var s Status
			err := n.peers.ask(ctx, m, http.MethodGet, "/v1/status", nil, &s)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				silent[m.Name] = true
				return
			}
			n.mu.Lock()
			if v := n.view[m.Pin]; v != nil {
				v.seen, v.status = time.Now(), s
			}
			n.mu.Unlock()
		})
	}
	all.Wait()
	return silent
}

// view1 is what the leader says. silent are those that did not answer just
// now.
func (n *Node) view1(silent map[string]bool) View {
	list, _ := n.log.roll()
	now, own := time.Now().UTC(), n.status()
	n.mu.Lock()
	defer n.mu.Unlock()
	v := View{Name: n.cfg.Name, Leader: n.cfg.Name, Term: n.term, Full: true, Halted: own.Halted}
	if n.invited != nil && now.Before(n.invited.until) {
		until := n.invited.until
		v.Invited = &until
	}
	for _, m := range list.Members {
		s := Seen{Member: m, Leader: m.Name == n.cfg.Name}
		if s.Leader {
			s.At, s.Status = &now, &own
		} else if o := n.view[m.Pin]; o != nil {
			if o.status.Name != "" {
				at, st := o.seen.UTC(), o.status
				s.At, s.Status, s.Reason = &at, &st, st.Halted
			}
			s.Trouble = o.wrong
			if s.Trouble == "" && (silent[m.Name] || now.Sub(o.seen) > 3*n.pace.look) {
				s.Trouble = EventAway
			}
		}
		v.Members = append(v.Members, s)
	}
	return v
}

// Around looks which of the other members are there.
func (n *Node) Around(ctx context.Context) Around { return n.peers.around(ctx) }

// theirs is what the leader records for a member that does not lead: what
// was done there and nowhere else. The leader does everything else itself.
var theirs = []string{"sys.unseal", "sys.unseal.share", "sys.unseal.reset", "sys.seal", "sys.share.show", "sys.quorum", "api.denied", "audit.recovered",
	"cluster.log.other", "cluster.not-done", "cluster.member.told", "cluster.promote.refused", actUnfinished, "cluster.discard"}

// passes says whether the leader records what happened at another member:
// what that did, and what one that lost the lead has to add about its last
// work. The record says where it was.
func passes(m Member, ev *audit.Event) error {
	if !slices.Contains(theirs, ev.Action) && !strings.HasSuffix(ev.Action, ".in-doubt") && !strings.HasSuffix(ev.Action, ".reverted") {
		return invalid("%s asked for a record of %q, which only the leader does", m.Name, ev.Action)
	}
	ev.Source = strings.TrimSpace(m.Name + " " + ev.Source)
	return nil
}

// quota is what is left to a member of the records it can have made.
type quota struct {
	left float64
	at   time.Time
	told bool
}

// spends takes one from what a member has left. first says that it is the
// first one refused since there was enough again.
func (n *Node) spends(m Member) (ok, first bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	q := n.quota[m.Pin]
	if q == nil {
		q = &quota{left: recordsAtOnce, at: now}
		n.quota[m.Pin] = q
	}
	q.left = min(recordsAtOnce, q.left+now.Sub(q.at).Seconds())
	q.at = now
	if q.left < 1 {
		first, q.told = !q.told, true
		return false, first
	}
	if q.left--; q.left > recordsAtOnce/2 {
		q.told = false
	}
	return true, false
}

type callerKey struct{}

// answer serves what the members ask each other, and whoever comes with a
// code.
func (n *Node) answer(quit <-chan struct{}) {
	mux := http.NewServeMux()
	add := func(pattern string, guest bool, h func(r *http.Request, from Member, pin string) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			c, _ := r.Context().Value(callerKey{}).(*caller)
			if c == nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			// It may have been taken out since it connected.
			m, ok := n.peers.find(c.pin)
			if !ok && !guest {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			a, err := h(r, m, c.pin)
			code := http.StatusOK
			if err != nil {
				a, code = map[string]string{"error": err.Error()}, http.StatusInternalServerError
				if errors.Is(err, ErrInvalid) || errors.Is(err, ErrNotLeader) {
					code = http.StatusConflict
				}
			}
			raw, err := json.Marshal(a)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			w.Write(raw)
		})
	}
	body := func(r *http.Request, v any) error {
		dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxRecord))
		dec.DisallowUnknownFields()
		if err := dec.Decode(v); err != nil {
			return invalid("the request cannot be read")
		}
		return nil
	}
	add("GET /v1/members", false, func(*http.Request, Member, string) (any, error) { return n.peers.list(), nil })
	add("GET /v1/status", false, func(*http.Request, Member, string) (any, error) { return n.status(), nil })
	add("GET /v1/view", false, func(r *http.Request, _ Member, _ string) (any, error) {
		if !n.IsLeader() {
			return nil, ErrNotLeader
		}
		return n.view1(n.glance(r.Context())), nil
	})
	add("POST /v1/record", false, func(r *http.Request, m Member, _ string) (any, error) {
		var ev audit.Event
		if err := body(r, &ev); err != nil {
			return nil, err
		}
		if !n.IsLeader() {
			return nil, ErrNotLeader
		}
		if err := passes(m, &ev); err != nil {
			n.cfg.Logf("cluster: %v", err)
			return nil, err
		}
		if ok, first := n.spends(m); !ok {
			if first {
				n.cfg.Logf("cluster: %s asks for too many records; most of them are refused", m.Name)
				n.cfg.Audit.Append(audit.Event{Actor: "system", Action: "cluster.records.refused", Target: m.Name, Outcome: audit.OutcomeDenied, Detail: map[string]string{"error": "too many at once"}})
			}
			return nil, invalid("%s asked for too many records at once", m.Name)
		}
		// That member learns if it is not certain, and what has happened
		// already it has recorded again then.
		ev.Again = ev.Happened
		return n.cfg.Audit.Append(ev)
	})
	add("POST /v1/join", true, func(r *http.Request, _ Member, pin string) (any, error) {
		var in joinRequest
		if err := body(r, &in); err != nil {
			return nil, err
		}
		from, _, _ := net.SplitHostPort(r.RemoteAddr)
		return n.admit(r.Context(), pin, from, in)
	})
	s := &http.Server{Handler: mux, ReadHeaderTimeout: shake, ReadTimeout: slow, WriteTimeout: 3 * slow, IdleTimeout: slow, MaxHeaderBytes: 8 << 10,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, callerKey{}, c) }}
	go func() { <-quit; s.Close() }()
	s.Serve(n.port.ask)
}

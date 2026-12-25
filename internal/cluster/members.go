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
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/raft"
	bolt "go.etcd.io/bbolt"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/identity"
	"github.com/noainred/thedvc_kms/internal/stream"
)

const (
	codeTTL   = time.Hour // assumed value
	codeTries = 5         // wrong ones, and the code is void
	maxVoters = 5
	near      = 200 // entries a member may be behind and still count as up to date
	slow      = 10 * time.Second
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
	// Invited is until when a code is good that lets a key node in.
	Invited *time.Time `json:"invited,omitempty"`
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

// awaits reports whether a key node that is not a member may come in now.
func (n *Node) awaits() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.term != 0 && n.invited != nil && time.Now().Before(n.invited.until)
}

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
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.term == 0 {
		return identity.JoinCode{}, time.Time{}, ErrNotLeader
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
// as it runs. With discard it may be in a cluster already, one it was taken
// out of or one it leaves without a word. Until the leader has taken it in
// nothing changes here. A leader refuses one that is a member still.
func Join(ctx context.Context, cfg Config, leader string, code identity.JoinCode, discard bool) (Member, error) {
	if err := errors.Join(cfg.defaults(), CheckAddress(leader)); err != nil {
		return Member{}, err
	}
	if in, err := In(cfg.Dir); err != nil || in && !discard {
		return Member{}, errors.Join(err, invalid("this key node is in a cluster already"))
	}
	own, err := LoadOwn(cfg.Dir, cfg.Name)
	if err != nil {
		return Member{}, err
	}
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
	in := joinRequest{Secret: hex.EncodeToString(code.Secret[:]), Member: Member{Name: cfg.Name, Address: cfg.Address, Pin: own.Pin}, Version: cfg.Local().Version}
	if err := exchange(ctx, conn, leader, http.MethodPost, "/v1/join", in, &a); err != nil {
		return Member{}, fmt.Errorf("cluster: the leader did not take this key node in: %w", err)
	}
	if _, ok := byPin(a.Members.Members, own.Pin); !ok || a.Own.Pin != own.Pin {
		return Member{}, errors.New("cluster: the leader's answer does not name this key node")
	}
	return a.Own, create(cfg.Dir, discard, func(tx *bolt.Tx) error { return writeMeta(tx, keyMembers, a.Members) })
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
	for ctx.Err() == nil {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		raw.SetDeadline(time.Now().Add(shake))
		tls.Server(raw, c).HandshakeContext(ctx)
		raw.Close()
	}
}

// admit takes in the key node that came with a code.
func (n *Node) admit(ctx context.Context, pin string, in joinRequest) (a any, err error) {
	n.mu.Lock()
	inv := n.invited
	switch {
	case n.term == 0:
		n.mu.Unlock()
		return nil, ErrNotLeader
	case inv == nil || !time.Now().Before(inv.until):
		n.mu.Unlock()
		return nil, invalid("there is no code that is good now")
	}
	secret, _ := hex.DecodeString(in.Secret)
	if subtle.ConstantTimeCompare(secret, inv.secret[:]) != 1 {
		inv.wrong++
		void := inv.wrong >= codeTries
		if void {
			n.invited = nil
		}
		n.mu.Unlock()
		if void {
			n.cfg.Audit.Append(audit.Event{Actor: "system", Action: "cluster.invite.void", Target: n.cfg.Name, Outcome: audit.OutcomeDenied, Detail: map[string]string{"wrong_codes": strconv.Itoa(codeTries)}})
		}
		return nil, invalid("the code is not the one that was made here")
	}
	n.mu.Unlock()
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
	n.mu.Lock()
	if n.invited != inv {
		n.mu.Unlock()
		return nil, invalid("the code was used already")
	}
	n.invited = nil
	n.mu.Unlock()
	detail := map[string]string{"address": m.Address, "key": m.Pin, "kind": kind(m), "version": in.Version}
	if _, err := n.cfg.Audit.Append(audit.Event{Actor: "system", Action: "cluster.join", Target: m.Name, Outcome: audit.OutcomeOK, Detail: detail}); err != nil {
		return nil, err
	}
	if err := n.raft.AddNonvoter(raft.ServerID(m.Name), m.target(), 0, slow).Error(); err != nil {
		n.cfg.Audit.Append(audit.Event{Actor: "system", Action: "cluster.join.reverted", Target: m.Name, Outcome: audit.OutcomeError, Detail: map[string]string{"error": err.Error()}})
		return nil, fmt.Errorf("cluster: taking it in: %w", err)
	}
	if list, err = n.log.roll(); err != nil {
		return nil, err
	}
	n.cfg.Logf("cluster: %s at %s came in", m.Name, m.Address)
	n.cfg.Tell(Event{What: EventJoined, Node: m.Name, At: time.Now().UTC()})
	return map[string]any{"members": list, "own": m}, nil
}

func kind(m Member) string {
	if m.Standby {
		return "standby"
	}
	return "member"
}

// Remove takes a member out. Whatever it holds stays there.
func (n *Node) Remove(name string) error {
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
			if s := n.view[m.Name]; s != nil && time.Since(s.seen) < 5*n.pace.look && s.status.Halted == "" {
				here++
			}
		}
		n.mu.Unlock()
		if here <= all/2 {
			return invalid("of the %d members that would remain only %d can be reached; the cluster would stop", all, here)
		}
	}
	if err := n.raft.RemoveServer(raft.ServerID(name), 0, slow).Error(); err != nil {
		return fmt.Errorf("cluster: taking %s out: %w", name, err)
	}
	n.mu.Lock()
	delete(n.view, name)
	n.mu.Unlock()
	n.cfg.Logf("cluster: %s was taken out", name)
	n.cfg.Tell(Event{What: EventRemoved, Node: name, At: time.Now().UTC()})
	return nil
}

// HandOver gives the lead to another member, or to the one that is named.
func (n *Node) HandOver(to string) (string, error) {
	if !n.IsLeader() {
		return "", ErrNotLeader
	}
	open := !n.cfg.Local().Sealed
	n.mu.Lock()
	target, found := Member{}, false
	list, err := n.log.roll()
	for _, m := range list.Members {
		if m.Name == n.cfg.Name || to != "" && m.Name != to || !n.fit(m) {
			continue
		}
		if open && n.view[m.Name].status.Sealed {
			continue
		}
		target, found = m, true
		break
	}
	n.mu.Unlock()
	if err != nil {
		return "", err
	}
	if !found {
		if to == "" {
			return "", invalid("there is no other member that could take over: it has to vote, to be up to date and, as this one is, unsealed")
		}
		return "", invalid("%s cannot take over: it has to be a member that votes, up to date and, as this one is, unsealed", to)
	}
	if err := n.raft.LeadershipTransferToServer(raft.ServerID(target.Name), target.target()).Error(); err != nil {
		return "", fmt.Errorf("cluster: handing the lead over: %w", err)
	}
	return target.Name, nil
}

// fit reports whether a member could lead. The caller holds mu.
func (n *Node) fit(m Member) bool {
	s := n.view[m.Name]
	return m.Voter && s != nil && time.Since(s.seen) < 3*n.pace.look && s.status.Halted == "" && s.status.Applied+near >= n.raft.AppliedIndex()
}

// look is what the leader does about the others, until ctx is done.
func (n *Node) look(ctx context.Context) {
	t := time.NewTicker(n.pace.look)
	defer t.Stop()
	began := time.Now()
	for {
		list, err := n.log.roll()
		if err != nil {
			n.cfg.Logf("%v", err)
		}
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
	v := n.view[m.Name]
	if v == nil {
		v = &sight{seen: began, goal: mine, goalAt: now}
		n.view[m.Name] = v
	}
	wrong, reason, since := "", "", time.Time{}
	if err == nil {
		v.seen, v.status = now, s
		if s.Applied >= v.goal {
			v.goal, v.goalAt = mine, now
		}
		switch {
		case s.Halted != "":
			wrong, reason, since = EventHalted, s.Halted, now
		case now.Sub(v.goalAt) >= n.pace.away:
			wrong, since = EventBehind, v.goalAt
		}
	} else if v.goalAt = now; now.Sub(v.seen) >= n.pace.away {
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
		s := n.view[m.Name]
		if !m.Standby && s != nil && time.Since(s.seen) < 2*n.pace.look && s.status.Halted == "" && s.status.Initialized && s.goalAt.Equal(s.seen) {
			// It has all there was when it was last looked at.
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
		f := n.raft.AddVoter(raft.ServerID(m.Name), m.target(), 0, slow)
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
	i := slices.IndexFunc(list, func(m Member) bool { return n.fit(m) && !n.view[m.Name].status.Sealed })
	n.mu.Unlock()
	if i < 0 {
		return
	}
	n.cfg.Logf("cluster: this key node is sealed and %s is not; it is to lead", list[i].Name)
	if err := n.raft.LeadershipTransferToServer(raft.ServerID(list[i].Name), list[i].target()).Error(); err != nil {
		n.cfg.Logf("cluster: %v", err)
	}
}

// View returns the cluster as the leader sees it, or without a leader as
// this member does.
func (n *Node) View(ctx context.Context) View {
	if n.IsLeader() {
		return n.view1()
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
	return v
}

func (n *Node) view1() View {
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
		} else if o := n.view[m.Name]; o != nil {
			if o.status.Name != "" {
				at, st := o.seen.UTC(), o.status
				s.At, s.Status, s.Reason = &at, &st, st.Halted
			}
			s.Trouble = o.wrong
			if s.Trouble == "" && now.Sub(o.seen) > 3*n.pace.look {
				s.Trouble = EventAway
			}
		}
		v.Members = append(v.Members, s)
	}
	return v
}

// Alive returns the other members that answer.
func (n *Node) Alive(ctx context.Context) (names []string) {
	ctx, stop := context.WithTimeout(ctx, shake)
	defer stop()
	var mu sync.Mutex
	var all sync.WaitGroup
	for _, m := range n.peers.list().Members {
		if m.Pin == n.own.Pin {
			continue
		}
		all.Go(func() {
			var s Status
			if n.peers.ask(ctx, m, http.MethodGet, "/v1/status", nil, &s) == nil {
				mu.Lock()
				names = append(names, m.Name)
				mu.Unlock()
			}
		})
	}
	all.Wait()
	slices.Sort(names)
	return names
}

// passes says whether the leader records what happened at another member:
// what one that does not lead does, and what one that lost the lead has to
// add about its last work. The record says where it was.
func passes(m Member, ev *audit.Event) error {
	ok := strings.HasSuffix(ev.Action, ".in-doubt") || strings.HasSuffix(ev.Action, ".reverted")
	for _, p := range []string{"sys.unseal", "sys.seal", "cluster.", "audit.recovered", "api.denied"} {
		ok = ok || ev.Action == p || strings.HasPrefix(ev.Action, strings.TrimSuffix(p, ".")+".")
	}
	if !ok {
		return invalid("%s asked for a record of %q, which only the leader does", m.Name, ev.Action)
	}
	ev.Source = strings.TrimSpace(m.Name + " " + ev.Source)
	return nil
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
		dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxAsked))
		dec.DisallowUnknownFields()
		if err := dec.Decode(v); err != nil {
			return invalid("the request cannot be read")
		}
		return nil
	}
	add("GET /v1/members", false, func(*http.Request, Member, string) (any, error) { return n.peers.list(), nil })
	add("GET /v1/status", false, func(*http.Request, Member, string) (any, error) { return n.status(), nil })
	add("GET /v1/view", false, func(*http.Request, Member, string) (any, error) {
		if !n.IsLeader() {
			return nil, ErrNotLeader
		}
		return n.view1(), nil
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
		return n.cfg.Audit.Append(ev)
	})
	add("POST /v1/join", true, func(r *http.Request, _ Member, pin string) (any, error) {
		var in joinRequest
		if err := body(r, &in); err != nil {
			return nil, err
		}
		return n.admit(r.Context(), pin, in)
	})
	s := &http.Server{Handler: mux, ReadHeaderTimeout: shake, ReadTimeout: slow, WriteTimeout: 3 * slow, IdleTimeout: slow, MaxHeaderBytes: 8 << 10,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, callerKey{}, c) }}
	go func() { <-quit; s.Close() }()
	s.Serve(n.port.ask)
}

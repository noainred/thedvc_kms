// Package cluster makes one key node out of several: each has the whole
// store and the whole audit log, one of them, the leader, works, and when
// it is gone another one takes over within seconds.
//
// What the leader does counts only once most of the members have it on
// their disks: first the record in the audit log, then the change. A leader
// that lost touch with the others can therefore do nothing, however long it
// takes to notice. Who leads and what most of them have is decided by the
// Raft algorithm, in the form of the library hashicorp/raft, which is used
// as it is.
//
// What goes from one member to another is what is on the disk: secret values
// are encrypted with keys the members hold only while they are unsealed.
// The root key and the key shares never leave a member. Each is unsealed by
// itself.
//
// The members trust each other. Whoever takes over one of them completely
// can become the leader, and a leader can write anything. The algorithm
// protects from failures, not from a member that lies. Once such a member
// was taken out, though, nothing it said counts any more. A standby cannot
// lead and cannot write.
//
// Not reviewed by an independent party yet.
package cluster

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/raft"
	bolt "go.etcd.io/bbolt"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// pace is how long things take. Assumed values.
type pace struct {
	election time.Duration // without a word from the leader, and another one is chosen
	lease    time.Duration // without the others, and the leader gives up
	look     time.Duration // between two looks at the other members
	away     time.Duration // of silence, and people are told
	upkeep   time.Duration // between two tries to clear the replicated log
	forward  time.Duration // for the leader to take a record from here
	trailing uint64        // entries kept for members that were away
}

var usual = pace{time.Second, 500 * time.Millisecond, 2 * time.Second, 30 * time.Second, time.Minute, 5 * time.Second, 10_000}

var (
	// ErrNone reports a key node that is not in a cluster.
	ErrNone = errors.New("cluster: this key node is not in a cluster")
	// ErrInvalid reports a request that cannot be carried out as it is.
	ErrInvalid = errors.New("cluster: invalid request")
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Local is what a member says about itself.
type Local struct {
	Initialized bool   `json:"initialized"`
	Sealed      bool   `json:"sealed"`
	Version     string `json:"version"`
	// Conf stands for the part of the configuration that has to be the same
	// on all members.
	Conf string `json:"conf"`
}

// Leading is what the leader knows when it starts.
type Leading struct {
	Before string // the leader before it, if it knows
	Term   uint64
}

// Kinds of Event.
const (
	EventLeader = "leader" // another member leads
	EventAway   = "away"   // a member cannot be reached
	EventBehind = "behind" // a member is there and does not keep up
	EventHalted = "halted" // a member cannot follow; Reason says why
	EventBack   = "back"   // it is well again
)

// Event is something people are to hear of.
type Event struct {
	What   string
	Node   string
	Reason string
	By     string
	At     time.Time
	Since  time.Time
}

// Config is what a member needs.
type Config struct {
	Name    string // of this key node in the cluster
	Address string // host:port, as the others reach it
	Listen  string // where it listens; empty means Address
	Dir     string // where the replicated log is kept, on the disk of the store
	Store   *storage.Store
	Audit   *audit.Log

	// Local says how this key node is.
	Local func() Local
	// Changed is called when the leader changed what is kept in memory: the
	// key shares' settings or the keyring. It must not wait for anything.
	Changed func()
	// Lead does the work of the leader until ctx is done. While it runs,
	// and only then, the store takes changes. If it returns before that,
	// another member is to lead.
	Lead func(ctx context.Context, l Leading) error
	// Tell passes on what people are to hear of. It is called at the leader
	// only, while Lead runs, and must not block.
	Tell func(Event)
	// Members is given the list of members once it is decided, by every
	// leader when it begins and after each change. Who came in and who is
	// out is to be told from that: the leader that made a change may be gone
	// before it knows that it went through. It must not block.
	Members func([]Member)
	// Last is called when the member stops, while it can still record.
	Last func()
	Logf func(format string, args ...any)

	pace *pace
	ln   net.Listener // these two are a test's
	dial func(ctx context.Context, network, address string) (net.Conn, error)
}

// Node is a member of a cluster.
type Node struct {
	cfg   Config
	pace  pace
	own   Member
	log   *logFile
	peers *peers
	port  *port
	trans *raft.NetworkTransport
	raft  *raft.Raft
	f     *follower

	mu      sync.Mutex
	gen     uint64 // counts the times the lead came or went
	leading bool   // the library says so
	term    uint64 // set while this member may make entries
	cancel  func() // ends what the leader does
	before  string // who led last, other than this one
	halted  error
	view    map[string]*sight // the other members, as the leader sees them
	invited *invitation
	owed    []owing
	notes   []audit.Event // see Later
	quota   map[string]*quota
	ending  atomic.Bool // this member is to stop
	apart   bool        // the library takes no part: a promotion was broken off

	quit chan struct{}
	all  sync.WaitGroup

	turned chan struct{} // gen went up
	stop   chan error    // from the follower
	wake   chan struct{} // for upkeep
}

func (c *Config) defaults() error {
	if c.Store == nil || c.Audit == nil || c.Dir == "" || c.Local == nil {
		return errors.New("cluster: a store, an audit log, a directory and the state of the key node are required")
	}
	if err := errors.Join(CheckName(c.Name), CheckAddress(c.Address)); err != nil {
		return err
	}
	c.Listen = cmp.Or(c.Listen, c.Address)
	if c.Changed == nil {
		c.Changed = func() {}
	}
	if c.Tell == nil {
		c.Tell = func(Event) {}
	}
	if c.Members == nil {
		c.Members = func([]Member) {}
	}
	if c.Last == nil {
		c.Last = func() {}
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
	return nil
}

// In reports whether the key node with this directory is in a cluster.
func In(dir string) (bool, error) {
	_, err := os.Stat(filepath.Join(dir, fileLog))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// create makes the file of a new member. fill writes what it begins with.
// The file of a cluster it was in before is replaced only if that is said.
func create(dir string, replace bool, fill func(*bolt.Tx) error) error {
	path := filepath.Join(dir, fileLog)
	in, err := In(dir)
	if err != nil || in && !replace {
		return errors.Join(err, invalid("this key node is in a cluster already"))
	}
	var old *os.File
	if in {
		if old, err = os.OpenFile(path, os.O_WRONLY, 0); err != nil {
			return fmt.Errorf("cluster: %w", err)
		}
		defer old.Close()
	}
	tmp := path + ".new"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cluster: %w", err)
	}
	l, err := openLog(tmp)
	if err != nil {
		return err
	}
	if err := errors.Join(l.update(fill), l.Close()); err != nil {
		return errors.Join(err, os.Remove(tmp))
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("cluster: %w", err)
	}
	if err := syncDir(dir); err != nil || old == nil {
		return err
	}
	return zero(old)
}

// Begin makes a key node the first and only member of a new cluster. The
// others join it. Its store and its audit log are what the cluster begins
// with.
func Begin(cfg Config) error {
	if err := cfg.defaults(); err != nil {
		return err
	}
	if in, err := In(cfg.Dir); err != nil || in {
		return errors.Join(err, invalid("this key node is in a cluster already"))
	}
	own, err := newOwn(cfg.Dir, cfg.Name)
	if err != nil {
		return err
	}
	if err := begin(cfg, own, false); err != nil {
		return err
	}
	return takeNew(cfg.Dir)
}

func begin(cfg Config, own Own, replace bool) error {
	if err := cfg.Store.ForgetPlace(); err != nil {
		return err
	}
	m := Member{Name: cfg.Name, Address: cfg.Address, Pin: own.Pin}
	return create(cfg.Dir, replace, func(tx *bolt.Tx) error {
		// The log begins after what is there: whoever joins has to be given
		// all of that first.
		return errors.Join(tx.Bucket(bucketStable).Put([]byte("CurrentTerm"), place(1)), tx.Bucket(bucketMeta).Put(keyOwn, []byte(own.Pin)), writeMeta(tx, keySnap, snapMeta{
			Version: raft.SnapshotVersionMax, Index: 1, Term: 1, MembersI: 1,
			Members: raft.Configuration{Servers: []raft.Server{{Suffrage: raft.Voter, ID: m.id(), Address: m.target()}}}}))
	})
}

// Promote makes a member that is left without a leader the first and only
// one of a new cluster, with everything it has: a standby whose cluster is
// gone, or what remains of one. Entries of the replicated log that most of
// the members may or may not have had count, since they are the last there
// is. ev is the record of it.
//
// The others must never work again as what they were: there would be two
// key nodes that take each other's place, and neither would know. That is
// for whoever asks for this to see to.
//
// It cannot be taken back half way: this one may have taken more than the
// others ever had. Nor does it go on by itself after it was broken off,
// since what broke it off, like the power, may have brought the others
// back. Open says so then, and this has to be called again.
func Promote(cfg Config, ev audit.Event) error {
	if err := cfg.defaults(); err != nil {
		return err
	}
	if in, err := In(cfg.Dir); err != nil || !in {
		return errors.Join(err, ErrNone)
	}
	log, err := openLog(filepath.Join(cfg.Dir, fileLog))
	if err != nil {
		return err
	}
	defer func() { log.Close() }()
	m, err := log.snap()
	last, err2 := log.LastIndex()
	if err := errors.Join(err, err2); err != nil {
		return err
	}
	if m == nil && last == 0 {
		return invalid("the others never gave this key node anything")
	}
	// The others know this key node by its key. If one of them is asked to
	// go on alone too, that is how it finds this one.
	own, err := ownOf(cfg.Dir, log)
	if err != nil {
		return err
	}
	var p promotion
	if err := log.update(func(tx *bolt.Tx) error {
		var before *promotion
		if err := readMeta(tx, keyPromote, &before); err != nil {
			return err
		}
		if before != nil {
			p = *before
		}
		p.Event, p.At, p.Told = ev, time.Now().UTC(), false
		return writeMeta(tx, keyPromote, p)
	}); err != nil {
		return err
	}
	Hold(cfg.Store, cfg.Audit)
	if err := p.finish(cfg, log, own); err != nil {
		Hold(cfg.Store, cfg.Audit)
		return fmt.Errorf("%w: %w", ErrUnfinished, err)
	}
	cfg.Logf("cluster: %s goes on alone from here, as the first of a new cluster", cfg.Name)
	return nil
}

// promotion is how far a promotion is. A crash can come between any two
// steps, and each can be done again.
type promotion struct {
	Event audit.Event `json:"event"` // the record of who asked for it last
	At    time.Time   `json:"at"`
	// Told is set once it waits to be recorded that this one was broken off,
	// and Back once somebody who led took that: the others were there again.
	Told bool       `json:"told,omitempty"`
	Back *time.Time `json:"back,omitempty"`
	// Next is the number of the first record that is made here and nowhere
	// else. It is known once the store and the audit log have everything,
	// and from then on nothing is taken from the replicated log again.
	Next uint64 `json:"next,omitempty"`
}

const actUnfinished = "cluster.promote.unfinished"

// ErrUnfinished reports a promotion that was begun and is not at its end.
var ErrUnfinished = errors.New("cluster: this key node was to go on alone, and that was broken off")

// why is what people have to know of one that is.
func (p *promotion) why() error {
	back := ""
	if p.Back != nil {
		back = fmt.Sprintf(" The others were there again at %s, and what they did since is not here.", p.Back.Format(time.RFC3339))
	}
	return fmt.Errorf("%w.%s If none of the others can be reached, and none will be there again as it is, order it once more with \"kmsd cluster promote\". If they are back, have this key node taken out there, and let it join again", ErrUnfinished, back)
}

func (p *promotion) finish(cfg Config, log *logFile, own Own) error {
	if p.Next == 0 {
		if err := drain(cfg, log); err != nil {
			return err
		}
		last, _ := cfg.Audit.Head()
		p.Next = last + 1
		if err := log.update(func(tx *bolt.Tx) error { return writeMeta(tx, keyPromote, p) }); err != nil {
			return err
		}
	}
	// There is nobody to ask from here on.
	cfg.Store.SetReplicator(nil)
	cfg.Audit.SetReplicator(nil)
	due, err := p.due(log, cfg.Audit)
	if err != nil {
		return err
	}
	for _, ev := range append(due, p.Event) {
		if _, err := cfg.Audit.Append(ev); err != nil {
			return err
		}
	}
	if err := log.Close(); err != nil {
		return err
	}
	err = begin(cfg, own, true)
	if err != nil {
		// What went wrong after the new file was in its place changes
		// nothing any more.
		if log, e := openLog(filepath.Join(cfg.Dir, fileLog)); e == nil {
			var p *promotion
			e = log.view(func(tx *bolt.Tx) error { return readMeta(tx, keyPromote, &p) })
			if errors.Join(e, log.Close()) == nil && p == nil {
				cfg.Logf("cluster: after this key node was made the only one: %v", err)
				return nil
			}
		}
	}
	return err
}

// due is what waits to be recorded, without what was recorded here before
// it was broken off. What came through and what did not is certain now. It
// goes on waiting until the end, for the case that the others come back.
func (p *promotion) due(log *logFile, l *audit.Log) (list []audit.Event, err error) {
	notes, owed, err := log.waiting()
	if err != nil {
		return nil, err
	}
	for _, o := range owed {
		there, err := has(l, o.Entry)
		if err != nil {
			return nil, err
		}
		if ev := o.settle(there); ev != nil {
			list = append(list, *ev)
		}
	}
	list = append(list, notes...)
	t, err := l.Tail(p.Next - 1)
	if err != nil {
		return nil, err
	}
	defer t.Close()
	for {
		_, lines, err := t.Next(1 << 20)
		if err != nil || len(lines) == 0 {
			return list, err
		}
		for _, line := range lines {
			var e audit.Entry
			if err := json.Unmarshal(line, &e); err != nil {
				return nil, err
			}
			if i := slices.IndexFunc(list, e.Of); i >= 0 {
				list = slices.Delete(list, i, i+1)
			}
		}
	}
}

// brokenOff returns the promotion that was begun here and is not at its
// end, if there is one. It then waits to be recorded, once: whoever wants a
// second original is worth knowing about, whatever became of it.
func brokenOff(log *logFile, name string) (p *promotion, err error) {
	err = log.update(func(tx *bolt.Tx) error {
		var notes *[]audit.Event
		if err := errors.Join(readMeta(tx, keyPromote, &p), readMeta(tx, keyNotes, &notes)); err != nil || p == nil {
			return err
		}
		if p.Told {
			return nil
		}
		p.Told = true
		ev := audit.Event{Actor: p.Event.Actor, Source: p.Event.Source, Action: actUnfinished, Target: name, Outcome: audit.OutcomeError, Detail: maps.Clone(p.Event.Detail)}
		if ev.Detail == nil {
			ev.Detail = map[string]string{}
		}
		ev.Detail["happened"] = p.At.Format(time.RFC3339)
		var list []audit.Event
		if notes != nil {
			list = *notes
		}
		return errors.Join(writeMeta(tx, keyNotes, append(list, ev)), writeMeta(tx, keyPromote, p))
	})
	return p, err
}

// told is called once a leader has it on record that a promotion was broken
// off here.
func (n *Node) told() {
	var p *promotion
	if err := n.log.update(func(tx *bolt.Tx) error {
		if err := readMeta(tx, keyPromote, &p); err != nil || p == nil {
			return err
		}
		now := time.Now().UTC()
		p.Back = &now
		return writeMeta(tx, keyPromote, p)
	}); err != nil {
		n.cfg.Logf("cluster: that the others were there again could not be written down: %v", err)
	}
	if p != nil && p.Back != nil {
		n.mu.Lock()
		n.halted = p.why()
		n.mu.Unlock()
	}
}

// drain puts everything that is in the replicated log into the store and
// the audit log. What is there already is passed over.
func drain(cfg Config, log *logFile) error {
	var stopped error
	f := &follower{store: cfg.Store, audit: cfg.Audit, log: log, dir: cfg.Dir, sys: func() {}, other: func(string) {}, stop: func(err error) { stopped = err }}
	if err := f.install(); err != nil {
		return err
	}
	m, err := log.snap()
	if err != nil {
		return err
	}
	from, err := log.FirstIndex()
	if err != nil {
		return err
	}
	to, err := log.LastIndex()
	if err != nil {
		return err
	}
	if m != nil {
		from = max(from, m.Index+1)
	}
	for i := from; from > 0 && i <= to; i++ {
		var e raft.Log
		if err := log.GetLog(i, &e); err != nil {
			return fmt.Errorf("cluster: entry %d of the replicated log: %w", i, err)
		}
		if e.Type == raft.LogCommand {
			f.Apply(&e)
		}
		if stopped != nil {
			return stopped
		}
	}
	return nil
}

// Open takes part in the cluster as the member this key node is, but does
// not lead before Run. After Open returned no error, Run has to be called;
// it is also what ends it.
func Open(cfg Config) (*Node, error) {
	if err := cfg.defaults(); err != nil {
		return nil, err
	}
	if cfg.Lead == nil {
		return nil, errors.New("cluster: the work of the leader is required")
	}
	if in, err := In(cfg.Dir); err != nil || !in {
		return nil, errors.Join(err, ErrNone)
	}
	n := &Node{cfg: cfg, pace: usual, own: Member{Name: cfg.Name, Address: cfg.Address}, view: map[string]*sight{}, quota: map[string]*quota{},
		turned: make(chan struct{}, 1), stop: make(chan error, 1), wake: make(chan struct{}, 1)}
	if cfg.pace != nil {
		n.pace = *cfg.pace
	}
	var err error
	if n.log, err = openLog(filepath.Join(cfg.Dir, fileLog)); err != nil {
		return nil, err
	}
	broken, err := brokenOff(n.log, cfg.Name)
	if err != nil {
		n.log.Close()
		return nil, err
	}
	own, err := ownOf(cfg.Dir, n.log)
	if err != nil {
		n.log.Close()
		return nil, err
	}
	n.own.Pin = own.Pin
	if n.notes, n.owed, err = n.log.waiting(); err != nil {
		n.log.Close()
		return nil, err
	}
	n.f = &follower{store: cfg.Store, audit: cfg.Audit, log: n.log, dir: cfg.Dir, sys: cfg.Changed,
		other: func(path string) {
			cfg.Logf("cluster: the audit log that was here is not the beginning of the leader's; it is kept as %s", path)
			n.later(audit.Event{Actor: "system", Action: "cluster.log.other", Target: cfg.Name, Outcome: audit.OutcomeError, Detail: map[string]string{"kept_as": path}})
		},
		stop: func(err error) {
			select {
			case n.stop <- err:
			default:
			}
		}}
	n.log.fail = func(err error) {
		// Started again, this key node goes by what is on the disk.
		n.f.halt(err)
		cfg.Store.Distrust()
	}
	// What was received and not put in its place yet, before anybody reads
	// the store.
	if err := errors.Join(n.f.install(), leftovers(cfg.Dir)); err != nil {
		n.log.Close()
		return nil, err
	}
	if n.peers, err = newPeers(own, n.log, cfg.Logf); err != nil {
		n.log.Close()
		return nil, err
	}
	n.peers.net = cfg.dial
	n.peers.heard = func(from, of Member) {
		n.later(audit.Event{Actor: "system", Action: "cluster.member.told", Target: of.Name, Outcome: audit.OutcomeOK,
			Detail: map[string]string{"by": from.Name, "address": of.Address, "key": of.Pin}})
	}
	if m, ok := n.peers.find(own.Pin); ok {
		// Its name and its address are in the list, and it is only by them
		// that it can take part.
		if m.Name != cfg.Name || m.Address != cfg.Address {
			n.log.Close()
			return nil, invalid("the members know this key node as %s at %s, and not as %s at %s. To change that, take it out of the cluster and let it join again", m.Name, m.Address, cfg.Name, cfg.Address)
		}
		n.own = m
	}
	if broken != nil {
		n.apart = true
		n.f.halt(broken.why())
	}
	// From here on nothing is written here that the others do not have.
	cfg.Store.SetReplicator(inStore{n})
	cfg.Audit.SetReplicator(inLog{n})
	if err := n.start(); err != nil {
		Hold(cfg.Store, cfg.Audit)
		n.log.Close()
		return nil, err
	}
	return n, nil
}

// words passes on what the library has to say.
type words struct{ logf func(string, ...any) }

func (w words) Write(b []byte) (int, error) {
	w.logf("cluster: %s", strings.TrimSpace(string(b)))
	return len(b), nil
}

func (n *Node) start() (err error) {
	ln := n.cfg.ln
	if ln == nil {
		if ln, err = net.Listen("tcp", n.cfg.Listen); err != nil {
			return fmt.Errorf("cluster: %w", err)
		}
	}
	n.port = newPort(ln, n.own, n.peers, n.awaits, n.apart, n.cfg.Logf)
	logger := hclog.New(&hclog.LoggerOptions{Name: "raft", Level: hclog.Warn, Output: words{n.cfg.Logf}, DisableTime: true})
	n.trans = raft.NewNetworkTransportWithConfig(&raft.NetworkTransportConfig{Stream: n.port.raft, MaxPool: 3, Timeout: 10 * time.Second, Logger: logger})
	notify := make(chan bool, 1)
	conf := raft.DefaultConfig()
	conf.LocalID = n.own.id()
	conf.HeartbeatTimeout, conf.ElectionTimeout, conf.LeaderLeaseTimeout = n.pace.election, n.pace.election, n.pace.lease
	conf.TrailingLogs, conf.SnapshotThreshold = n.pace.trailing, max(n.pace.trailing/4, 16)
	conf.NotifyCh, conf.Logger = notify, logger
	conf.NoSnapshotRestoreOnStart, conf.NoLegacyTelemetry, conf.ShutdownOnRemove = true, true, true
	n.f.settle()
	if n.raft, err = raft.NewRaft(conf, n.f, n.log, n.log, copies{n.f}, n.trans); err != nil {
		n.trans.Close()
		n.port.close()
		return fmt.Errorf("cluster: %w", err)
	}
	n.log.raft.Store(n.raft)
	n.peers.sees(func() (string, bool) {
		if n.raft.State() == raft.Leader {
			return n.own.Pin, true
		}
		to, ok := n.Leader()
		return to.Pin, ok
	})
	n.quit = make(chan struct{})
	heard := make(chan raft.Observation, 16)
	n.raft.RegisterObserver(raft.NewObserver(heard, false, func(o *raft.Observation) bool { _, ok := o.Data.(raft.LeaderObservation); return ok }))
	n.all.Go(func() { n.watch(notify, heard, n.quit) })
	n.all.Go(func() { n.answer(n.quit) })
	n.all.Go(func() { n.tend(n.quit) })
	n.all.Go(func() { n.record(n.quit) })
	return nil
}

// Run leads whenever it is this member's turn, until ctx is done, and then
// ends its part in the cluster. If this key node cannot follow the others
// any more it stays there and says so, until ctx is done. After it the store
// and the audit log take nothing: what were written then would be here and
// at none of the others.
func (n *Node) Run(ctx context.Context) {
	defer n.log.Close()
	defer Hold(n.cfg.Store, n.cfg.Audit)
	inner, halt := context.WithCancel(ctx)
	led := make(chan struct{})
	go func() { defer close(led); n.manage(inner) }()
	select {
	case <-ctx.Done():
	case err := <-n.stop:
		n.cfg.Logf("cluster: this key node cannot follow the others any more, and stopped: %v", err)
		n.mu.Lock()
		n.halted, n.term = err, 0
		n.mu.Unlock()
	}
	if ctx.Err() != nil {
		n.ending.Store(true)
	}
	halt()
	<-led
	n.cfg.Last()
	n.mu.Lock()
	n.term = 0
	n.mu.Unlock()
	if n.raft.State() == raft.Leader && len(n.peers.list().Members) > 1 {
		// Another one does not have to find out first.
		n.raft.LeadershipTransfer().Error()
	}
	n.raft.Shutdown().Error()
	n.trans.Close()
	if n.Halted() != nil {
		<-ctx.Done()
	}
	n.ending.Store(true)
	close(n.quit)
	n.port.close()
	n.all.Wait()
}

// Halted says why this key node cannot follow the others, if it cannot.
func (n *Node) Halted() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.halted
}

// watch hears from the library that the lead came or went. It never waits:
// the library waits for it.
func (n *Node) watch(notify <-chan bool, heard <-chan raft.Observation, quit <-chan struct{}) {
	for {
		select {
		case o := <-heard:
			if l, ok := o.Data.(raft.LeaderObservation); ok && l.LeaderID != "" && nameIn(l.LeaderID) != n.cfg.Name {
				n.mu.Lock()
				n.before = nameIn(l.LeaderID)
				n.mu.Unlock()
			}
		case lead := <-notify:
			n.mu.Lock()
			n.gen++
			n.leading, n.term = lead, 0
			if n.cancel != nil {
				n.cancel()
			}
			n.mu.Unlock()
			poke(n.turned)
		case <-quit:
			return
		}
	}
}

func poke(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// manage does the work of the leader whenever this member is the leader.
func (n *Node) manage(ctx context.Context) {
	for {
		n.mu.Lock()
		gen, lead := n.gen, n.leading
		n.mu.Unlock()
		if lead && ctx.Err() == nil {
			err := n.lead(ctx, gen)
			n.mu.Lock()
			same := gen == n.gen
			if same && ctx.Err() == nil {
				n.term = 0
			}
			n.mu.Unlock()
			if !same {
				continue
			}
			if ctx.Err() == nil && !errors.Is(err, errTurning) {
				if err == nil {
					err = errors.New("it ended by itself")
				}
				n.cfg.Logf("cluster: this key node leads and cannot do the work: %v; another one is to take over", err)
				if err := n.raft.LeadershipTransfer().Error(); err != nil {
					n.cfg.Logf("cluster: there is no other: %v", err)
				}
				select {
				case <-time.After(n.pace.look):
				case <-ctx.Done():
				}
				continue
			}
		}
		select {
		case <-n.turned:
		case <-ctx.Done():
			return
		}
	}
}

// errTurning reports a lead that was lost again before the work began. The
// library is about to say so, or has said so already.
var errTurning = errors.New("cluster: the lead is changing")

// lead begins the work of the leader once everything that was decided
// before is in the store and the log here.
func (n *Node) lead(ctx context.Context, gen uint64) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	n.mu.Lock()
	if n.gen != gen {
		n.mu.Unlock()
		return errTurning
	}
	n.cancel = cancel
	before := n.before
	n.mu.Unlock()
	term := n.raft.CurrentTerm()
	if err := n.raft.Barrier(0).Error(); err != nil {
		if errors.Is(err, raft.ErrLeadershipLost) || errors.Is(err, raft.ErrNotLeader) || errors.Is(err, raft.ErrRaftShutdown) {
			return errTurning
		}
		return err
	}
	// The library takes entries only as the leader of its current term. If
	// that is still the one of before the barrier, the barrier was in it.
	n.mu.Lock()
	if n.gen != gen || n.raft.State() != raft.Leader || n.raft.CurrentTerm() != term {
		n.mu.Unlock()
		return errTurning
	}
	n.term, n.before = term, ""
	n.view = map[string]*sight{}
	n.invited = nil
	n.mu.Unlock()
	detail := map[string]string{"term": strconv.FormatUint(term, 10)}
	if before != "" {
		detail["before"] = before
	}
	if _, err := n.cfg.Audit.Append(audit.Event{Actor: "system", Action: "cluster.leader", Target: n.cfg.Name, Outcome: audit.OutcomeOK, Detail: detail}); err != nil {
		return err
	}
	n.cfg.Logf("cluster: this key node leads (term %d)", term)
	if before != "" {
		n.cfg.Tell(Event{What: EventLeader, Node: n.cfg.Name, Reason: before, At: time.Now().UTC()})
	}
	var look sync.WaitGroup
	look.Go(func() { n.look(ctx) })
	defer func() { cancel(); look.Wait() }()
	return n.cfg.Lead(ctx, Leading{Before: before, Term: term})
}

// leads returns the term this member may make entries in, or zero.
func (n *Node) leads() uint64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.term
}

// IsLeader reports whether this member leads and does the work.
func (n *Node) IsLeader() bool { return n.leads() != 0 }

// Leader returns the name of the leader and its address, as far as this
// member knows.
func (n *Node) Leader() (Member, bool) {
	at, id := n.raft.LeaderWithID()
	if id == "" {
		return Member{}, false
	}
	m, err := parseTarget(at)
	m.Name = nameIn(id)
	return m, err == nil
}

const enqueue = 2 * time.Second

// inStore is what the store of a member uses.
type inStore struct{ *Node }

func (n inStore) Ready() error {
	if n.leads() == 0 {
		return ErrNotLeader
	}
	return nil
}

func (n inStore) Propose(change []byte, scrub bool) (uint64, error) {
	term := n.leads()
	if term == 0 {
		return 0, ErrNotLeader
	}
	return n.f.change(func(b []byte) raft.ApplyFuture { return n.raft.Apply(b, enqueue) }, term, change, scrub)
}

func (n inStore) Settled(kept bool) { n.f.changed(kept) }

// Hold keeps the store and the audit log of a key node that is one of
// several from taking anything while it has no part in the cluster.
func Hold(s *storage.Store, l *audit.Log) {
	s.SetReplicator(held{})
	l.SetReplicator(heldLog{})
}

type held struct{}

func (held) Ready() error                         { return ErrNotLeader }
func (held) Propose([]byte, bool) (uint64, error) { return 0, ErrNotLeader }
func (held) Settled(bool)                         {}

type heldLog struct{}

func (heldLog) Term() uint64                              { return 0 }
func (heldLog) Propose(uint64, []byte, audit.Event) error { return ErrNotLeader }
func (heldLog) Forward(audit.Event) (audit.Entry, error)  { return audit.Entry{}, ErrNotLeader }
func (heldLog) Later(audit.Event)                         {}

// owing is a record this member made without learning whether it came
// through.
type owing struct {
	Entry audit.Entry `json:"entry"`
	// Happened is set if what it says has happened whatever becomes of the
	// record: then it is made once more if it did not come through.
	// Otherwise nobody acted on it, and that is recorded if it did.
	Happened *audit.Event `json:"happened,omitempty"`

	since time.Time
	// fresh is set as long as whoever reported it may still ask for it to be
	// made later, since they were told that it is not certain.
	fresh bool
}

// settle returns the record that is still to be made, if there is one,
// now that it is known whether this one came through.
func (o *owing) settle(there bool) *audit.Event {
	switch e := o.Entry; {
	case o.Happened != nil && !there:
		return o.Happened
	case o.Happened == nil && there:
		return &audit.Event{Actor: "system", Action: "cluster.not-done", Target: strconv.FormatUint(e.Seq, 10), Outcome: audit.OutcomeError,
			Detail: map[string]string{"action": e.Action, "hash": e.Hash, "error": "the key node that recorded this did not learn that it was recorded, and acted as if it was not"}}
	}
	return nil
}

// of reports whether the record is of that event. What waited says in
// addition when it happened.
func (o *owing) of(ev audit.Event) bool {
	e := o.Entry
	e.Detail, ev.Detail = maps.Clone(e.Detail), maps.Clone(ev.Detail)
	delete(e.Detail, "happened")
	delete(ev.Detail, "happened")
	return e.Of(ev)
}

// underWay returns the record of the event among those this member does not
// know the end of, if whoever reported it was told so just now. The caller
// holds mu.
func (n *Node) underWay(ev audit.Event) *owing {
	for i := len(n.owed) - 1; i >= 0; i-- {
		if o := &n.owed[i]; o.fresh && o.of(ev) {
			return o
		}
	}
	return nil
}

// stands makes a record of what has happened already, and reports whether
// that is done: it is also if it may yet come through, since it is made once
// more then if it did not.
func (n *Node) stands(ev audit.Event) bool {
	ev.Happened = true
	_, err := n.cfg.Audit.Append(ev)
	if !errors.Is(err, storage.ErrUnsettled) {
		return err == nil
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	o := n.underWay(ev)
	if o != nil {
		o.fresh = false
	}
	return o != nil
}

// inLog is what the audit log of a member uses.
type inLog struct{ *Node }

func (n inLog) Term() uint64 { return n.leads() }

func (n inLog) Propose(term uint64, line []byte, ev audit.Event) error {
	err := outcome(n.raft.Apply(encode(kindAudit, term, line), enqueue))
	if errors.Is(err, storage.ErrUnsettled) && !ev.Again {
		o := owing{since: time.Now(), fresh: true}
		if ev.Happened {
			o.Happened = &ev
		}
		if json.Unmarshal(line, &o.Entry) == nil {
			n.mu.Lock()
			if len(n.owed) < 1000 || ev.Happened {
				n.owed = append(n.owed, o)
			}
			n.mu.Unlock()
			n.keepNotes()
		}
	}
	return err
}

func (n inLog) Forward(ev audit.Event) (audit.Entry, error) { return n.forward(ev) }

func (n inLog) Later(ev audit.Event) { n.later(ev) }

// forward has the leader record what happened here. If there is none it
// waits for one, but not when this member stops: what has happened is on the
// disk then, and comes after the next start.
func (n *Node) forward(ev audit.Event) (e audit.Entry, err error) {
	ctx, stop := context.WithTimeout(context.Background(), n.pace.forward)
	defer stop()
	err = errors.New("no key node leads")
	for tried := false; ; tried = true {
		if tried {
			pause(ctx, n.pace.election/10)
		}
		if ctx.Err() != nil || tried && n.ending.Load() {
			return e, fmt.Errorf("cluster: the leader could not record it: %w", err)
		}
		if n.IsLeader() {
			return n.cfg.Audit.Append(ev)
		}
		// At once: one that says nothing must not keep the others from
		// being asked, and only the one that leads takes it.
		type answer struct {
			e   audit.Entry
			err error
		}
		all := n.ahead()
		said := make(chan answer, len(all))
		for _, to := range all {
			go func() {
				var a answer
				a.err = n.peers.ask(ctx, to, http.MethodPost, "/v1/record", ev, &a.e)
				said <- a
			}()
		}
		var unsure error
		for range all {
			a := <-said
			var no *refused
			switch {
			case a.err == nil:
				return a.e, nil
			case errors.Is(a.err, errUnsent), errors.As(a.err, &no) && no.text == ErrNotLeader.Error():
				// Nothing was recorded: once more, there or at the next leader.
				err = a.err
			default:
				unsure = a.err
			}
		}
		if unsure != nil {
			return e, fmt.Errorf("cluster: the leader could not record it: %w", unsure)
		}
	}
}

// ahead returns the member that leads. One that stopped following does not
// hear any more who that is, and still has to be able to say what happened:
// it asks all of them, and only the one that leads takes it.
func (n *Node) ahead() (list []Member) {
	if n.Halted() == nil {
		if to, ok := n.Leader(); ok && to.Name != n.cfg.Name {
			list = append(list, to)
		}
		return list
	}
	for _, m := range n.peers.list().Members {
		if m.Pin != n.own.Pin && !m.Standby {
			list = append(list, m)
		}
	}
	return list
}

const maxNotes = 200 // assumed value

// later has something recorded once there is a leader: what has happened
// already and cannot be made undone for want of a record. It is on the
// disk until then.
func (n *Node) later(ev audit.Event) {
	n.mu.Lock()
	if o := n.underWay(ev); o != nil {
		// It may yet come through.
		o.Happened, o.fresh = &ev, false
		n.mu.Unlock()
		n.keepNotes()
		return
	}
	full := len(n.notes) >= maxNotes
	if !full {
		n.notes = append(n.notes, ev)
	}
	n.mu.Unlock()
	if full {
		n.cfg.Logf("cluster: too much waits to be recorded; this will not be: %s %s %v", ev.Action, ev.Target, ev.Detail)
		return
	}
	n.keepNotes()
	poke(n.wake)
}

// keepNotes writes down what waits, and what is not certain.
func (n *Node) keepNotes() {
	err := n.log.update(func(tx *bolt.Tx) error {
		n.mu.Lock()
		notes, owed := slices.Clone(n.notes), slices.Clone(n.owed)
		n.mu.Unlock()
		keep := func(key []byte, v any, none bool) error {
			if none {
				return tx.Bucket(bucketMeta).Delete(key)
			}
			return writeMeta(tx, key, v)
		}
		return errors.Join(keep(keyNotes, notes, len(notes) == 0), keep(keyOwed, owed, len(owed) == 0))
	})
	if err != nil {
		n.cfg.Logf("cluster: what waits to be recorded could not be written down: %v", err)
	}
}

// note records what waits.
func (n *Node) note() {
	for {
		n.mu.Lock()
		if len(n.notes) == 0 {
			n.mu.Unlock()
			return
		}
		ev := n.notes[0]
		n.mu.Unlock()
		if !n.stands(ev) {
			return
		}
		if ev.Action == actUnfinished && n.Halted() != nil {
			n.told()
		}
		n.mu.Lock()
		n.notes = n.notes[1:]
		n.mu.Unlock()
		n.keepNotes()
	}
}

// record does so until quit is closed. It can take long each time.
func (n *Node) record(quit <-chan struct{}) {
	soon := time.NewTicker(time.Second)
	defer soon.Stop()
	for {
		if n.ending.Load() {
			<-quit
		}
		select {
		case <-quit:
			n.mu.Lock()
			left := len(n.notes) + len(n.owed)
			n.mu.Unlock()
			if left != 0 {
				n.cfg.Logf("cluster: %d thing(s) that happened here are not on record yet; they will be after the next start", left)
			}
			return
		case <-soon.C:
		case <-n.wake:
		}
		n.note()
		n.repay()
	}
}

// tend does what every member has to do now and then.
func (n *Node) tend(quit <-chan struct{}) {
	soon := time.NewTicker(time.Second)
	defer soon.Stop()
	last := time.Now()
	for {
		select {
		case <-quit:
			return
		case <-soon.C:
		}
		n.port.prune()
		if time.Since(last) >= n.pace.upkeep {
			last = time.Now()
			if err := n.Scrub(); err != nil {
				n.cfg.Logf("cluster: what was removed is still in the replicated log here, encrypted: %v", err)
			}
		}
	}
}

// repay does what is due for the records this member made without learning
// whether they came through, once that can be told.
func (n *Node) repay() {
	for {
		n.mu.Lock()
		if len(n.owed) == 0 || time.Since(n.owed[0].since) < time.Second {
			// Whoever made it may be about to say that it has happened.
			n.mu.Unlock()
			return
		}
		o := n.owed[0]
		n.mu.Unlock()
		// One that stopped following cannot look. Rather one record too
		// many; it names the entry by its hash.
		there := o.Happened == nil
		if n.Halted() == nil {
			if head, _ := n.cfg.Audit.Head(); head < o.Entry.Seq {
				return // it may still come
			}
			var err error
			if there, err = has(n.cfg.Audit, o.Entry); err != nil {
				n.cfg.Logf("cluster: looking for entry %d: %v", o.Entry.Seq, err)
				return
			}
		}
		if ev := o.settle(there); ev != nil {
			if !n.stands(*ev) {
				return
			}
		}
		n.mu.Lock()
		n.owed = slices.DeleteFunc(slices.Clone(n.owed), func(x owing) bool { return x.Entry.Hash == o.Entry.Hash })
		n.mu.Unlock()
		n.keepNotes()
	}
}

// has reports whether an entry is in the audit log.
func has(l *audit.Log, e audit.Entry) (bool, error) {
	if head, _ := l.Head(); head < e.Seq {
		return false, nil
	}
	t, err := l.Tail(e.Seq)
	if err != nil {
		return false, err
	}
	defer t.Close()
	return t.Hash() == e.Hash, nil
}

// Scrub cuts off the replicated log and writes its file anew, if something
// was in it that must not remain.
func (n *Node) Scrub() error {
	var due []byte
	if err := n.log.view(func(tx *bolt.Tx) error {
		due = append(due, tx.Bucket(bucketMeta).Get(keyScrub)...)
		return nil
	}); err != nil || len(due) == 0 {
		return err
	}
	if n.Halted() != nil {
		return nil
	}
	set := func(trailing uint64) error {
		c := n.raft.ReloadableConfig()
		c.TrailingLogs = trailing
		return n.raft.ReloadConfig(c)
	}
	if err := set(0); err != nil {
		return err
	}
	err := n.raft.Snapshot().Error()
	if e := set(n.pace.trailing); e != nil {
		err = errors.Join(err, e)
	}
	if err != nil && !errors.Is(err, raft.ErrNothingNewToSnapshot) {
		return err
	}
	first, err := n.log.FirstIndex()
	if err != nil {
		return err
	}
	if first != 0 && string(place(first)) <= string(due) {
		return errors.New("the entries are still needed")
	}
	if err := n.log.scrub(); err != nil {
		return err
	}
	return n.log.update(func(tx *bolt.Tx) error {
		if b := tx.Bucket(bucketMeta); string(b.Get(keyScrub)) == string(due) {
			return b.Delete(keyScrub)
		}
		return nil // more came in the meantime
	})
}

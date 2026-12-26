package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/raft"
	bolt "go.etcd.io/bbolt"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/storage"
)

var quick = pace{election: 250 * time.Millisecond, lease: 120 * time.Millisecond, look: 100 * time.Millisecond, away: 700 * time.Millisecond,
	upkeep: 200 * time.Millisecond, forward: 4 * time.Second, trailing: 64}

// wire is the network of one key node, which can be cut.
type wire struct {
	cut   atomic.Bool
	mu    sync.Mutex
	conns map[*strand]bool
}

type strand struct {
	net.Conn
	w *wire
}

func (w *wire) take(c net.Conn) net.Conn {
	s := &strand{c, w}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.conns[s] = true
	return s
}

// A cut wire swallows what is sent.
func (s *strand) Write(b []byte) (int, error) {
	if s.w.cut.Load() {
		return len(b), nil
	}
	return s.Conn.Write(b)
}

func (s *strand) Read(b []byte) (int, error) {
	n, err := s.Conn.Read(b)
	for err == nil && s.w.cut.Load() {
		n, err = s.Conn.Read(b)
	}
	return n, err
}

func (s *strand) Close() error {
	s.w.mu.Lock()
	delete(s.w.conns, s)
	s.w.mu.Unlock()
	return s.Conn.Close()
}

func (w *wire) set(cut bool) {
	w.cut.Store(cut)
	if !cut {
		w.mu.Lock()
		list := w.conns
		w.conns = map[*strand]bool{}
		w.mu.Unlock()
		for s := range list {
			s.Conn.Close()
		}
	}
}

type wired struct {
	net.Listener
	w *wire
}

func (l wired) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.w.take(c), nil
}

// box is one key node of a test.
type box struct {
	t     *testing.T
	name  string
	addr  string
	dir   string
	store *storage.Store
	audit *audit.Log
	node  *Node
	w     *wire
	stop  context.CancelFunc
	done  chan struct{}

	sealed  atomic.Bool
	leading atomic.Bool
	changed atomic.Int32
	refuse  atomic.Bool // Lead fails

	mu     sync.Mutex
	events []Event
	told   []Member // the last list
}

func (b *box) config() Config {
	p := quick
	return Config{Name: b.name, Address: b.addr, Dir: b.dir, Store: b.store, Audit: b.audit, pace: &p,
		Local:   func() Local { return Local{Initialized: true, Sealed: b.sealed.Load(), Version: "test"} },
		Changed: func() { b.changed.Add(1) },
		Lead: func(ctx context.Context, l Leading) error {
			if b.refuse.Load() {
				return errors.New("a listener did not start")
			}
			b.leading.Store(true)
			defer b.leading.Store(false)
			<-ctx.Done()
			return nil
		},
		Members: func(list []Member) { b.mu.Lock(); b.told = list; b.mu.Unlock() },
		Tell:    func(e Event) { b.mu.Lock(); b.events = append(b.events, e); b.mu.Unlock() },
		Logf:    func(f string, a ...any) { b.t.Logf(b.name+": "+f, a...) },
		dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, address)
			if err != nil {
				return nil, err
			}
			return b.w.take(c), nil
		},
	}
}

func (b *box) heard(what, node string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, e := range b.events {
		if e.What == what && e.Node == node {
			return true
		}
	}
	return false
}

func (b *box) files() {
	b.t.Helper()
	var err error
	if b.store, err = storage.Open(filepath.Join(b.dir, "kms.db")); err != nil {
		b.t.Fatal(err)
	}
	if b.audit, _, err = audit.OpenShared(filepath.Join(b.dir, "audit.log")); err != nil {
		b.t.Fatal(err)
	}
}

func newBox(t *testing.T, name string) *box {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b := &box{t: t, name: name, addr: ln.Addr().String(), dir: t.TempDir(), w: &wire{conns: map[*strand]bool{}}}
	ln.Close()
	b.files()
	t.Cleanup(func() { b.down() })
	return b
}

func (b *box) up() {
	b.t.Helper()
	cfg := b.config()
	ln, err := net.Listen("tcp", b.addr)
	if err != nil {
		b.t.Fatal(err)
	}
	cfg.ln = wired{ln, b.w}
	if b.node, err = Open(cfg); err != nil {
		b.t.Fatalf("%s: %v", b.name, err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	b.stop, b.done = stop, done
	go func() { defer close(done); b.node.Run(ctx) }()
}

// down stops a key node and closes its files.
func (b *box) down() {
	if b.stop != nil {
		b.stop()
		<-b.done
		b.stop = nil
	}
	if b.store != nil {
		b.store.Close()
		b.audit.Close()
		b.store = nil
	}
}

func (b *box) again() {
	b.t.Helper()
	b.files()
	b.up()
}

func until(t *testing.T, what string, f func() bool) {
	t.Helper()
	end := time.Now().Add(20 * time.Second)
	for !f() {
		if time.Now().After(end) {
			t.Fatalf("still not: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func leader(t *testing.T, list ...*box) (l *box) {
	t.Helper()
	until(t, "somebody leads", func() bool {
		for _, b := range list {
			if b.stop != nil && b.leading.Load() && b.node.IsLeader() {
				l = b
				return true
			}
		}
		return false
	})
	return l
}

// put does what every piece of work of a key node does: a record, and then
// a change with that record in it.
func (b *box) put(key, value string) error {
	return b.store.Update(func(tx *storage.Tx) error {
		if err := tx.Put(storage.BucketVault, key, []byte(value)); err != nil {
			return err
		}
		_, err := b.audit.Append(audit.Event{Actor: "test", Action: "test.put", Target: key, Outcome: audit.OutcomeOK})
		return err
	})
}

func (b *box) get(key string) (v string) {
	b.store.View(func(tx *storage.Tx) error { v = string(tx.Get(storage.BucketVault, key)); return nil })
	return v
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (b *box) join(l *box, standby bool, discard ...bool) error {
	b.t.Helper()
	code, _, err := l.node.Invite(standby)
	if err != nil {
		return err
	}
	ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	var gives *audit.Event
	if len(discard) > 0 {
		gives = &audit.Event{Actor: "root", Action: "cluster.discard", Target: b.name, Outcome: audit.OutcomeOK}
	}
	_, err = Join(ctx, b.config(), l.addr, code, gives)
	return err
}

func three(t *testing.T) (list []*box) {
	t.Helper()
	a := newBox(t, "kms-kr-01")
	must(t, a.put("before", "the cluster"))
	must(t, Begin(a.config()))
	a.up()
	leader(t, a)
	list = append(list, a)
	for i := 2; i <= 3; i++ {
		b := newBox(t, fmt.Sprintf("kms-kr-%02d", i))
		must(t, b.join(a, false))
		b.up()
		list = append(list, b)
	}
	until(t, "all three vote, and know it", func() bool {
		n := 0
		for _, b := range list {
			r, err := b.node.log.roll()
			must(t, err)
			for _, m := range r.Members {
				if m.Voter {
					n++
				}
			}
		}
		return n == 9
	})
	return list
}

func same(t *testing.T, list ...*box) {
	t.Helper()
	until(t, "all have the same", func() bool {
		seq, hash := list[0].audit.Head()
		for _, b := range list[1:] {
			if s, h := b.audit.Head(); s != seq || h != hash {
				return false
			}
		}
		for _, b := range list {
			if b.node != nil && b.stop != nil && b.node.Halted() != nil {
				t.Fatalf("%s stopped: %v", b.name, b.node.Halted())
			}
		}
		return dump(t, list[0]) != "" && func() bool {
			d := dump(t, list[0])
			for _, b := range list[1:] {
				if dump(t, b) != d {
					return false
				}
			}
			return true
		}()
	})
	for _, b := range list {
		raw, err := os.ReadFile(filepath.Join(b.dir, "audit.log"))
		must(t, err)
		if _, err := audit.Verify(bytes.NewReader(raw), nil); err != nil {
			t.Fatalf("the audit log of %s: %v", b.name, err)
		}
	}
}

func dump(t *testing.T, b *box) string {
	t.Helper()
	m := map[string]string{}
	must(t, b.store.View(func(tx *storage.Tx) error {
		return tx.ForEach(storage.BucketVault, func(k string, v []byte) error { m[k] = string(v); return nil })
	}))
	raw, _ := json.Marshal(m)
	return string(raw)
}

func TestThree(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	for i := range 20 {
		must(t, a.put(fmt.Sprint("k", i), "v"))
	}
	same(t, list...)
	for _, b := range list {
		if b.get("before") != "the cluster" {
			t.Errorf("%s does not have what was there before", b.name)
		}
		if b == a {
			continue
		}
		// The others do nothing by themselves.
		if err := b.put("x", "y"); !errors.Is(err, ErrNotLeader) {
			t.Errorf("a change at a member that does not lead: %v", err)
		}
	}
	// One goes down: the rest goes on, with all of it.
	a.down()
	rest := []*box{}
	for _, b := range list {
		if b != a {
			rest = append(rest, b)
		}
	}
	b := leader(t, rest...)
	if b.get("k19") != "v" {
		t.Error("the new leader lacks what was done")
	}
	must(t, b.put("after", "1"))
	if !b.heard(EventLeader, b.name) {
		t.Error("nobody hears that another one leads")
	}
	until(t, "people hear that one is away", func() bool { return b.heard(EventAway, a.name) })
	a.again()
	until(t, "people hear that it is back", func() bool { return b.heard(EventBack, a.name) })
	same(t, list...)
	// Without two of three nothing is done.
	for _, x := range list {
		if x != b {
			x.down()
		}
	}
	if err := b.put("alone", "1"); err == nil {
		t.Error("one of three did something alone")
	}
	until(t, "it gives the lead up", func() bool { return !b.node.IsLeader() })
	if b.get("alone") != "" {
		t.Error("a change nobody else has is in the store")
	}
}

func TestCutOff(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	must(t, a.put("k", "1"))
	same(t, list...)
	a.w.set(true)
	var others []*box
	for _, b := range list {
		if b != a {
			others = append(others, b)
		}
	}
	// It still thinks it leads, for a moment. What it does then counts for
	// nothing.
	err := a.put("k", "2")
	if err == nil {
		t.Fatal("a leader that nobody hears did something")
	}
	if !errors.Is(err, storage.ErrUnsettled) && !errors.Is(err, ErrNotLeader) {
		t.Errorf("the error is %v", err)
	}
	b := leader(t, others...)
	must(t, b.put("k", "3"))
	if a.get("k") != "1" {
		t.Errorf("the one that is cut off has %q", a.get("k"))
	}
	a.w.set(false)
	same(t, list...)
	if a.get("k") != "3" {
		t.Errorf("afterwards it has %q", a.get("k"))
	}
	if a.node.Halted() != nil {
		t.Error(a.node.Halted())
	}
}

func TestFarBehind(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	c := list[2]
	if c == a {
		c = list[1]
	}
	c.down()
	for i := range 200 {
		must(t, a.put(fmt.Sprint("k", i), strings.Repeat("v", i)))
	}
	must(t, a.node.raft.Snapshot().Error())
	if first, _ := a.node.log.FirstIndex(); first < 100 {
		t.Fatalf("the replicated log begins at %d; the test shows nothing", first)
	}
	c.again()
	same(t, list...)
	until(t, "what was received is gone", func() bool {
		_, err := os.Stat(filepath.Join(c.dir, fileCopy))
		return errors.Is(err, os.ErrNotExist)
	})
	if c.changed.Load() == 0 {
		t.Error("the key node did not hear that its store is another one")
	}
	must(t, a.put("then", "on"))
	same(t, list...)
}

// cleared says that nothing is left in the replicated log.
func cleared(b *box) func() bool {
	return func() bool {
		var due bool
		err := b.node.log.view(func(tx *bolt.Tx) error { due = tx.Bucket(bucketMeta).Get(keyScrub) != nil; return nil })
		first, err2 := b.node.log.FirstIndex()
		return err == nil && err2 == nil && !due && first == 0
	}
}

// The logs were just cleared, the leader is cut off, and what it writes at
// that moment nobody else has. After it is back, it has to count again.
func TestUndecidedAfterScrub(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	must(t, a.put("k", "1"))
	must(t, a.store.Update(func(tx *storage.Tx) error {
		if err := tx.Delete(storage.BucketVault, "k"); err != nil {
			return err
		}
		return tx.Scrub()
	}))
	same(t, list...)
	for _, b := range list {
		until(t, b.name+" has cleared its log", cleared(b))
	}
	at, err := a.node.log.snap()
	must(t, err)
	a.w.set(true)
	if err := a.put("k", "nobody has it"); err == nil {
		t.Fatal("it was decided by one of three")
	}
	if last, err := a.node.log.LastIndex(); err != nil || last != at.Index+1 {
		t.Fatalf("the last entry is %d, and the log was cut off at %d: %v", last, at.Index, err)
	}
	b := leader(t, others(a, list)...)
	must(t, b.put("k", "2"))
	received := a.changed.Load()
	a.w.set(false)
	same(t, list...)
	others(b, others(a, list))[0].down()
	done := make(chan error, 1)
	go func() { done <- b.put("k", "with the one that was cut off") }()
	select {
	case err := <-done:
		must(t, err)
	case <-time.After(20 * time.Second):
		t.Fatal("two of three are there, and nothing is decided")
	}
	same(t, a, b)
	if n := a.changed.Load(); n != received {
		t.Errorf("it was given everything, %d time(s)", n-received)
	}
}

// What stands for an entry that was cut off is for a member that follows
// and for nobody else, and is never kept as an entry.
func TestCutOffEntry(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	must(t, a.put("k", "1"))
	same(t, list...)
	for _, b := range others(a, list) {
		until(t, "the log is written anew", cleared(b))
	}
	b := others(a, list)[0]
	m, err := b.node.log.snap()
	must(t, err)
	var e raft.Log
	must(t, b.node.log.GetLog(m.Index, &e))
	if e.Term != m.Term || e.Index != m.Index || len(e.Data) != 0 {
		t.Errorf("%+v stands for the entry at %+v", e, m)
	}
	if err := b.node.log.GetLog(m.Index-1, new(raft.Log)); err != raft.ErrLogNotFound {
		t.Errorf("the entry before it: %v", err)
	}
	if err := b.node.log.StoreLog(&e); err == nil {
		t.Error("it was kept as an entry")
	}
	if err := b.node.log.entry(m.Index, new(raft.Log)); err != raft.ErrLogNotFound {
		t.Errorf("the entry itself: %v", err)
	}
	if m, err = a.node.log.snap(); err != nil || m.Index != 1 {
		t.Fatalf("the leader is at %+v, %v", m, err)
	}
	if err := a.node.log.GetLog(1, new(raft.Log)); err != raft.ErrLogNotFound {
		t.Errorf("the leader: %v", err)
	}
}

func TestScrub(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	secret := "a-value-that-has-to-go"
	must(t, a.put("k", secret))
	same(t, list...)
	must(t, a.store.Update(func(tx *storage.Tx) error {
		if err := tx.Delete(storage.BucketVault, "k"); err != nil {
			return err
		}
		return tx.Scrub()
	}))
	same(t, list...)
	for _, b := range list {
		must(t, b.store.Scrub())
		until(t, "it is gone from "+b.name, func() bool {
			for _, f := range []string{fileLog, "kms.db"} {
				raw, err := os.ReadFile(filepath.Join(b.dir, f))
				must(t, err)
				if bytes.Contains(raw, []byte(secret)) || bytes.Contains(raw, []byte("YS12YWx1ZS10aGF0LWhhcy10by1nb")) {
					return false
				}
			}
			return true
		})
	}
	must(t, a.put("k", "2"))
	same(t, list...)
	for _, b := range list {
		b.down()
	}
	for _, b := range list {
		b.again()
	}
	a = leader(t, list...)
	must(t, a.put("k", "3"))
	same(t, list...)
}

func TestSealedLeaderYields(t *testing.T) {
	list := three(t)
	for _, b := range list {
		b.sealed.Store(true)
	}
	// Until it has looked it may take one of them for unsealed, and leave.
	var a *box
	until(t, "the leader knows that all are", func() bool {
		a = leader(t, list...)
		n := 0
		for _, m := range a.node.View(context.Background()).Members {
			if m.Status != nil && m.Status.Sealed {
				n++
			}
		}
		return n == 3
	})
	a = leader(t, list...)
	time.Sleep(5 * quick.look)
	if leader(t, list...) != a {
		t.Error("a sealed leader left although all are sealed")
	}
	b := list[0]
	if b == a {
		b = list[1]
	}
	b.sealed.Store(false)
	until(t, "the one that is unsealed leads", func() bool { return b.leading.Load() && b.node.IsLeader() })
	if _, err := b.node.HandOver(""); err == nil {
		t.Error("it gave the lead to one that is sealed")
	}
}

func TestLeadFails(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	a.refuse.Store(true)
	for _, b := range list {
		if b != a {
			until(t, "it can take over", func() bool {
				a.node.mu.Lock()
				defer a.node.mu.Unlock()
				s := a.node.view[b.node.own.Pin]
				return s != nil && !s.seen.IsZero()
			})
		}
	}
	_, err := a.node.HandOver("")
	must(t, err)
	until(t, "it gave the lead away", func() bool { return !a.node.IsLeader() })
	b := leader(t, list...)
	if b == a {
		t.Fatal("it leads again")
	}
	// The lead goes back to one that cannot do the work, and away again.
	until(t, "the others can take over", func() bool { _, err := b.node.HandOver(a.name); return err == nil })
	until(t, "another one leads", func() bool {
		for _, x := range list {
			if x != a && x.leading.Load() && x.node.IsLeader() {
				return true
			}
		}
		return false
	})
}

func TestJoinRefused(t *testing.T) {
	a := newBox(t, "kms-kr-01")
	must(t, Begin(a.config()))
	if err := Begin(a.config()); !errors.Is(err, ErrInvalid) {
		t.Errorf("a second beginning: %v", err)
	}
	a.up()
	leader(t, a)
	b := newBox(t, "kms-kr-02")
	ctx := context.Background()
	code, _, err := a.node.Invite(false)
	must(t, err)
	wrong := code
	wrong.Secret[0] ^= 1
	if _, err := Join(ctx, b.config(), a.addr, wrong, nil); err == nil {
		t.Error("it came in with a wrong code")
	}
	other := code
	other.Key[0] ^= 1
	if _, err := Join(ctx, b.config(), a.addr, other, nil); err == nil {
		t.Error("it joined a leader with another key")
	}
	taken := b.config()
	taken.Name = a.name
	if _, err := Join(ctx, taken, a.addr, code, nil); err == nil {
		t.Error("a second one with the same name came in")
	}
	unreachable := b.config()
	unreachable.Listen, unreachable.Address = "127.0.0.1:0", "127.0.0.1:1"
	if _, err := Join(ctx, unreachable, a.addr, code, nil); err == nil {
		t.Error("one that cannot be reached came in")
	}
	_, err = Join(ctx, b.config(), a.addr, code, nil)
	must(t, err)
	c := newBox(t, "kms-kr-03")
	if _, err := Join(ctx, c.config(), a.addr, code, nil); err == nil {
		t.Error("the code was good twice")
	}
	// Without a code nobody even gets to ask.
	own, err := LoadOwn(c.dir, c.name)
	must(t, err)
	p := &peers{own: own}
	var s Status
	if err := p.ask(ctx, a.node.own, "GET", "/v1/status", nil, &s); err == nil {
		t.Error("a stranger was answered")
	}
	_, _, err = a.node.Invite(false)
	must(t, err)
	for _, path := range []string{"/v1/status", "/v1/members", "/v1/view"} {
		if err := p.ask(ctx, a.node.own, "GET", path, nil, &s); err == nil {
			t.Errorf("a stranger was answered on %s", path)
		}
	}
	if err := p.ask(ctx, a.node.own, "POST", "/v1/record", audit.Event{Action: "sys.seal"}, nil); err == nil {
		t.Error("a stranger had something recorded")
	}
}

func TestStandbyAndRemoval(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	us := newBox(t, "kms-us-01")
	must(t, us.join(a, true))
	us.up()
	must(t, a.put("k", "1"))
	same(t, append(list, us)...)
	time.Sleep(5 * quick.look)
	r, err := a.node.log.roll()
	must(t, err)
	for _, m := range r.Members {
		if m.Name == us.name && (m.Voter || !m.Standby) {
			t.Error("a standby has a vote")
		}
	}
	if err := a.node.Remove(a.name); !errors.Is(err, ErrInvalid) {
		t.Errorf("the leader took itself out: %v", err)
	}
	if err := a.node.Remove("nobody"); !errors.Is(err, ErrInvalid) {
		t.Errorf("one that is not there was taken out: %v", err)
	}
	must(t, a.node.Remove(us.name))
	until(t, "it knows that it is out", func() bool { return us.node.View(context.Background()).Removed })
	must(t, a.put("k", "2"))
	same(t, list...)
	if us.get("k") != "1" {
		t.Error("one that was taken out still gets everything")
	}
	if _, err := us.audit.Append(audit.Event{Actor: "x", Action: "sys.unseal", Outcome: audit.OutcomeOK}); err == nil {
		t.Error("one that was taken out had something recorded")
	}
	if err := Begin(us.config()); err == nil {
		t.Error("it began a cluster of its own over the old one")
	}
	us.down()
	us.files()
	if err := us.join(leader(t, list...), true); err == nil {
		t.Error("it joined although it is in a cluster as far as it knows")
	}
	must(t, us.join(leader(t, list...), true, true))
	us.up()
	same(t, append(list, us)...)
	// Taking one out while another is down would stop the rest.
	var down, out *box
	for _, b := range list {
		if b != leader(t, list...) {
			if down == nil {
				down = b
			} else {
				out = b
			}
		}
	}
	a = leader(t, list...)
	down.down()
	until(t, "it is seen as gone", func() bool { return a.heard(EventAway, down.name) })
	if err := a.node.Remove(out.name); !errors.Is(err, ErrInvalid) {
		t.Errorf("the cluster was stopped by taking one out: %v", err)
	}
	must(t, a.node.Remove(down.name))
}

func TestRecordsOfOthers(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	b := list[0]
	if b == a {
		b = list[1]
	}
	e, err := b.audit.Append(audit.Event{Actor: "root", Source: "local", Action: "sys.unseal", Outcome: audit.OutcomeOK})
	must(t, err)
	if e.Source != b.name+" local" || e.Seq == 0 {
		t.Errorf("the record says %+v", e)
	}
	same(t, list...)
	if _, err := b.audit.Append(audit.Event{Actor: "root", Action: "keys.create", Outcome: audit.OutcomeOK}); err == nil {
		t.Error("another member had the leader record work that only the leader does")
	}
	for _, x := range list {
		if x != b {
			x.down()
		}
	}
	if _, err := b.audit.Append(audit.Event{Actor: "root", Action: "sys.unseal", Outcome: audit.OutcomeOK}); err == nil {
		t.Error("something was recorded although nobody leads")
	}
}

func TestLateEntryIsVoid(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	must(t, a.put("k", "1"))
	seq, _ := a.audit.Head()
	raw, _ := json.Marshal(map[string]any{"change": map[string]any{"Number": 9999}})
	for _, e := range [][]byte{encode(kindChange, a.node.leads()-1, raw), encode(kindAudit, a.node.leads()-1, []byte("{}"))} {
		if err := outcome(a.node.raft.Apply(e, time.Second)); !errors.Is(err, errVoid) {
			t.Errorf("an entry of an earlier term: %v", err)
		}
	}
	must(t, a.put("k", "2"))
	same(t, list...)
	if now, _ := a.audit.Head(); now != seq+1 {
		t.Errorf("the audit log went from %d to %d", seq, now)
	}
}

func TestUnknownEntryStops(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	a.node.raft.Apply(encode(77, a.node.leads(), []byte("from the future")), time.Second)
	// The last one may never hear that the others decided on it.
	stopped := func() (n int) {
		for _, b := range list {
			if b.node.Halted() != nil {
				n++
			}
		}
		return n
	}
	until(t, "they stop", func() bool { return stopped() >= 2 })
	for _, b := range list {
		if b.get("before") == "" {
			t.Error("the store is gone")
		}
		if v := b.node.View(context.Background()); b.node.Halted() != nil && !strings.Contains(v.Halted, "newer version") {
			t.Errorf("it does not say why: %+v", v)
		}
	}
	if err := a.put("k", "1"); err == nil {
		t.Error("work went on")
	}
}

func TestDivergedStops(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	b := list[0]
	if b == a {
		b = list[1]
	}
	same(t, list...)
	b.down()
	// Somebody works on its store by hand.
	st, err := storage.Open(filepath.Join(b.dir, "kms.db"))
	must(t, err)
	must(t, st.Update(func(tx *storage.Tx) error {
		if _, err := tx.KeepJournal(true); err != nil {
			return err
		}
		return nil
	}))
	must(t, st.Update(func(tx *storage.Tx) error { return tx.Put(storage.BucketVault, "own", []byte("1")) }))
	must(t, st.Close())
	b.again()
	must(t, a.put("k", "1"))
	until(t, "it stops", func() bool { return b.node.Halted() != nil })
	if !strings.Contains(b.node.Halted().Error(), "not the same") {
		t.Error(b.node.Halted())
	}
	until(t, "people hear of it", func() bool { return a.heard(EventHalted, b.name) })
	must(t, a.put("k", "2"))
}

// A crash between receiving a store and putting it in its place.
func TestUnfinishedInstall(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	b := list[0]
	if b == a {
		b = list[1]
	}
	must(t, a.put("k", "1"))
	same(t, list...)
	// It has its own place by then, ahead of the one of the leader.
	until(t, "the log is written anew", cleared(b))
	b.down()
	b.files()
	must(t, b.store.Close())
	must(t, b.audit.Close())
	meta, from, err := (copies{a.node.f}).Open("")
	must(t, err)
	log, err := openLog(filepath.Join(b.dir, fileLog))
	must(t, err)
	f := &follower{log: log, dir: b.dir}
	s, err := (copies{f}).Create(1, meta.Index+1000, meta.Term, meta.Configuration, meta.ConfigurationIndex, nil)
	must(t, err)
	var all bytes.Buffer
	_, err = all.ReadFrom(from)
	must(t, err)
	if int64(all.Len()) != meta.Size {
		t.Errorf("%d bytes were sent; %d were announced", all.Len(), meta.Size)
	}
	raw := all.Bytes()
	// Damaged on the way, it is not taken.
	raw[len(raw)/2] ^= 1
	_, err = s.Write(raw)
	must(t, err)
	if err := s.Close(); err == nil {
		t.Error("a damaged copy was taken")
	}
	if m, err := log.snap(); err != nil || m != nil && m.Received != "" {
		t.Errorf("it is noted as received: %+v, %v", m, err)
	}
	raw[len(raw)/2] ^= 1
	// One that goes less far than what is here is not taken, nor kept.
	was, err := log.snap()
	must(t, err)
	if was.Index <= meta.Index {
		t.Fatalf("it is at %d, and the leader at %d", was.Index, meta.Index)
	}
	s, _ = (copies{f}).Create(1, meta.Index, meta.Term, meta.Configuration, meta.ConfigurationIndex, nil)
	_, err = s.Write(raw)
	must(t, err)
	if err := s.Close(); !errors.Is(err, errOlder) {
		t.Errorf("an older one was received: %v", err)
	}
	if _, err := os.Stat(filepath.Join(b.dir, fileCopy)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an older one is still there: %v", err)
	}
	if m, err := log.snap(); err != nil || m.Received != "" || m.Index != was.Index {
		t.Errorf("an older one is noted: %+v, %v", m, err)
	}
	s, _ = (copies{f}).Create(1, was.Index, was.Term, was.Members, was.MembersI, nil)
	_, err = s.Write(raw)
	must(t, err)
	must(t, s.Close())
	must(t, log.Close())
	must(t, os.Remove(filepath.Join(b.dir, "kms.db")))
	b.again()
	if b.get("k") != "1" {
		t.Error("the store that was received did not take its place")
	}
	must(t, a.put("k", "2"))
	same(t, list...)
}

func TestLogFile(t *testing.T) {
	l, err := openLog(filepath.Join(t.TempDir(), "x.db"))
	must(t, err)
	defer l.Close()
	if _, err := l.Get([]byte("nothing")); err == nil || err.Error() != "not found" {
		t.Errorf("a value that is not there: %v", err)
	}
	must(t, l.update(func(tx *bolt.Tx) error { return tx.Bucket(bucketLogs).Put(place(3), []byte("short")) }))
	if err := l.GetLog(3, nil); err == nil {
		t.Error("a damaged entry was read")
	}
}

func TestPromote(t *testing.T) {
	list := three(t)
	s := newBox(t, "kms-us-01")
	must(t, s.join(leader(t, list...), true))
	s.up()
	a := leader(t, list...)
	must(t, a.put("k", "1"))
	same(t, append(list, s)...)
	ev := audit.Event{Actor: "root", Source: "admin socket", Action: "cluster.promote", Target: s.name, Outcome: audit.OutcomeOK, Detail: map[string]string{"reason": "x"}}
	if err := Promote(newBox(t, "kms-kr-09").config(), ev); !errors.Is(err, ErrNone) {
		t.Errorf("one that is in no cluster was promoted: %v", err)
	}
	if a := s.node.Around(context.Background()); len(a.There) != 3 {
		t.Errorf("it sees %v", a)
	}
	for _, b := range list {
		b.down()
	}
	until(t, "nobody leads", func() bool { _, ok := s.node.Leader(); return !ok })
	if a := s.node.Around(context.Background()); len(a.There) != 0 {
		t.Errorf("it still sees %v", a)
	}
	was, err := s.node.log.roll()
	must(t, err)

	s.down()
	s.files()
	must(t, Promote(s.config(), ev))
	s.up()
	leader(t, s)
	if s.get("k") != "1" || s.get("before") != "the cluster" {
		t.Error("something was lost")
	}
	must(t, s.put("k", "2"))
	is, err := s.node.log.roll()
	must(t, err)
	if len(is.Members) != 1 || !is.Members[0].Voter || len(was.Members) != 4 {
		t.Errorf("it is in the cluster of before: %+v", is)
	}
	n := 0
	b, err := os.ReadFile(filepath.Join(s.dir, "audit.log"))
	must(t, err)
	if n = bytes.Count(b, []byte(`"cluster.promote"`)); n != 1 {
		t.Errorf("%d records of it", n)
	}

	// One of before that is switched on again is alone: it can do nothing,
	// and the new one does not take it for one of its own.
	old := list[0]
	old.files()
	old.up()
	time.Sleep(20 * quick.look)
	if _, ok := old.node.Leader(); ok || old.get("k") != "1" {
		t.Errorf("one of before works, or was given something: k = %q", old.get("k"))
	}
	if s.heard(EventBack, old.name) {
		t.Error("the new one takes it for one of its own")
	}
	old.down()
	old.files()
	must(t, old.join(s, false, true))
	old.up()
	same(t, s, old)
	if old.get("k") != "2" {
		t.Error("it did not become one of the new ones")
	}
}

// What is only in the replicated log when the others are gone counts: nobody
// can say any more that it was not decided.
func TestPromoteKeepsTheLast(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	must(t, a.put("k", "1"))
	same(t, list...)
	b := list[0]
	if b == a {
		b = list[1]
	}
	// b gets one more change and never hears that it was decided.
	index := func() uint64 { i, err := b.node.log.LastIndex(); must(t, err); return i }
	for _, x := range list {
		if x != a && x != b {
			x.down()
		}
	}
	before := index()
	b.w.set(true)
	done := make(chan error, 1)
	go func() { done <- a.put("k", "2") }()
	b.w.set(false)
	until(t, "it has more", func() bool { return index() > before })
	<-done
	a.down()
	b.down()
	b.files()
	must(t, Promote(b.config(), audit.Event{Actor: "root", Action: "cluster.promote", Outcome: audit.OutcomeOK}))
	b.up()
	leader(t, b)
	if b.get("k") != "2" {
		t.Errorf("k = %q", b.get("k"))
	}
	_, err := b.audit.Append(audit.Event{Actor: "x", Action: "a", Outcome: audit.OutcomeOK})
	must(t, err)
}

package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/raft"
	bolt "go.etcd.io/bbolt"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/storage"
	"github.com/noainred/thedvc_kms/internal/stream"
)

// The tests here are what two independent reviews found wrong.

func others(a *box, list []*box) (o []*box) {
	for _, b := range list {
		if b != a {
			o = append(o, b)
		}
	}
	return o
}

func (b *box) log() string {
	b.t.Helper()
	raw, err := os.ReadFile(filepath.Join(b.dir, "audit.log"))
	must(b.t, err)
	return string(raw)
}

func (b *box) lists() (names []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, m := range b.told {
		names = append(names, m.Name)
	}
	slices.Sort(names)
	return names
}

// ownWay is the network of somebody who has a key and no manners.
type ownWay struct {
	net.Listener
	own Own
}

func (e ownWay) Dial(a raft.ServerAddress, _ time.Duration) (net.Conn, error) {
	m, err := parseTarget(a)
	if err != nil {
		return nil, err
	}
	return (&peers{own: e.own}).dial(context.Background(), m.Address, m.Pin, protoRaft)
}

// forges sends an entry to a member over the raft protocol, as a leader of
// a term far ahead would.
func forges(t *testing.T, own Own, as Member, to *box, mark string) error {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	must(t, os.WriteFile(path, []byte(to.log()), 0o600))
	fake, err := audit.Open(path)
	must(t, err)
	_, err = fake.Append(audit.Event{Actor: "jung.ciso@corp.example", Action: "vault.read", Target: mark, Outcome: audit.OutcomeOK})
	must(t, err)
	must(t, fake.Close())
	raw, err := os.ReadFile(path)
	must(t, err)
	lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	tr := raft.NewNetworkTransport(ownWay{ln, own}, 1, 3*time.Second, io.Discard)
	defer tr.Close()
	last, err := to.node.log.LastIndex()
	must(t, err)
	var e raft.Log
	must(t, to.node.log.GetLog(last, &e))
	req := &raft.AppendEntriesRequest{RPCHeader: raft.RPCHeader{ProtocolVersion: 3, ID: []byte(as.id()), Addr: []byte(as.target())},
		Term: 1000, PrevLogEntry: last, PrevLogTerm: e.Term, LeaderCommitIndex: last + 1,
		Entries: []*raft.Log{{Index: last + 1, Term: 1000, Type: raft.LogCommand, Data: encode(kindAudit, 1000, lines[len(lines)-1])}}}
	var resp raft.AppendEntriesResponse
	return tr.AppendEntries(to.node.own.id(), to.node.own.target(), req, &resp)
}

// A member that was taken over makes up a list of members "from the
// future". While others lead it counts for nothing, and once the member is
// out neither it nor whoever it named gets anywhere.
func TestForgedList(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	c := others(a, list)[0]
	b := others(a, list)[1]
	same(t, list...)
	mole, err := LoadOwn(t.TempDir(), "mole")
	must(t, err)
	now, err := a.node.log.roll()
	must(t, err)
	c.down()
	evil, err := LoadOwn(c.dir, c.name)
	must(t, err)
	ln, err := net.Listen("tcp", c.addr)
	must(t, err)
	cfg := stream.TLS(evil.Cert, func([32]byte) error { return nil })
	cfg.NextProtos = []string{protoAsk}
	forged := roll{Index: math.MaxUint64, Members: append(slices.Clone(now.Members), Member{Name: "mole", Address: "127.0.0.1:1", Pin: mole.Pin})}
	go http.Serve(tls.NewListener(ln, cfg), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/members" {
			json.NewEncoder(w).Encode(forged)
			return
		}
		json.NewEncoder(w).Encode(Status{Name: c.name})
	}))
	// asks tries everything a member may do.
	asks := func(own Own, x *box) bool {
		p := &peers{own: own}
		var e audit.Entry
		return p.ask(context.Background(), x.node.own, "GET", "/v1/status", nil, nil) == nil ||
			p.ask(context.Background(), x.node.own, "POST", "/v1/record", audit.Event{Action: "sys.seal"}, &e) == nil
	}
	for range 4 {
		for _, x := range []*box{a, b} {
			if asks(mole, x) {
				t.Fatalf("%s let in one that only a member spoke of", x.name)
			}
		}
		time.Sleep(askAgain / 3)
	}
	ln.Close()
	a = leader(t, a, b)
	until(t, "it is out", func() bool { return a.node.Remove(c.name) == nil })
	same(t, a, b)
	for _, x := range []*box{a, b} {
		until(t, x.name+" knows that it is out", func() bool { return !asks(evil, x) })
		if asks(mole, x) {
			t.Errorf("%s lets the other one in", x.name)
		}
		if r, _ := x.node.log.roll(); len(r.Members) != 2 {
			t.Errorf("%s has %d members", x.name, len(r.Members))
		}
	}
	for name, own := range map[string]Own{"the one that is out": evil, "the one it named": mole} {
		for _, x := range []*box{a, b} {
			if err := forges(t, own, Member{Name: c.name, Address: c.addr, Pin: own.Pin}, x, "forged"); err == nil {
				t.Errorf("%s was heard at %s", name, x.name)
			}
			if strings.Contains(x.log(), "forged") || x.node.Halted() != nil {
				t.Errorf("%s: written by %s; halted: %v", x.name, name, x.node.Halted())
			}
		}
	}
}

// A standby has no say: it cannot lead, so it cannot write either.
func TestStandbyIsNotHeard(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	us := newBox(t, "kms-us-01")
	must(t, us.join(a, true))
	us.up()
	same(t, append(list, us)...)
	is := us.node.own
	us.down()
	own, err := LoadOwn(us.dir, us.name)
	must(t, err)
	for _, x := range list {
		if err := forges(t, own, is, x, "forged"); err == nil {
			t.Errorf("%s took an entry from a standby", x.name)
		}
	}
	must(t, leader(t, list...).put("k", "1"))
	same(t, list...)
	for _, x := range list {
		if strings.Contains(x.log(), "forged") {
			t.Errorf("%s has it", x.name)
		}
	}
}

// One that was taken out while it was off finds out when nobody leads for
// it, and that speaks against going on alone.
func TestRemovedWhileOff(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	c := others(a, list)[0]
	c.down()
	until(t, "it is out", func() bool { return a.node.Remove(c.name) == nil })
	c.again()
	ctx := context.Background()
	until(t, "it knows", func() bool { return len(c.node.View(ctx).Refused) == 2 })
	if x := c.node.Around(ctx); len(x.There) != 2 || len(x.Refuse) != 2 {
		t.Errorf("%+v", x)
	}
	if x := a.node.Around(ctx); len(x.There) != 1 || len(x.Refuse) != 0 {
		t.Errorf("at the leader: %+v", x)
	}
}

// Who came in is told by whoever leads, from what was decided.
func TestToldFromTheList(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	want := []string{"kms-kr-01", "kms-kr-02", "kms-kr-03"}
	until(t, "the leader says who there is", func() bool { return slices.Equal(a.lists(), want) })
	d := newBox(t, "kms-us-01")
	must(t, d.join(a, true))
	d.up()
	until(t, "one more", func() bool { return len(a.lists()) == 4 })
	a.down()
	b := leader(t, others(a, list)...)
	until(t, "the next leader says so too", func() bool { return len(b.lists()) == 4 })
}

// Wrong codes do not use up the right one: otherwise anybody who reaches
// the port keeps key nodes out. They are on record.
func TestWrongCodes(t *testing.T) {
	a := newBox(t, "kms-kr-01")
	must(t, Begin(a.config()))
	a.up()
	leader(t, a)
	code, _, err := a.node.Invite(false)
	must(t, err)
	mole, err := LoadOwn(t.TempDir(), "mole")
	must(t, err)
	ctx := context.Background()
	for range 12 {
		conn, err := (&peers{own: mole}).dial(ctx, a.addr, a.node.own.Pin, protoAsk)
		must(t, err)
		if err := exchange(ctx, conn, a.addr, "POST", "/v1/join", joinRequest{Secret: strings.Repeat("00", 16)}, nil); err == nil {
			t.Error("it came in without the code")
		}
		conn.Close()
	}
	if n := strings.Count(a.log(), `"cluster.join.refused"`); n != wrongTold || !strings.Contains(a.log(), "127.0.0.1") {
		t.Errorf("%d records of it", n)
	}
	b := newBox(t, "kms-kr-02")
	// Somebody stands in the door of the one that comes, silent.
	quit := make(chan struct{})
	defer close(quit)
	go func() {
		for {
			if c, err := net.Dial("tcp", b.addr); err == nil {
				defer c.Close()
			}
			select {
			case <-quit:
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	ctx, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	if _, err := Join(ctx, b.config(), a.addr, code, nil); err != nil {
		t.Errorf("the right one with the right code: %v", err)
	}
}

// Whoever seals the leader wants nothing more to come of a code.
func TestSealEndsCode(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	code, _, err := a.node.Invite(false)
	must(t, err)
	a.sealed.Store(true)
	x := newBox(t, "kms-kr-04")
	if _, err := Join(context.Background(), x.config(), a.addr, code, nil); err == nil {
		t.Error("it came in at a sealed key node")
	}
	a.sealed.Store(false)
	if a.node.awaits() {
		t.Error("the code is good again")
	}
	a.sealed.Store(true)
	if _, _, err := a.node.Invite(false); err == nil {
		t.Error("a sealed key node made a code")
	}
}

// Strangers that keep knocking do not keep a member from being known, not
// even while the machines that could be asked do not answer.
func TestStrangersKnock(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	b, c := others(a, list)[0], others(a, list)[1]
	b.down()
	d := newBox(t, "kms-us-01")
	must(t, d.join(a, true))
	d.up()
	b.files()
	log, err := openLog(filepath.Join(b.dir, fileLog))
	must(t, err)
	defer log.Close()
	own, err := LoadOwn(b.dir, b.name)
	must(t, err)
	p, err := newPeers(own, log, t.Logf)
	must(t, err)
	p.sees(func() (string, bool) { return "", false }) // it has just started
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	prt := newPort(ln, Member{Name: b.name, Address: b.addr, Pin: own.Pin}, p, func() bool { return false }, false, func(string, ...any) {})
	defer prt.close()
	c.w.set(true)
	defer c.w.set(false)
	quit := make(chan struct{})
	defer close(quit)
	for range 4 {
		var keys []Own
		for range 20 {
			m, err := LoadOwn(t.TempDir(), "x")
			must(t, err)
			keys = append(keys, m)
		}
		go func() {
			for i := 0; ; i++ {
				select {
				case <-quit:
					return
				default:
				}
				if c, err := (&peers{own: keys[i%len(keys)]}).dial(context.Background(), ln.Addr().String(), own.Pin, protoRaft); err == nil {
					c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
					c.Read(make([]byte, 1))
					c.Close()
				}
			}
		}()
	}
	time.Sleep(300 * time.Millisecond)
	until(t, "the member is known", func() bool {
		if c, err := d.node.peers.dial(context.Background(), ln.Addr().String(), own.Pin, protoAsk); err == nil {
			c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			c.Read(make([]byte, 1))
			c.Close()
		}
		_, ok := p.find(d.node.own.Pin)
		return ok
	})
}

// Each time a key node comes in it does so with a key of its own.
func TestNewKeyEachTime(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	c := others(a, list)[0]
	was, err := LoadOwn(c.dir, c.name)
	must(t, err)
	until(t, "it is out", func() bool { return a.node.Remove(c.name) == nil })
	until(t, "it knows", func() bool {
		return c.node.View(context.Background()).Removed || len(c.node.View(context.Background()).Refused) > 0
	})
	c.down()
	c.files()
	must(t, c.join(a, false, true))
	c.up()
	same(t, list...)
	if c.node.own.Pin == was.Pin {
		t.Error("it came back with the key of before")
	}
	if err := (&peers{own: was}).ask(context.Background(), a.node.own, "GET", "/v1/status", nil, nil); err == nil {
		t.Error("the key of before is good")
	}
	until(t, "it is on record that it gave up what it had", func() bool { return strings.Contains(a.log(), `"cluster.discard"`) })
	until(t, "nothing is left of what was written anew", func() bool {
		left, err := os.ReadDir(c.dir)
		must(t, err)
		return !slices.ContainsFunc(left, func(f os.DirEntry) bool { return strings.HasSuffix(f.Name(), ".new") })
	})
}

// Whoever took a member over cannot fill the disks of all with records, nor
// say what only the leader does.
func TestRecordsAreLimited(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	b := others(a, list)[0]
	ask := func(action string) error {
		return b.node.peers.ask(context.Background(), a.node.own, "POST", "/v1/record", audit.Event{Actor: "x", Action: action, Outcome: audit.OutcomeOK}, nil)
	}
	for _, action := range []string{"cluster.remove", "vault.read", "account.approve", "cluster.join", ""} {
		if err := ask(action); err == nil {
			t.Errorf("%q was recorded for a member that does not lead", action)
		}
	}
	n := 0
	for range recordsAtOnce + 60 {
		if ask("api.denied") == nil {
			n++
		}
	}
	if n < recordsAtOnce-10 || n > recordsAtOnce+30 {
		t.Errorf("%d records at once", n)
	}
	if c := strings.Count(a.log(), `"cluster.records.refused"`); c != 1 {
		t.Errorf("that they were too many is on record %d times", c)
	}
	big := audit.Event{Actor: "x", Action: "api.denied", Outcome: audit.OutcomeOK, Detail: map[string]string{"x": strings.Repeat("x", maxRecord)}}
	if err := others(a, list)[1].node.peers.ask(context.Background(), a.node.own, "POST", "/v1/record", big, nil); err == nil {
		t.Error("a record of any size was made")
	}
}

// waits has something wait to be recorded at a key node that is down.
func (b *box) waits(list ...audit.Event) {
	b.t.Helper()
	log, err := openLog(filepath.Join(b.dir, fileLog))
	must(b.t, err)
	must(b.t, log.update(func(tx *bolt.Tx) error { return writeMeta(tx, keyNotes, list) }))
	must(b.t, log.Close())
}

// breakOff leaves a promotion of the key node, which is down, at one of its
// steps, as a crash does.
func (b *box) breakOff(step string, ev audit.Event) {
	b.t.Helper()
	b.files()
	cfg := b.config()
	log, err := openLog(filepath.Join(b.dir, fileLog))
	must(b.t, err)
	p := promotion{Event: ev, At: time.Now()}
	must(b.t, log.update(func(tx *bolt.Tx) error { return writeMeta(tx, keyPromote, p) }))
	for _, s := range []struct {
		name string
		do   func() error
	}{
		{"asked", func() error { return nil }},
		{"drained", func() error { return drain(cfg, log) }},
		{"counted", func() error {
			last, _ := b.audit.Head()
			p.Next = last + 1
			return log.update(func(tx *bolt.Tx) error { return writeMeta(tx, keyPromote, p) })
		}},
		{"recorded", func() error {
			due, err := p.due(log, b.audit)
			if err != nil {
				return err
			}
			for _, ev := range append(due, p.Event) {
				if _, err := b.audit.Append(ev); err != nil {
					return err
				}
			}
			return nil
		}},
		{"no place", func() error { return b.store.ForgetPlace() }},
	} {
		must(b.t, s.do())
		if s.name == step {
			break
		}
	}
	must(b.t, log.Close()) // the power is gone here
	b.store.Close()
	b.audit.Close()
}

// A crash between any two steps of a promotion leaves a key node that
// starts, waits, and can be promoted again. It may be the last one there is.
func TestPromoteAfterCrash(t *testing.T) {
	for _, step := range []string{"asked", "drained", "counted", "recorded", "no place"} {
		t.Run(step, func(t *testing.T) {
			list := three(t)
			a := leader(t, list...)
			for i := range 5 {
				must(t, a.put(fmt.Sprint("k", i), "1"))
			}
			same(t, list...)
			b := others(a, list)[0]
			for _, x := range list {
				x.down()
			}
			b.waits(audit.Event{Actor: "root", Action: "sys.seal", Target: "waited", Outcome: audit.OutcomeOK})
			ev := audit.Event{Actor: "root", Action: "cluster.promote", Outcome: audit.OutcomeOK, Detail: map[string]string{"reason": "first"}}
			b.breakOff(step, ev)
			for range 2 {
				b.again()
				until(t, "it waits", func() bool { return errors.Is(b.node.Halted(), ErrUnfinished) })
				if b.put("k4", "2") == nil {
					t.Error("it works")
				}
				b.down()
			}
			b.files()
			ev.Detail = map[string]string{"reason": "second"}
			must(t, Promote(b.config(), ev))
			b.up()
			leader(t, b)
			// The first one is on record as done if it had got that far.
			first := 0
			if step == "recorded" || step == "no place" {
				first = 1
			}
			for text, want := range map[string]int{`"cluster.promote"`: first + 1, `"cluster.promote.unfinished"`: 1, `"waited"`: 1, `"second"`: 1, `"first"`: first + 1} {
				if n := strings.Count(b.log(), text); n != want {
					t.Errorf("%d records of %s, want %d", n, text, want)
				}
			}
			if b.get("k4") != "1" {
				t.Error("something was lost")
			}
			must(t, b.put("k4", "2"))
			b.down()
			b.again()
			leader(t, b)
			if b.get("k4") != "2" {
				t.Error("it does not go on from there")
			}
		})
	}
}

// What was deleted while a member was away does not stay in its replicated
// log, and the list it goes by is the one of now.
func TestCopyReplacesTheLog(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	c := others(a, list)[0]
	secret := []byte("a-value-that-has-to-go")
	must(t, a.put("k", string(secret)))
	same(t, list...)
	c.down()
	must(t, a.store.Update(func(tx *storage.Tx) error { return tx.Delete(storage.BucketVault, "k") }))
	d := newBox(t, "kms-us-01")
	must(t, d.join(a, true))
	d.up()
	all := append(others(c, list), d)
	same(t, all...)
	last, err := c0last(c)
	must(t, err)
	until(t, "the leader has no entries for it any more", func() bool {
		if err := a.node.raft.Snapshot().Error(); err != nil && !errors.Is(err, raft.ErrNothingNewToSnapshot) {
			t.Logf("%v", err)
		}
		must(t, a.put("x", "1"))
		first, err := a.node.log.FirstIndex()
		must(t, err)
		return first > last+1
	})
	c.again()
	all = append(all, c)
	same(t, all...)
	want, err := a.node.log.roll()
	must(t, err)
	got, err := c.node.log.roll()
	must(t, err)
	if len(got.Members) != len(want.Members) {
		t.Errorf("it goes by a list of %d, not %d", len(got.Members), len(want.Members))
	}
	until(t, "the value is nowhere", func() bool {
		must(t, c.node.Scrub())
		for _, f := range []string{fileLog, "kms.db", fileCopy} {
			raw, err := os.ReadFile(filepath.Join(c.dir, f))
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatal(err)
			}
			// A change is JSON in the log, a value in it base64.
			if bytes.Contains(raw, secret) || bytes.Contains(raw, []byte("YS12YWx1ZS10aGF0LWhhcy10by1nb")) {
				return false
			}
		}
		return true
	})
	left, err := os.ReadDir(c.dir)
	must(t, err)
	for _, f := range left {
		if strings.Contains(f.Name(), "copy") || strings.HasSuffix(f.Name(), ".new") {
			t.Errorf("%s was left", f.Name())
		}
	}
}

func c0last(c *box) (uint64, error) {
	log, err := openLog(filepath.Join(c.dir, fileLog))
	if err != nil {
		return 0, err
	}
	defer log.Close()
	return log.LastIndex()
}

// A leader that cannot write its own audit log says that it does not know,
// not that nothing was done: the others have the record. That nobody acted
// on it is put on record too.
func TestLeaderCannotWrite(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	rest := others(a, list)
	same(t, list...)
	a.audit.Close()
	_, err := a.audit.Append(audit.Event{Actor: "x", Action: "secret.read", Target: "dev-1", Outcome: audit.OutcomeOK})
	if !errors.Is(err, storage.ErrUnsettled) {
		t.Errorf("it says: %v", err)
	}
	until(t, "the others have it", func() bool { return strings.Contains(rest[0].log(), `"secret.read"`) })
	leader(t, rest...)
	until(t, "and that it was not done", func() bool { return strings.Contains(rest[0].log(), `"cluster.not-done"`) })
}

// The same for a change, even one that comes right after what it could not
// write.
func TestChangeAfterHalt(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	b := others(a, list)[0]
	same(t, list...)
	stop := a.node.f.stop
	a.node.f.stop = func(err error) { time.Sleep(300 * time.Millisecond); stop(err) }
	err := a.store.Update(func(tx *storage.Tx) error {
		if err := tx.Put(storage.BucketVault, "k", []byte("new")); err != nil {
			return err
		}
		a.audit.Close()
		go a.audit.Append(audit.Event{Actor: "somebody else", Action: "x", Outcome: audit.OutcomeOK})
		until(t, "it stopped", func() bool { return a.node.Halted() != nil })
		return nil
	})
	if err == nil {
		t.Fatal("it says that it was done")
	}
	time.Sleep(time.Second)
	if b.get("k") == "new" && !errors.Is(err, storage.ErrInDoubt) && !errors.Is(err, storage.ErrUnsettled) {
		t.Errorf("the others have it, and it says: %v", err)
	}
}

// A disk that did not confirm the replicated log is not trusted: what is on
// it is known after the next start.
func TestLogNotConfirmed(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	same(t, list...)
	var once atomic.Bool
	was := a.node.log.commit
	a.node.log.mu.Lock()
	a.node.log.commit = func(tx *bolt.Tx) error {
		var err error
		if was != nil {
			err = was(tx)
		} else {
			err = tx.Commit()
		}
		if once.CompareAndSwap(false, true) {
			for _, b := range list {
				b.w.set(true)
			}
			return errors.Join(err, errors.New("fdatasync: input/output error"))
		}
		return err
	}
	a.node.log.mu.Unlock()
	if _, err := a.audit.Append(audit.Event{Actor: "x", Action: "secret.read", Outcome: audit.OutcomeOK}); !errors.Is(err, storage.ErrUnsettled) {
		t.Errorf("it says: %v", err)
	}
	until(t, "it stops", func() bool { return a.node.Halted() != nil && a.store.InDoubt() })
}

// A line that was made for another place does not stop the cluster.
func TestStaleLine(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	term := a.node.leads()
	for _, other := range []uint64{0, term - 1, term + 1} {
		seq, _ := a.audit.Head()
		line, err := json.Marshal(audit.Entry{Seq: seq + 1, Actor: "x", Action: "secret.read", Outcome: audit.OutcomeOK})
		must(t, err)
		if err := (inLog{a.node}).Propose(other, line, audit.Event{}); err == nil {
			t.Errorf("a line of term %d was taken in term %d", other, term)
		}
	}
	must(t, a.put("k", "1"))
	same(t, list...)
}

// After its part in the cluster ended, a key node writes nothing: it would
// be there and nowhere else, and it could not follow any more.
func TestNothingAfterRun(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	same(t, list...)
	a.stop()
	<-a.done
	a.stop = nil
	was := a.log()
	if err := a.put("k", "alone"); err == nil {
		t.Error("the store took a change")
	}
	if _, err := a.audit.Append(audit.Event{Actor: "x", Action: "late", Outcome: audit.OutcomeOK}); err == nil {
		t.Error("the audit log took a record")
	}
	if a.log() != was {
		t.Error("something was written")
	}
	a.down()
	a.again()
	must(t, leader(t, list...).put("k", "1"))
	same(t, list...)
}

// What happened at a member that nobody could be told of is on its disk
// until somebody can.
func TestLaterIsKept(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	rest := others(a, list)
	c := rest[0]
	a.down()
	rest[1].down()
	until(t, "nobody leads", func() bool { _, ok := c.node.Leader(); return !ok })
	if !c.audit.Later(audit.Event{Actor: "root", Action: "sys.seal", Target: "", Outcome: audit.OutcomeOK}) {
		t.Fatal("it does not keep it")
	}
	c.down()
	c.again()
	a.again()
	rest[1].again()
	leader(t, list...)
	until(t, "it is on record", func() bool { return strings.Contains(a.log(), `"sys.seal"`) })
	same(t, list...)
	if !strings.Contains(a.log(), `"happened"`) {
		t.Error("when it happened is not")
	}
	time.Sleep(1500 * time.Millisecond)
	if n := strings.Count(a.log(), `"sys.seal"`); n != 1 {
		t.Errorf("%d times", n)
	}
}

// Only what was certainly given to nobody was not done. What a change of
// the members came to is not known when the lead is lost over it.
func TestUndecided(t *testing.T) {
	for _, err := range []error{raft.ErrNotLeader, raft.ErrEnqueueTimeout, raft.ErrLeadershipTransferInProgress} {
		if got := undecided(err); !errors.Is(got, ErrNotLeader) || storage.Undone("cluster.join", got) != "cluster.join.reverted" {
			t.Errorf("%v: %v", err, got)
		}
	}
	for _, err := range []error{raft.ErrLeadershipLost, raft.ErrRaftShutdown, raft.ErrAbortedByRestore, errors.New("something new")} {
		if got := undecided(err); !errors.Is(got, storage.ErrUnsettled) || storage.Undone("cluster.join", got) != "cluster.join.in-doubt" {
			t.Errorf("%v: %v", err, got)
		}
	}
	if undecided(nil) != nil {
		t.Error("nothing went wrong")
	}
}

// Stopping does not wait for a leader that is not there.
func TestStopsAtOnce(t *testing.T) {
	list := three(t)
	leader(t, list...)
	list[0].down()
	list[1].down()
	c := list[2]
	until(t, "nobody leads", func() bool { _, ok := c.node.Leader(); return !ok && !c.node.IsLeader() })
	c.audit.Later(audit.Event{Actor: "root", Action: "sys.seal", Outcome: audit.OutcomeOK})
	from := time.Now()
	c.down()
	if d := time.Since(from); d > quick.forward {
		t.Errorf("it took %v", d)
	}
}

// Whoever takes the key nodes down one after the other goes by the status:
// it says how they are, not how they were at the last look.
func TestStatusIsOfNow(t *testing.T) {
	was := quick
	quick.look = 2 * time.Second
	defer func() { quick = was }()
	list := three(t)
	a := leader(t, list...)
	b := others(a, list)[0]
	of := func() Seen {
		for _, m := range a.node.View(context.Background()).Members {
			if m.Name == b.name {
				return m
			}
		}
		t.Fatal("it is no member")
		return Seen{}
	}
	until(t, "it was looked at", func() bool { return of().Status != nil })
	if s := of(); s.Trouble != "" || s.Status.Sealed {
		t.Fatalf("%+v", s)
	}
	b.sealed.Store(true)
	if s := of(); !s.Status.Sealed {
		t.Error("it is said to be unsealed")
	}
	b.down()
	if s := of(); s.Trouble != EventAway {
		t.Errorf("it is said to be there: %+v", s)
	}
}

// anew takes a member out and has it join again with nothing it had.
func (b *box) anew(l *box) {
	b.t.Helper()
	until(b.t, b.name+" is out", func() bool { return l.node.Remove(b.name) == nil })
	b.down()
	b.files()
	must(b.t, b.join(l, false, true))
	b.up()
}

func voters(l *box) (n int) {
	r, _ := l.node.log.roll()
	for _, m := range r.Members {
		if m.Voter {
			n++
		}
	}
	return n
}

// moved hands the lead to another one and returns that.
func moved(t *testing.T, from *box, rest ...*box) *box {
	t.Helper()
	until(t, "handed over", func() bool { _, err := from.node.HandOver(""); return err == nil })
	return leader(t, rest...)
}

// The key node the cluster began with is taken out and comes back. The copy
// it is given is from when it was the only one, under its old key: it must
// not take that for itself, and lead beside the one that does.
func TestFounderComesBack(t *testing.T) {
	list := three(t)
	a := list[0]
	same(t, list...)
	if leader(t, list...) != a {
		t.Fatal("the first one does not lead")
	}
	b := moved(t, a, list[1:]...)
	a.anew(b)
	until(t, "it votes again", func() bool {
		if a.leading.Load() && b.leading.Load() {
			t.Fatal("two lead")
		}
		return voters(b) == 3
	})
	must(t, b.put("k", "at the one that leads"))
	same(t, list...)
	if a.get("k") != "at the one that leads" {
		t.Error("it does not follow")
	}

	// Not even with nobody there to tell it more.
	c := newBox(t, "kms-kr-09")
	must(t, Begin(c.config()))
	c.up()
	leader(t, c)
	c.down()
	c.files()
	log, err := openLog(filepath.Join(c.dir, fileLog))
	must(t, err)
	own, err := newOwn(c.dir, c.name)
	must(t, err)
	must(t, log.update(func(tx *bolt.Tx) error { return tx.Bucket(bucketMeta).Put(keyOwn, []byte(own.Pin)) }))
	must(t, log.Close())
	c.up()
	time.Sleep(20 * quick.election)
	if c.leading.Load() || c.node.IsLeader() {
		t.Error("it leads by a list that does not name it")
	}
}

// A member has a vote only once it has everything. With one before that,
// the cluster could be left with a majority that knows of no majority.
func TestNoVoteBeforeEverything(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	for i := range 5 {
		must(t, a.put("k", fmt.Sprint(i)))
	}
	m := Member{Name: "kms-kr-09", Address: "127.0.0.1:1", Pin: strings.Repeat("0", 64)}
	full := func(applied uint64) bool {
		a.node.judge(m, Status{Name: m.Name, Local: Local{Initialized: true}, Applied: applied}, nil, time.Now().Add(-time.Minute))
		a.node.mu.Lock()
		defer a.node.mu.Unlock()
		return a.node.view[m.Pin].full
	}
	if full(0) {
		t.Error("one that has nothing has everything")
	}
	if !full(a.node.raft.AppliedIndex()) {
		t.Error("one that has everything does not")
	}
	a.node.judge(m, Status{}, errUnsent, time.Now())
	a.node.mu.Lock()
	if a.node.view[m.Pin].full {
		t.Error("one that does not answer has everything")
	}
	delete(a.node.view, m.Pin)
	a.node.mu.Unlock()

	// One comes back, and the leader is gone the moment it has a vote.
	b, c := others(a, list)[0], others(a, list)[1]
	c.anew(a)
	until(t, "it votes again", func() bool { return voters(a) == 3 })
	a.down()
	must(t, leader(t, b, c).put("k", "after"))
}

// One was taken out while it was off, and those it knew were built anew
// since. None of them has the key it remembers, and still they are there.
func TestRemovedAfterOthersWereBuiltAnew(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	b, c := others(a, list)[0], others(a, list)[1]
	c.down()
	until(t, "it is out", func() bool { return a.node.Remove(c.name) == nil })
	b.anew(a)
	d := newBox(t, "kms-kr-04")
	must(t, d.join(a, false))
	d.up()
	until(t, "three vote", func() bool { return voters(a) == 3 })
	l := moved(t, a, b, d)
	a.anew(l)
	must(t, leader(t, a, b, d).put("k", "after"))
	c.again()
	ctx := context.Background()
	until(t, "it says so", func() bool { return len(c.node.View(ctx).Anew) == 2 })
	if x := c.node.Around(ctx); len(x.Anew) != 2 || len(x.There) != 0 {
		t.Errorf("%+v", x)
	}
}

// The power went during a promotion and is back everywhere, here a moment
// before it is at the others. The one that was to go on alone does not,
// takes no part, and says who had wanted what. Once the others are gone
// for good it can be promoted after all.
func TestBrokenPromotionWaits(t *testing.T) {
	for _, step := range []string{"asked", "counted", "recorded"} {
		t.Run(step, func(t *testing.T) {
			list := three(t)
			a := leader(t, list...)
			b, c := others(a, list)[0], others(a, list)[1]
			must(t, a.put("k", "all"))
			same(t, list...)
			for _, x := range list {
				x.down()
			}
			ev := audit.Event{Actor: "root", Source: "admin socket", Action: "cluster.promote", Outcome: audit.OutcomeOK, Detail: map[string]string{"reason": "fire"}}
			c.waits(audit.Event{Actor: "root", Action: "sys.seal", Target: "waited", Outcome: audit.OutcomeOK})
			c.breakOff(step, ev)
			c.again()
			time.Sleep(50 * time.Millisecond)
			a.again()
			b.again()
			l := leader(t, a, b)
			must(t, l.put("k", "cluster"))
			until(t, "it waits", func() bool { return errors.Is(c.node.Halted(), ErrUnfinished) })
			until(t, "it is on record", func() bool { return strings.Contains(l.log(), `"cluster.promote.unfinished"`) })
			until(t, "what waited is too", func() bool { return strings.Contains(l.log(), `"waited"`) })
			until(t, "it knows that the others were back", func() bool { return strings.Contains(c.node.Halted().Error(), "were there again") })
			if !strings.Contains(l.log(), `"fire"`) || strings.Contains(l.log(), `"cluster.promote"`) {
				t.Error("the record does not say what happened")
			}
			if c.put("k", "alone") == nil || c.leading.Load() {
				t.Error("two originals")
			}
			// It has no vote to give: what it holds may be more than was decided.
			others(l, []*box{a, b})[0].down()
			until(t, "nobody leads", func() bool { return !l.node.IsLeader() })
			time.Sleep(10 * quick.election)
			if a.node.IsLeader() || b.node.IsLeader() {
				t.Error("it voted")
			}
			l.down()
			c.down()
			c.files()
			ev.Detail = map[string]string{"reason": "flood"}
			must(t, Promote(c.config(), ev))
			c.up()
			leader(t, c)
			if c.get("k") != "all" || !strings.Contains(c.log(), `"flood"`) {
				t.Errorf("k = %q", c.get("k"))
			}
			must(t, c.put("k", "alone"))
		})
	}
}

// Two orders were broken off, and then the others are back: both are on
// record there. What waited here still does when this one joins again.
func TestBrokenPromotionsAreTold(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	b, c := others(a, list)[0], others(a, list)[1]
	same(t, list...)
	for _, x := range list {
		x.down()
	}
	ev := audit.Event{Actor: "root", Action: "cluster.promote", Outcome: audit.OutcomeOK, Detail: map[string]string{"reason": "one"}}
	c.breakOff("asked", ev)
	c.again()
	until(t, "it waits", func() bool { return errors.Is(c.node.Halted(), ErrUnfinished) })
	c.down()
	ev.Detail = map[string]string{"reason": "two"}
	c.breakOff("recorded", ev)
	c.again()
	until(t, "it waits", func() bool { return errors.Is(c.node.Halted(), ErrUnfinished) })
	c.down()
	a.again()
	b.again()
	l := leader(t, a, b)
	until(t, "it can be taken out", func() bool { return l.node.CanRemove(c.name) == nil })
	must(t, l.node.Remove(c.name))
	c.files()
	must(t, c.join(l, false, true))
	c.up()
	for _, text := range []string{`"one"`, `"two"`, `"cluster.discard"`} {
		until(t, text+" is on record", func() bool { return strings.Contains(l.log(), text) })
	}
	if strings.Contains(l.log(), `"cluster.promote"`) {
		t.Error("it is said to have been promoted")
	}
}

// Something else got into the log between two steps. What waited is not
// taken for recorded because of that, nor recorded twice.
func TestDueIsCompared(t *testing.T) {
	b := newBox(t, "kms-kr-01")
	must(t, Begin(b.config()))
	seal := func(at string) audit.Event {
		return audit.Event{Actor: "root", Action: "sys.seal", Outcome: audit.OutcomeOK, Detail: map[string]string{"happened": at}}
	}
	b.waits(seal("1"), seal("2"), seal("3"))
	log, err := openLog(filepath.Join(b.dir, fileLog))
	must(t, err)
	defer log.Close()
	_, err = b.audit.Append(seal("1"))
	must(t, err)
	last, _ := b.audit.Head()
	p := promotion{Next: last + 1}
	for _, ev := range []audit.Event{{Actor: "x", Action: "other"}, seal("2")} {
		_, err := b.audit.Append(ev)
		must(t, err)
	}
	due, err := p.due(log, b.audit)
	if err != nil || len(due) != 2 || due[0].Detail["happened"] != "1" || due[1].Detail["happened"] != "3" {
		t.Errorf("%+v %v", due, err)
	}
	p.Next = last + 10
	if due, err := p.due(log, b.audit); err == nil {
		t.Errorf("entries are missing, and it says %+v", due)
	}
}

// It does not even take part while it starts: what it is sent then would be
// between what it had and what it records itself.
func TestBrokenPromotionIsApart(t *testing.T) {
	list := three(t)
	a := leader(t, list...)
	b, c := others(a, list)[0], others(a, list)[1]
	same(t, list...)
	c.down()
	c.breakOff("asked", audit.Event{Actor: "root", Action: "cluster.promote", Outcome: audit.OutcomeOK})
	must(t, leader(t, a, b).put("k", "cluster"))
	c.files()
	cfg := c.config()
	var err error
	cfg.ln, err = net.Listen("tcp", c.addr)
	must(t, err)
	n, err := Open(cfg)
	must(t, err)
	was, err := n.log.LastIndex()
	must(t, err)
	time.Sleep(20 * quick.election)
	if is, err := n.log.LastIndex(); err != nil || is != was {
		t.Errorf("it was given entries %d to %d: %v", was+1, is, err)
	}
	// It does say how it is.
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if err := leader(t, a, b).node.peers.ask(ctx, n.own, "GET", "/v1/status", nil, nil); err != nil {
		t.Error(err)
	}
	ended, end := context.WithCancel(context.Background())
	end()
	n.Run(ended)
	c.store.Close()
	c.audit.Close()
	c.store = nil
}

// What has happened is never said not to have been done, whoever records it
// and whatever goes wrong then.
func TestHappenedStays(t *testing.T) {
	seal := audit.Event{Actor: "root", Source: "admin socket", Action: "sys.seal", Outcome: audit.OutcomeOK, Happened: true}
	for name, do := range map[string]func(a, b *box){
		"at another one": func(a, b *box) {
			// As kms.Core.Seal does.
			if _, err := b.audit.Append(seal); err != nil {
				b.audit.Later(seal)
			}
		},
		"waited at another one": func(a, b *box) { b.audit.Later(seal) },
		"waited at the leader":  func(a, b *box) { a.audit.Later(seal) },
	} {
		t.Run(name, func(t *testing.T) {
			list := three(t)
			a := leader(t, list...)
			b, c := others(a, list)[0], others(a, list)[1]
			same(t, list...)
			a.audit.Close() // it takes nothing any more, and the others do
			do(a, b)
			until(t, "it is on record", func() bool { return strings.Contains(c.log(), `"sys.seal"`) })
			time.Sleep(4 * time.Second)
			if strings.Contains(c.log(), `"cluster.not-done"`) {
				t.Errorf("it is said not to have been done:\n%s", c.log())
			}
			if n := strings.Count(c.log(), `"sys.seal"`); n > 2 {
				t.Errorf("%d records of it", n)
			}
		})
	}
}

// Whoever comes in is given the list that was decided, and not a later one
// that may never be.
func TestListAsDecided(t *testing.T) {
	b := newBox(t, "kms-kr-01")
	must(t, Begin(b.config()))
	log, err := openLog(filepath.Join(b.dir, fileLog))
	must(t, err)
	defer log.Close()
	pin := func(c string) string { return strings.Repeat(c, 64) }
	entry := func(i uint64, names ...string) *raft.Log {
		var c raft.Configuration
		for j, name := range names {
			m := Member{Name: name, Address: fmt.Sprintf("10.0.0.%d:8201", j+1), Pin: pin(fmt.Sprint(j))}
			c.Servers = append(c.Servers, raft.Server{ID: m.id(), Address: m.target()})
		}
		return &raft.Log{Index: i, Term: 1, Type: raft.LogConfiguration, Data: raft.EncodeConfiguration(c)}
	}
	must(t, log.StoreLogs([]*raft.Log{entry(2, "a", "b"), entry(3, "a"), {Index: 4, Term: 1, Type: raft.LogNoop}}))
	if r, err := log.roll(); err != nil || r.Index != 3 || len(r.Members) != 1 {
		t.Errorf("the last one: %+v %v", r, err)
	}
	if r, err := log.rollAt(2); err != nil || r.Index != 2 || len(r.Members) != 2 || r.Members[1].Name != "b" {
		t.Errorf("the one that was decided: %+v %v", r, err)
	}
	if r, err := log.rollAt(1); err != nil || len(r.Members) != 1 || r.Members[0].Name != b.name {
		t.Errorf("the one it began with: %+v %v", r, err)
	}
	for _, i := range []uint64{4, 5} {
		if r, err := log.rollAt(i); err == nil {
			t.Errorf("entry %d is a list: %+v", i, r)
		}
	}
}

// One that stopped following has to be heard although another one takes its
// connection and then says nothing.
func TestHeardBesideASilentOne(t *testing.T) {
	list := three(t)
	first := list[0]
	l := leader(t, list...)
	if l == first {
		l = moved(t, first, list[1:]...)
	}
	s := newBox(t, "kms-us-01")
	must(t, s.join(l, true))
	s.up()
	same(t, append(list, s)...)
	s.node.f.halt(errors.New("test: it cannot follow"))
	until(t, "it stopped", func() bool { return s.node.Halted() != nil })
	first.w.set(true)
	defer first.w.set(false)
	l = leader(t, list[1:]...)
	s.audit.Later(audit.Event{Actor: "root", Action: "sys.seal", Target: "late", Outcome: audit.OutcomeOK})
	until(t, "it is on record", func() bool { return strings.Contains(l.log(), `"late"`) })
}

// What has happened is not called undone because its record was in doubt,
// and it is recorded once.
func TestOwed(t *testing.T) {
	ev := audit.Event{Actor: "root", Source: "admin socket", Action: "sys.seal", Outcome: audit.OutcomeOK}
	e := audit.Entry{Seq: 7, Hash: "h", Actor: "root", Source: "admin socket", Action: "sys.seal", Outcome: audit.OutcomeOK}
	n := &Node{owed: []owing{{Entry: audit.Entry{Action: "key.create"}, fresh: true}, {Entry: e, fresh: true}}, wake: make(chan struct{}, 1)}
	box := newBox(t, "kms-kr-01")
	must(t, Begin(box.config()))
	log, err := openLog(filepath.Join(box.dir, fileLog))
	must(t, err)
	defer log.Close()
	n.log, n.cfg = log, Config{Logf: t.Logf}
	happened := ev
	happened.Detail = map[string]string{"happened": "now"}
	n.later(happened)
	if len(n.notes) != 0 || n.owed[0].Happened != nil || n.owed[1].Happened == nil {
		t.Fatalf("%+v %+v", n.notes, n.owed)
	}
	// Another one later is another one.
	n.later(happened)
	if len(n.notes) != 1 {
		t.Errorf("a second one does not wait: %+v", n.notes)
	}
	n.notes = nil
	other := ev
	other.Action = "sys.unseal"
	n.later(other)
	if len(n.notes) != 1 {
		t.Error("what was not under way does not wait")
	}
	var kept *[]owing
	must(t, log.view(func(tx *bolt.Tx) error { return readMeta(tx, keyOwed, &kept) }))
	if kept == nil || len(*kept) != 2 || (*kept)[1].Happened == nil {
		t.Errorf("on the disk: %+v", kept)
	}
	for _, x := range []struct {
		happened, there bool
		want            string
	}{{false, false, ""}, {false, true, "cluster.not-done"}, {true, false, "sys.seal"}, {true, true, ""}} {
		o := owing{Entry: e}
		if x.happened {
			o.Happened = &ev
		}
		got := ""
		if ev := o.settle(x.there); ev != nil {
			got = ev.Action
		}
		if got != x.want {
			t.Errorf("%+v: %q", x, got)
		}
	}
}

// The key stays if what goes with it is in its place, whatever goes wrong
// after that.
func TestKeyStaysWithItsLog(t *testing.T) {
	b := newBox(t, "kms-kr-01")
	if begunWith(b.dir, "x") {
		t.Error("there is none yet")
	}
	must(t, Begin(b.config()))
	own, err := LoadOwn(b.dir, b.name)
	must(t, err)
	if !begunWith(b.dir, own.Pin) || begunWith(b.dir, "x") {
		t.Error("it cannot tell whose log it is")
	}
}

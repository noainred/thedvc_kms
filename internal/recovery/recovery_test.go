package recovery_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/backup"
	"github.com/noainred/thedvc_kms/internal/depot"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/recovery"
	"github.com/noainred/thedvc_kms/internal/storage"
	"github.com/noainred/thedvc_kms/internal/stream"
)

var tester = kms.Actor{Name: "tester", Source: "test"}

const secret = "a password nobody may see"

// server is a recovery server on this machine.
type server struct {
	t    *testing.T
	dir  string
	addr string
	free int64
	own  depot.Own
	stop func()
	srv  *depot.Server

	mu sync.Mutex
}

func newServer(t *testing.T) *server {
	s := &server{t: t, dir: t.TempDir(), free: 1 << 40, addr: "127.0.0.1:0"}
	s.start()
	t.Cleanup(func() { s.stop() })
	return s
}

func (s *server) start() {
	s.t.Helper()
	d, err := depot.Open(depot.Config{Dir: s.dir, Keep: 30 * 24 * time.Hour, MinFree: 1 << 20, Logf: s.t.Logf,
		Free: func(string) (int64, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.free, nil }})
	if err != nil {
		s.t.Fatal(err)
	}
	if s.own, err = depot.LoadOwn(s.dir, "recovery-1"); err != nil {
		s.t.Fatal(err)
	}
	if s.srv, err = depot.NewServer(d, s.own, "recovery-1"); err != nil {
		s.t.Fatal(err)
	}
	var ln net.Listener
	for range 50 { // the port may take a moment to be free again
		if ln, err = net.Listen("tcp", s.addr); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		s.t.Fatal(err)
	}
	s.addr = ln.Addr().String()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.srv.Serve(ctx, ln) }()
	s.stop = func() { stop(); <-done; d.Close(); s.stop = func() {} }
}

func (s *server) room(n int64) { s.mu.Lock(); s.free = n; s.mu.Unlock() }

func (s *server) code() string {
	s.t.Helper()
	c, _, err := depot.NewPairing(s.dir, s.own, time.Now())
	if err != nil {
		s.t.Fatal(err)
	}
	return c.String()
}

func (s *server) state() stream.State { return s.srv.Depot().State(false) }

// node is a key node, as far as this is concerned.
type node struct {
	t      *testing.T
	dir    string
	store  *storage.Store
	log    *audit.Log
	core   *kms.Core
	link   *recovery.Link
	shares [][]byte
	stop   func()

	mu   sync.Mutex
	told []recovery.Notice
	skew time.Duration
	fail error  // of whole copies
	of   string // the stream they say they are of, if not the right one
	anew string // why the stream does not go on
}

func newNode(t *testing.T) *node {
	t.Helper()
	n := &node{t: t, dir: t.TempDir()}
	n.open()
	var err error
	if n.shares, err = n.core.Init(tester, 5, 3); err != nil {
		t.Fatal(err)
	}
	n.unseal()
	if _, err := n.core.PutSecret(tester, "stg-01", "root", "password", []byte(secret)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.close() })
	return n
}

func (n *node) now() time.Time { n.mu.Lock(); defer n.mu.Unlock(); return time.Now().Add(n.skew) }

func (n *node) later(d time.Duration) { n.mu.Lock(); n.skew += d; n.mu.Unlock() }

func (n *node) open() {
	n.t.Helper()
	var err error
	if n.store, err = storage.Open(filepath.Join(n.dir, "kms.db")); err != nil {
		n.t.Fatal(err)
	}
	if n.log, err = audit.Open(filepath.Join(n.dir, "audit.log")); err != nil {
		n.t.Fatal(err)
	}
	if n.core, err = kms.New(kms.Config{Store: n.store, Audit: n.log, Region: "kr", Now: n.now}); err != nil {
		n.t.Fatal(err)
	}
	bcfg := backup.Config{Store: n.store, Audit: n.log, Core: n.core, Conf: []byte("{}"), Version: "1", Now: n.now}
	n.link, err = recovery.New(recovery.Config{Store: n.store, Audit: n.log, Core: n.core, Version: "1", Work: n.dir, Logf: n.t.Logf, Now: n.now, Anew: n.anew,
		Whole: func(path string) (recovery.Whole, error) {
			n.mu.Lock()
			fail, of := n.fail, n.of
			n.mu.Unlock()
			if fail != nil {
				return recovery.Whole{}, fail
			}
			m, err := backup.Whole(path, bcfg)
			if of != "" {
				m.Stream = of
			}
			return recovery.Whole{Made: m.Created, Set: m.Set, Seq: m.AuditSeq, Stream: m.Stream}, err
		},
		Tell: func(_ kms.Actor, w recovery.Notice) { n.mu.Lock(); n.told = append(n.told, w); n.mu.Unlock() }})
	if err != nil {
		n.t.Fatal(err)
	}
	n.link.Hurry()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); n.link.Run(ctx) }()
	n.stop = func() { stop(); <-done; n.stop = func() {} }
}

func (n *node) close() {
	n.stop()
	n.core.Seal(tester)
	n.store.Close()
	n.log.Close()
}

func (n *node) unseal() {
	n.t.Helper()
	for _, s := range n.shares[:3] {
		if _, err := n.core.Unseal(tester, bytes.Clone(s)); err != nil {
			n.t.Fatal(err)
		}
	}
}

func (n *node) pair(s *server) {
	n.t.Helper()
	if name, err := n.link.Set(context.Background(), tester, s.addr, s.code(), "a new server", "approver@corp.example"); err != nil || name != "recovery-1" {
		n.t.Fatalf("%q, %v", name, err)
	}
}

func (n *node) status() recovery.Status {
	n.t.Helper()
	st, err := n.link.Status()
	if err != nil {
		n.t.Fatal(err)
	}
	return st
}

// until waits for something to come true.
func until(t *testing.T, what string, fn func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if fn() {
			return
		}
	}
	t.Fatalf("still not: %s", what)
}

// synced waits until the recovery server has everything.
func (n *node) synced(s *server) {
	n.t.Helper()
	until(n.t, "everything is there", func() bool {
		st, there := n.status(), s.state()
		seq, _ := n.log.Head()
		var head uint64
		n.store.View(func(tx *storage.Tx) error { head, _ = tx.Journal(); return nil })
		return st.Linked && st.Confirm == "" && st.Waiting == 0 && there.Stream == st.Stream && there.Audit.Number == seq && there.Change.Number == head
	})
}

func (n *node) notices() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	var s []string
	for _, w := range n.told {
		s = append(s, strings.TrimSuffix(w.What+":"+w.Reason, ":"))
	}
	return strings.Join(s, " ")
}

func (n *node) put(key, value string) {
	n.t.Helper()
	if err := n.store.Update(func(tx *storage.Tx) error {
		if _, err := n.log.Append(audit.Event{Actor: "x", Action: "account.test", Target: key, Outcome: audit.OutcomeOK}); err != nil {
			return err
		}
		return tx.Put(storage.BucketAccounts, key, []byte(value))
	}); err != nil {
		n.t.Fatal(err)
	}
}

func (n *node) audit() string {
	n.t.Helper()
	b, err := os.ReadFile(filepath.Join(n.dir, "audit.log"))
	if err != nil {
		n.t.Fatal(err)
	}
	return string(b)
}

// restored puts a key node together from what the recovery server has.
func restored(t *testing.T, s *server, shares [][]byte, until time.Time) (*node, backup.Restored) {
	t.Helper()
	var out bytes.Buffer
	if _, err := depot.Export(&out, s.dir, depot.Pick{Until: until}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	res, err := restore(dir, &out, shares, false)
	if err != nil {
		t.Fatal(err)
	}
	n := &node{t: t, dir: dir, shares: shares}
	n.open()
	t.Cleanup(func() { n.close() })
	return n, res
}

func restore(dir string, from io.Reader, shares [][]byte, check bool) (backup.Restored, error) {
	return backup.Restore{From: from, Name: "x", DataDir: dir, AuditDir: dir, Region: "kr", Check: check,
		Shares: func(h backup.Header) ([][]byte, error) {
			var three [][]byte
			for _, s := range shares[1 : 1+h.Threshold] {
				three = append(three, bytes.Clone(s))
			}
			return three, nil
		}}.Do()
}

// contents is what a key node holds, but for what a restore changes.
func (n *node) contents(also ...string) string {
	n.t.Helper()
	var b strings.Builder
	n.store.View(func(tx *storage.Tx) error {
		for _, bucket := range []string{storage.BucketSys, storage.BucketAccounts, storage.BucketNodes} {
			tx.ForEach(bucket, func(k string, v []byte) error { fmt.Fprintf(&b, "%s/%s=%x\n", bucket, k, v); return nil })
		}
		return nil
	})
	return b.String()
}

func TestEverythingIsThere(t *testing.T) {
	s, n := newServer(t), newNode(t)
	if err := n.link.Ready(); err == nil {
		t.Error("ready without a recovery server")
	}
	n.put("before", "1")
	n.pair(s)
	n.synced(s)
	n.put("after", "2")
	if _, err := n.core.CreateKey(tester, "app-1", kms.TypeAES); err != nil {
		t.Fatal(err)
	}
	ct, err := n.core.Encrypt(tester, "app-1", []byte("hello"), nil)
	if err != nil {
		t.Fatal(err)
	}
	n.put("after", "3")
	n.synced(s)
	if got := n.notices(); got != "set" {
		t.Errorf("told: %s", got)
	}
	log := n.audit()
	for _, want := range []string{`"action":"recovery.link.set","target":"` + s.addr, `"approver":"approver@corp.example"`, `"action":"recovery.stream.begin"`, `"action":"recovery.copy"`} {
		if !strings.Contains(log, want) {
			t.Errorf("not on record: %s", want)
		}
	}

	// Nothing of it can be read there.
	filepath.WalkDir(s.dir, func(path string, d os.DirEntry, _ error) error {
		if d.IsDir() {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Error(err)
		}
		for _, word := range []string{secret, "account.test", "tester", "app-1", "accounts"} {
			if bytes.Contains(raw, []byte(word)) {
				t.Errorf("%s shows %q", path, word)
			}
		}
		if fi, _ := d.Info(); fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v", path, fi.Mode())
		}
		return nil
	})

	// The disk is gone.
	had := n.contents()
	n.close()
	m, res := restored(t, s, n.shares, time.Time{})
	if res.Stream == nil || res.Stream.Changes < 2 || res.Stream.Entries < 3 || !res.Linked || len(res.Later) != 0 {
		t.Errorf("%+v, %+v", res, res.Stream)
	}
	m.unseal()
	if got := m.contents(); got != had {
		t.Errorf("restored:\n%s\nnot:\n%s", got, had)
	}
	if plain, err := m.core.Decrypt(tester, "app-1", ct, nil); err != nil || string(plain) != "hello" {
		t.Errorf("a key made after the copy: %q, %v", plain, err)
	}
	if got, _, err := m.core.GetSecret(tester, "stg-01", "root", 0, "x"); err != nil || string(got) != secret {
		t.Errorf("%v", err)
	}
	if now := m.audit(); !strings.HasPrefix(now, log[:len(log)-1]) || !strings.Contains(now, `"action":"sys.restore"`) {
		t.Error("the audit log does not go on from the one of before")
	}

	// It goes on sending, to the same server and without a new code, in a
	// stream of its own.
	old := s.state().Stream
	m.synced(s)
	if now := s.state().Stream; now == old {
		t.Error("it goes on in the stream of the one that is gone")
	}
	if got := m.notices(); got != "" {
		t.Errorf("told: %s", got)
	}
	if _, err := depot.Check(s.dir); err != nil {
		t.Error(err)
	}
}

func TestAwayAndBack(t *testing.T) {
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.synced(s)
	first := s.state().Stream

	s.stop()
	n.put("a", "1")
	until(t, "it is noticed", func() bool { return n.status().Problem != "" })
	// A new key waits for the recovery server. Anything else does not.
	if _, err := n.core.CreateKey(tester, "app-1", kms.TypeAES); !errors.Is(err, recovery.ErrUnconfirmed) {
		t.Errorf("a key that is nowhere else: %v", err)
	}
	if _, err := n.core.Key("app-1"); !errors.Is(err, kms.ErrNotFound) {
		t.Errorf("the key is there: %v", err)
	}
	if got := n.notices(); got != "set" {
		t.Errorf("told at once: %s", got)
	}
	n.later(time.Minute)
	until(t, "people are told", func() bool { return n.notices() == "set lost:away" })
	n.later(time.Hour)
	time.Sleep(200 * time.Millisecond)
	if got := n.notices(); got != "set lost:away" {
		t.Errorf("told again after an hour: %s", got)
	}
	n.later(24 * time.Hour)
	until(t, "people are told every day", func() bool { return n.notices() == "set lost:away lost:away" })
	if st := n.status(); st.Waiting == 0 || st.Linked || st.Since.IsZero() {
		t.Errorf("%+v", st)
	}

	s.start()
	n.synced(s)
	until(t, "people are told that it is back", func() bool { return strings.HasSuffix(n.notices(), " back") })
	if now := s.state().Stream; now != first {
		t.Error("another stream, although nothing is missing")
	}
	if _, err := n.core.CreateKey(tester, "app-1", kms.TypeAES); err != nil {
		t.Errorf("a key: %v", err)
	}
	log := n.audit()
	if strings.Count(log, `"action":"recovery.lost"`) != 2 || strings.Count(log, `"action":"recovery.back"`) != 1 {
		t.Error("it is not on record as it was told")
	}

	// Started again, it goes on where it was.
	n.synced(s)
	n.close()
	n.open()
	n.put("while sealed", "1")
	n.unseal()
	n.synced(s)
	if now := s.state().Stream; now != first {
		t.Error("another stream after a restart")
	}
	m, _ := restored(t, s, n.shares, time.Time{})
	if got := m.contents(); got != n.contents() {
		t.Errorf("restored:\n%s\nnot:\n%s", got, n.contents())
	}
}

// Changes made all the time, new keys among them, while the recovery
// server comes and goes: what is restored is what there was.
func TestUnderLoad(t *testing.T) {
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.synced(s)
	var wg sync.WaitGroup
	made := make([][]string, 3)
	for w := range 3 {
		wg.Go(func() {
			for i := range 40 {
				n.put(fmt.Sprintf("w%d/%d", w, i%7), fmt.Sprint(i))
				name := fmt.Sprintf("key-%d-%d", w, i)
				if _, err := n.core.CreateKey(tester, name, kms.TypeAES); err == nil {
					made[w] = append(made[w], name)
				} else if !errors.Is(err, recovery.ErrUnconfirmed) {
					t.Error(err)
				}
				if i%10 == 0 {
					time.Sleep(20 * time.Millisecond)
				}
			}
		})
	}
	wg.Go(func() {
		for range 3 {
			time.Sleep(150 * time.Millisecond)
			s.stop()
			time.Sleep(100 * time.Millisecond)
			s.start()
		}
	})
	wg.Wait()
	n.synced(s)
	all := slices.Concat(made...)
	t.Logf("%d keys made", len(all))
	if len(all) == 0 {
		t.Error("no key was made at all")
	}
	m, _ := restored(t, s, n.shares, time.Time{})
	if got := m.contents(); got != n.contents() {
		t.Error("what was restored is not what there was")
	}
	m.unseal()
	for _, name := range all {
		if _, err := m.core.Key(name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := depot.Check(s.dir); err != nil {
		t.Error(err)
	}
}

// A key that was made is on the recovery server the moment the call
// returns.
func TestAKeyIsNeverOnlyHere(t *testing.T) {
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.synced(s)
	for i := range 5 {
		if _, err := n.core.CreateKey(tester, fmt.Sprintf("app-%d", i), kms.TypeAES); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if _, err := depot.Export(&out, s.dir, depot.Pick{}); err != nil {
			t.Fatal(err)
		}
		keys, err := n.core.ListKeys()
		if err != nil {
			t.Fatal(err)
		}
		if res, err := restore(t.TempDir(), &out, n.shares, true); err != nil || res.Keys != len(keys) {
			t.Fatalf("key %d: %d keys there, %d here: %v", i, res.Keys, len(keys), err)
		}
	}
}

// The recovery server took a key and then the key node could not store it.
func TestTakenThereButNotMadeHere(t *testing.T) {
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.synced(s)
	first := s.state()
	n.store.SetCommit(func(commit func() error) error {
		if s.state().Change.Number > first.Change.Number {
			return errors.New("no room")
		}
		return commit()
	})
	if _, err := n.core.CreateKey(tester, "app-1", kms.TypeAES); err == nil {
		t.Fatal("made on a full disk")
	}
	n.store.SetCommit(func(commit func() error) error { return commit() })
	n.put("a", "1")
	n.synced(s)
	if s.state().Stream == first.Stream {
		t.Error("the stream goes on with a key that is not there")
	}
	m, _ := restored(t, s, n.shares, time.Time{})
	m.unseal()
	if _, err := m.core.Key("app-1"); !errors.Is(err, kms.ErrNotFound) {
		t.Errorf("a key that was never made: %v", err)
	}
	if got := n.notices(); got != "set" {
		t.Errorf("told: %s", got)
	}
}

// The disk of the key node is full for a while: it cannot write down that
// the stream has to begin anew either. Nobody is told that the key node was
// put back to an earlier state.
func TestTakenThereAndTheDiskStaysFull(t *testing.T) {
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.synced(s)
	first := s.state()
	var failed atomic.Int64
	n.store.SetCommit(func(commit func() error) error {
		if s.state().Change.Number > first.Change.Number {
			failed.Add(1)
			return errors.New("no room")
		}
		return commit()
	})
	if _, err := n.core.CreateKey(tester, "app-1", kms.TypeAES); err == nil {
		t.Fatal("made on a full disk")
	}
	until(t, "it is tried again and again", func() bool { return failed.Load() > 6 })
	n.store.SetCommit(func(commit func() error) error { return commit() })
	n.put("a", "1")
	n.synced(s)
	if got := n.notices(); got != "set" {
		t.Errorf("told: %s", got)
	}
	if s.state().Stream == first.Stream {
		t.Error("the stream goes on with a key that is not there")
	}
}

// The recovery server took a key and its answer was lost, so the key was
// not made.
func TestTakenThereAndNotHeard(t *testing.T) {
	s, n := newServer(t), newNode(t)
	p := newSlowNet(t, s.addr)
	if _, err := n.link.Set(context.Background(), tester, p.addr, s.code(), "x", ""); err != nil {
		t.Fatal(err)
	}
	n.synced(s)
	first := s.state()
	lose := func() bool { return s.state().Change.Number > first.Change.Number }
	p.lose.Store(&lose)
	if _, err := n.core.CreateKey(tester, "app-1", kms.TypeAES); !errors.Is(err, recovery.ErrUnconfirmed) {
		t.Fatalf("a key: %v", err)
	}
	if !lose() {
		t.Fatal("it did not arrive; the test shows nothing")
	}
	n.put("a", "1") // takes the number of the change that was not made
	p.lose.Store(nil)
	n.synced(s)
	if got := n.notices(); got != "set" {
		t.Errorf("told: %s", got)
	}
	if s.state().Stream == first.Stream {
		t.Error("the stream goes on with a key that is not there")
	}
	if _, err := n.core.CreateKey(tester, "app-1", kms.TypeAES); err != nil {
		t.Errorf("a key, afterwards: %v", err)
	}
}

// The connection breaks between the answer and the moment the key is made.
func TestTakenThereAndCutOffBeforeItIsMade(t *testing.T) {
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.synced(s)
	first := s.state()
	var once atomic.Bool
	n.store.SetCommit(func(commit func() error) error {
		if s.state().Change.Number > first.Change.Number && once.CompareAndSwap(false, true) {
			n.link.Drop()
			time.Sleep(200 * time.Millisecond)
		}
		return commit()
	})
	if _, err := n.core.CreateKey(tester, "app-1", kms.TypeAES); err != nil {
		t.Fatal(err)
	}
	n.synced(s)
	if got := n.notices(); got != "set" {
		t.Errorf("told: %s", got)
	}
	if s.state().Stream != first.Stream {
		t.Error("another stream began although nothing is missing")
	}
}

func TestFullAndCopies(t *testing.T) {
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.synced(s)
	copied := n.status().Copy
	s.room(1 << 10)
	n.put("a", "1")
	until(t, "it is noticed", func() bool { return strings.Contains(n.status().Problem, "room") })
	n.later(time.Minute)
	until(t, "people are told", func() bool { return n.notices() == "set lost:full" })
	s.room(1 << 40)
	n.synced(s)

	// A whole copy every day.
	n.later(23 * time.Hour)
	n.put("b", "1")
	time.Sleep(300 * time.Millisecond)
	if got := n.status().Copy; !got.Equal(copied) {
		t.Errorf("another copy after 23 hours: %v", got)
	}
	n.mu.Lock()
	n.fail = errors.New("no room for it")
	n.mu.Unlock()
	n.later(time.Hour)
	until(t, "a copy fails", func() bool { return strings.Contains(n.status().Problem, "no room for it") })
	n.put("c", "1")
	until(t, "changes go on", func() bool { return n.status().Waiting == 0 })
	n.later(time.Hour)
	until(t, "people are told", func() bool { return strings.HasSuffix(n.notices(), "lost:copy") })
	n.mu.Lock()
	n.fail = nil
	n.mu.Unlock()
	until(t, "a new copy", func() bool { return n.status().Copy.After(copied) })
	until(t, "people are told that it is back", func() bool { return strings.HasSuffix(n.notices(), "back") })
	all, err := depot.Check(s.dir)
	if err != nil || len(all) != 2 {
		t.Errorf("%d copies: %v", len(all), err)
	}
}

// A new root key: another stream, for the new shares. What was there opens
// with those of before.
func TestRekey(t *testing.T) {
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.synced(s)
	n.put("a", "before")
	n.synced(s)
	then := time.Now()
	time.Sleep(10 * time.Millisecond)
	old := n.shares

	h, err := n.core.BeginRekey(tester, kms.Rekey{Holders: []string{"a@corp.example", "b@corp.example", "c@corp.example", "d@corp.example"}, Threshold: 3, Reason: "x"})
	if err != nil {
		t.Fatal(err)
	}
	var fresh [][]byte
	for i := 1; i <= h.Shares; i++ {
		sh, err := n.core.Share(tester, h.ID, i)
		if err == nil {
			_, err = n.core.ConfirmShare(tester, h.ID, i, sh)
		}
		if err != nil {
			t.Fatal(err)
		}
		fresh = append(fresh, sh)
	}
	if err := n.core.FinishHandover(tester, h.ID, kms.HandoverRekey); err != nil {
		t.Fatal(err)
	}
	n.put("a", "after")
	n.shares = fresh
	until(t, "another stream", func() bool {
		return n.status().Stream != "" && s.state().Stream == n.status().Stream && s.state().Copy != nil
	})
	n.synced(s)

	var out bytes.Buffer
	if _, err := depot.Export(&out, s.dir, depot.Pick{}); err != nil {
		t.Fatal(err)
	}
	if _, err := restore(t.TempDir(), bytes.NewReader(out.Bytes()), old, true); err == nil {
		t.Error("the shares of before open what is there now")
	}
	if m, _ := restored(t, s, fresh, time.Time{}); m.contents() != n.contents() {
		t.Error("what was restored is not what there was")
	}
	m, _ := restored(t, s, old, then)
	if !strings.Contains(m.contents(), fmt.Sprintf("accounts/a=%x", "before")) {
		t.Error("the one of before the change")
	}
}

// The key node is put back to an earlier state behind everybody's back: a
// snapshot of a virtual machine. The recovery server knows better.
func TestPutBack(t *testing.T) {
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.synced(s)
	n.close()
	earlier := map[string][]byte{}
	for _, f := range []string{"kms.db", "audit.log"} {
		b, err := os.ReadFile(filepath.Join(n.dir, f))
		if err != nil {
			t.Fatal(err)
		}
		earlier[f] = b
	}
	n.open()
	n.unseal()
	n.put("locked", "yes")
	n.put("locked", "for good")
	n.synced(s)
	was := s.state()
	n.close()
	for f, b := range earlier {
		if err := os.WriteFile(filepath.Join(n.dir, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	n.told = nil
	n.open()
	n.unseal()
	n.synced(s)
	if got := n.notices(); got != "behind" {
		t.Errorf("told: %s", got)
	}
	if !strings.Contains(n.audit(), `"action":"recovery.behind"`) {
		t.Error("not on record")
	}
	// What was lost here is still there.
	var out bytes.Buffer
	if _, err := depot.Export(&out, s.dir, depot.Pick{Stream: was.Stream}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if _, err := restore(dir, &out, n.shares, false); err != nil {
		t.Fatal(err)
	}
	m := &node{t: t, dir: dir, shares: n.shares}
	m.open()
	defer m.close()
	if !strings.Contains(m.contents(), fmt.Sprintf("accounts/locked=%x", "for good")) {
		t.Error("what was lost is not there")
	}
}

// Two key nodes that are the same one: a copy of its disk was started
// somewhere. One of them has to stop, loudly.
func TestTwoOfThem(t *testing.T) {
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.synced(s)
	n.close()
	other := &node{t: t, dir: t.TempDir(), shares: n.shares}
	for _, f := range []string{"kms.db", "audit.log"} {
		b, _ := os.ReadFile(filepath.Join(n.dir, f))
		os.WriteFile(filepath.Join(other.dir, f), b, 0o600)
	}
	n.told = nil
	n.open()
	n.unseal()
	n.put("mine", "1")
	n.synced(s)
	other.open()
	defer other.close()
	other.unseal()
	other.put("theirs", "1")
	until(t, "one of them stops", func() bool {
		return strings.Contains(n.notices(), "lost:foreign") || strings.Contains(other.notices(), "lost:foreign")
	})
	if _, err := n.core.CreateKey(tester, "app-1", kms.TypeAES); err == nil {
		if _, err := other.core.CreateKey(tester, "app-1", kms.TypeAES); err == nil {
			t.Error("both make keys")
		}
	}
}

// In a cluster another key node goes on where one ended. What that one had
// not sent yet is not there: a new stream begins, once, and says why.
func TestAnotherKeyNodeGoesOn(t *testing.T) {
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.synced(s)
	n.put("one", "1")
	n.synced(s)
	first := n.status().Stream
	n.close()
	n.anew = "another key node may have led in the meantime"
	n.open()
	// Something happened meanwhile that is in no journal here.
	n.unseal()
	n.put("two", "2")
	n.synced(s)
	second := n.status().Stream
	if second == first || second == "" {
		t.Fatalf("the stream went on: %q, %q", first, second)
	}
	n.put("three", "3")
	n.synced(s)
	if got := n.status().Stream; got != second {
		t.Fatalf("one more new stream: %q, %q", second, got)
	}
	if strings.Contains(n.notices(), "behind") || strings.Contains(n.notices(), "foreign") || strings.Contains(n.notices(), "less") {
		t.Errorf("people were told of something that is as it should be: %s", n.notices())
	}
	back, _ := restored(t, s, n.shares, time.Time{})
	if a, b := n.contents(), back.contents(); a != b {
		t.Errorf("what is restored is not the same:\n%s\n%s", a, b)
	}
}

func TestPairing(t *testing.T) {
	s, n := newServer(t), newNode(t)
	ctx := context.Background()
	set := func(node *node, code string) error {
		_, err := node.link.Set(ctx, tester, s.addr, code, "x", "")
		return err
	}
	code := s.code()
	wrong := []byte(code)
	if wrong[5]++; wrong[5] > '7' {
		wrong[5] = 'B'
	}
	for what, c := range map[string]string{"nothing": "", "noise": "ABCDEF", "a letter changed": string(wrong)} {
		if err := set(n, c); !errors.Is(err, kms.ErrInvalid) {
			t.Errorf("%s: %v", what, err)
		}
	}
	// A code that was replaced.
	old := code
	code = s.code()
	if err := set(n, old); err == nil {
		t.Error("a code that was replaced is good")
	}
	// Another server in the place of the right one gets nothing.
	other := newServer(t)
	if _, err := n.link.Set(ctx, tester, other.addr, code, "x", ""); !errors.Is(err, stream.ErrPeer) {
		t.Errorf("another server: %v", err)
	}
	if err := set(n, code); err != nil {
		t.Fatal(err)
	}
	if err := set(n, code); err == nil {
		t.Error("a code is good twice")
	}
	if !strings.Contains(n.audit(), `"action":"recovery.link.set","target":"`+s.addr+`","outcome":"error"`) {
		t.Error("the tries that failed are not on record")
	}
	n.synced(s)

	// Another key node takes its place: this one is not let in any more.
	m := newNode(t)
	if err := set(m, s.code()); err != nil {
		t.Fatal(err)
	}
	m.synced(s)
	n.put("a", "1")
	until(t, "it is refused", func() bool { return n.status().Problem != "" })
	n.later(time.Minute)
	until(t, "people are told", func() bool { return strings.HasSuffix(n.notices(), "lost:refused") })

	// Out of use: nobody asks for a confirmation, nothing waits.
	if err := n.link.Off(tester, "x", ""); err != nil {
		t.Fatal(err)
	}
	if err := n.link.Off(tester, "x", ""); err == nil {
		t.Error("off twice")
	}
	if _, err := n.core.CreateKey(tester, "app-1", kms.TypeAES); err != nil {
		t.Errorf("a key without a recovery server: %v", err)
	}
	until(t, "nothing is wrong", func() bool { st := n.status(); return !st.On && st.Problem == "" })
	if got := n.notices(); !strings.HasSuffix(got, " off") {
		t.Errorf("told: %s", got)
	}

	// A sealed key node cannot be paired.
	n.core.Seal(tester)
	if err := set(n, s.code()); !errors.Is(err, kms.ErrSealed) {
		t.Errorf("sealed: %v", err)
	}
}

// What a recovery server that lies can do to a restore: nothing that goes
// unnoticed, except to leave out the end.
func TestBundleChanged(t *testing.T) {
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.synced(s)
	n.put("a", "1")
	n.put("b", "2")
	n.synced(s)
	first := s.state().Stream
	open := func(stream string) (o stream2, whole []byte, frames []stream.Frame) {
		var out bytes.Buffer
		if _, err := depot.Export(&out, s.dir, depot.Pick{Stream: stream}); err != nil {
			t.Fatal(err)
		}
		return parts(t, &out)
	}
	o, whole, frames := open(first)
	try := func(o stream2, whole []byte, frames []stream.Frame) error {
		var raw, out bytes.Buffer
		for _, f := range frames {
			raw.Write(f.Append(nil))
		}
		if err := stream.WriteBundle(&out, stream.Opening(o), int64(len(whole)), bytes.NewReader(whole), int64(raw.Len()), &raw, time.Now()); err != nil {
			t.Fatal(err)
		}
		_, err := restore(t.TempDir(), &out, n.shares, true)
		return err
	}
	if err := try(o, whole, frames); err != nil {
		t.Fatalf("as it is: %v", err)
	}
	if err := try(o, whole, frames[:len(frames)-1]); err != nil {
		t.Errorf("without the last: %v", err)
	}
	for i := 1; i < len(frames)-1; i++ {
		if err := try(o, whole, slices.Delete(slices.Clone(frames), i, i+1)); err == nil {
			last := true // of its kind: that is leaving out the end
			for _, f := range frames[i+1:] {
				last = last && f.Kind != frames[i].Kind
			}
			if !last {
				t.Errorf("without number %d of %d", i, len(frames))
			}
		}
	}
	twice := slices.Insert(slices.Clone(frames), 1, frames[0])
	if err := try(o, whole, twice); err == nil {
		t.Error("one of them twice")
	}

	// The copy of one stream with what came after another.
	if err := n.link.Off(tester, "x", ""); err != nil {
		t.Fatal(err)
	}
	n.pair(s)
	n.synced(s)
	o2, whole2, frames2 := open(s.state().Stream)
	if err := try(o2, whole, frames2); err == nil {
		t.Error("the copy of another stream")
	}
	if err := try(o, whole2, frames); err == nil {
		t.Error("what came after another copy")
	}
	o3 := o2
	o3.Key = o.Key
	if err := try(o3, whole2, frames2); err == nil && len(frames2) > 0 {
		t.Error("the key of another stream")
	}
}

type stream2 stream.Opening

func parts(t *testing.T, r io.Reader) (stream2, []byte, []stream.Frame) {
	t.Helper()
	b, err := stream.OpenBundle(r)
	if err != nil {
		t.Fatal(err)
	}
	c, err := b.Copy()
	if err != nil {
		t.Fatal(err)
	}
	whole, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	var frames []stream.Frame
	for {
		f, err := b.Frame()
		if err == io.EOF {
			return stream2(b.Opening), whole, frames
		}
		if err != nil {
			t.Fatal(err)
		}
		frames = append(frames, f)
	}
}

// What is stored shows no key.
func TestNoKeyIsStoredOpen(t *testing.T) {
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.synced(s)
	n.store.View(func(tx *storage.Tx) error {
		return tx.ForEach(storage.BucketRecovery, func(k string, v []byte) error {
			if bytes.Contains(v, []byte("PRIVATE")) {
				t.Errorf("%s holds a private key", k)
			}
			if k == "link" {
				var l struct{ Key string }
				if err := json.Unmarshal(v, &l); err != nil || !strings.HasPrefix(l.Key, "dvck.") {
					t.Errorf("the key is stored as %.20q", l.Key)
				}
			}
			return nil
		})
	})
}

// One that followed takes over while the recovery server is away. It has
// taken what that one may not have, so it makes no keys until it is sure.
func TestTakesOverWithoutIt(t *testing.T) {
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.synced(s)
	n.close()
	s.stop()
	st, err := storage.Open(filepath.Join(n.dir, "kms.db"))
	if err != nil {
		t.Fatal(err)
	}
	var head uint64
	if err := st.View(func(tx *storage.Tx) error { head, _ = tx.Journal(); return nil }); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"change": map[string]any{"n": head + 1, "at": time.Now(), "w": []storage.Write{{Bucket: storage.BucketAccounts, Key: "x", Value: []byte("1")}}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Follow(77, raw); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	n.anew = "another key node may have led in the meantime"
	n.open()
	n.unseal()
	for range 3 {
		if _, err := n.core.CreateKey(tester, "app-1", kms.TypeAES); err == nil {
			t.Fatal("a key was made that is only here")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

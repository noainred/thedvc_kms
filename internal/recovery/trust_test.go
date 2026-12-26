package recovery_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/depot"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/recovery"
	"github.com/noainred/thedvc_kms/internal/storage"
	"github.com/noainred/thedvc_kms/internal/stream"
)

// What the two know of each other: when a key node, its audit log or a
// recovery server is not what it was, that has to show.

var bothFiles = []string{"kms.db", "audit.log"}

func (n *node) files(names []string) map[string][]byte {
	n.t.Helper()
	m := map[string][]byte{}
	for _, f := range names {
		b, err := os.ReadFile(filepath.Join(n.dir, f))
		if err != nil {
			n.t.Fatal(err)
		}
		m[f] = b
	}
	return m
}

func (n *node) putBack(files map[string][]byte) {
	n.t.Helper()
	for f, b := range files {
		if err := os.WriteFile(filepath.Join(n.dir, f), b, 0o600); err != nil {
			n.t.Fatal(err)
		}
	}
	n.mu.Lock()
	n.told = nil
	n.mu.Unlock()
}

func (n *node) entry(actor string) {
	n.t.Helper()
	if _, err := n.log.Append(audit.Event{Actor: actor, Action: "test", Outcome: audit.OutcomeOK}); err != nil {
		n.t.Fatal(err)
	}
}

// noted waits until how far the recovery server is was also written down.
func (n *node) noted(s *server) {
	n.t.Helper()
	n.synced(s)
	n.later(time.Minute)
	n.entry("noted")
	n.synced(s)
	until(n.t, "it is written down", func() bool {
		var at []byte
		n.store.View(func(tx *storage.Tx) error { at = tx.Get(storage.BucketRecovery, "position"); return nil })
		h := s.state().Audit
		mark, _ := h.Mark.MarshalText()
		return bytes.Contains(at, mark)
	})
}

// Somebody who did something on the key node takes the end off its audit
// log. By the time anybody looks the log is as long again.
func TestTheEndOfTheLogIsCutOff(t *testing.T) {
	for name, more := range map[string]int{"and it grew again": 12, "and it is still short": 0} {
		t.Run(name, func(t *testing.T) {
			s, n := newServer(t), newNode(t)
			n.pair(s)
			n.synced(s)
			for range 8 {
				n.entry("attacker")
			}
			n.noted(s)
			n.close()
			was := s.state()
			path := filepath.Join(n.dir, "audit.log")
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			cut := bytes.LastIndexByte(b[:bytes.Index(b, []byte(`"actor":"attacker"`))], '\n') + 1
			n.putBack(map[string][]byte{"audit.log": b[:cut]})
			n.open()
			for range more {
				n.entry("innocent")
			}
			n.unseal()
			n.synced(s)
			if got := n.notices(); got != "behind" {
				t.Errorf("told: %q", got)
			}
			if s.state().Stream == was.Stream {
				t.Error("the stream goes on with another log")
			}
			if !strings.Contains(n.audit(), `"action":"recovery.behind"`) {
				t.Error("not on record")
			}
			// Both can be restored: what is, and what was.
			restored(t, s, n.shares, time.Time{})
			var out bytes.Buffer
			if _, err := depot.Export(&out, s.dir, depot.Pick{Stream: was.Stream}); err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			if _, err := restore(dir, &out, n.shares, false); err != nil {
				t.Fatal(err)
			}
			if b, _ := os.ReadFile(filepath.Join(dir, "audit.log")); !bytes.Contains(b, []byte(`"actor":"attacker"`)) {
				t.Error("what was cut off is not on the recovery server")
			}
		})
	}
}

// As TestPutBack, but only one change is lost: that must not pass for a
// key node that stopped in the middle of one.
func TestPutBackByOne(t *testing.T) {
	for name, c := range map[string]struct {
		files []string
		away  bool // the recovery server, while the key node starts
	}{
		"all of it":                         {bothFiles, false},
		"all of it, and it goes on at once": {bothFiles, true},
		"the store alone":                   {bothFiles[:1], false},
	} {
		t.Run(name, func(t *testing.T) {
			s, n := newServer(t), newNode(t)
			n.pair(s)
			n.put("first", "1")
			n.noted(s)
			n.close()
			earlier := n.files(c.files)
			n.open()
			n.unseal()
			n.put("locked", "yes")
			n.synced(s)
			was := s.state()
			n.close()
			n.putBack(earlier)
			if c.away {
				s.stop()
			}
			n.open()
			n.unseal()
			if c.away {
				for range 20 {
					n.entry("innocent")
				}
				n.put("other", "1")
				s.start()
			}
			n.synced(s)
			if got := n.notices(); got != "behind" {
				t.Errorf("told: %q", got)
			}
			if s.state().Stream == was.Stream {
				t.Error("the stream goes on")
			}
		})
	}
}

// Put back to before the stream that goes on began. From here that is the
// same as another key node with this one's identity, and is told as such.
func TestPutBackToAnotherStream(t *testing.T) {
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.synced(s)
	n.close()
	earlier := n.files(bothFiles)
	n.open()
	n.unseal()
	n.synced(s)
	first := s.state().Stream
	if err := n.store.Update(func(tx *storage.Tx) error {
		tx.BreakJournal()
		return tx.Put(storage.BucketAccounts, "a", []byte("1"))
	}); err != nil {
		t.Fatal(err)
	}
	until(t, "another stream", func() bool { return s.state().Stream != first })
	n.synced(s)
	n.close()
	n.putBack(earlier)
	n.open()
	n.unseal()
	until(t, "somebody is told", func() bool { return n.notices() == "lost:foreign" })
	if _, err := n.core.CreateKey(tester, "app-1", kms.TypeAES); !errors.Is(err, recovery.ErrUnconfirmed) {
		t.Errorf("a key: %v", err)
	}
}

// The recovery server lost something it had said it had.
func TestItHasLess(t *testing.T) {
	for name, spoil := range map[string]func(s *server, dir string) error{
		"the end": func(s *server, dir string) error {
			all, _ := filepath.Glob(filepath.Join(dir, "*.frames"))
			last := all[len(all)-1]
			raw, err := os.ReadFile(last)
			if err != nil {
				return err
			}
			return os.WriteFile(last, raw[:len(raw)-10], 0o600)
		},
		"everything": func(s *server, dir string) error { return os.RemoveAll(filepath.Dir(dir)) },
	} {
		t.Run(name, func(t *testing.T) {
			s, n := newServer(t), newNode(t)
			n.pair(s)
			n.put("a", "1")
			n.noted(s)
			was := s.state().Stream
			s.stop()
			if err := spoil(s, filepath.Join(s.dir, "streams", was)); err != nil {
				t.Fatal(err)
			}
			n.putBack(nil)
			s.start()
			until(t, "another stream", func() bool { return s.state().Stream != was && s.state().Stream != "" })
			n.synced(s)
			if got := strings.ReplaceAll(n.notices(), "lost:away ", ""); got != "less" {
				t.Errorf("told: %q", got)
			}
			if !strings.Contains(n.audit(), `"action":"recovery.less"`) {
				t.Error("not on record")
			}
			restored(t, s, n.shares, time.Time{})
		})
	}
}

// A version that knows no journal runs for a while, and then this one
// again. What it changed is in no entry.
func TestAnEarlierVersionInBetween(t *testing.T) {
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.synced(s)
	was := s.state().Stream
	n.close()
	db, err := bolt.Open(filepath.Join(n.dir, "kms.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bolt.Tx) error { return tx.Bucket([]byte("accounts")).Put([]byte("a"), []byte("1")) }); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	n.open()
	n.unseal()
	n.put("b", "2")
	n.synced(s)
	if s.state().Stream == was {
		t.Error("the stream goes on over a gap")
	}
	m, _ := restored(t, s, n.shares, time.Time{})
	if got := m.contents(); !strings.Contains(got, "accounts/a=") || !strings.Contains(got, "accounts/b=") {
		t.Errorf("something is missing:\n%s", got)
	}
	// Without that, a start does not begin another one.
	was = s.state().Stream
	n.close()
	n.open()
	n.unseal()
	n.put("c", "3")
	n.synced(s)
	if s.state().Stream != was {
		t.Error("another stream begins with every start")
	}
}

// slowNet is a network that can stop moving anything.
type slowNet struct {
	addr string
	hold atomic.Bool
	lose atomic.Pointer[func() bool] // if true, an answer is lost and the connection with it
}

func newSlowNet(t *testing.T, to string) *slowNet {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	p := &slowNet{addr: ln.Addr().String()}
	pass := func(from, to net.Conn, answers bool) {
		defer from.Close()
		defer to.Close()
		buf := make([]byte, 32<<10)
		for {
			n, err := from.Read(buf)
			for p.hold.Load() {
				time.Sleep(5 * time.Millisecond)
			}
			if lose := p.lose.Load(); answers && lose != nil && (*lose)() {
				return
			}
			if n > 0 {
				to.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	}
	go func() {
		for {
			a, err := ln.Accept()
			if err != nil {
				return
			}
			b, err := net.Dial("tcp", to)
			if err != nil {
				a.Close()
				continue
			}
			go pass(a, b, false)
			go pass(b, a, true)
		}
	}()
	return p
}

// A recovery server that takes connections and answers nothing holds up
// one new key for a moment, and no login after that.
func TestItHangs(t *testing.T) {
	s, n := newServer(t), newNode(t)
	p := newSlowNet(t, s.addr)
	if _, err := n.link.Set(context.Background(), tester, p.addr, s.code(), "x", ""); err != nil {
		t.Fatal(err)
	}
	n.synced(s)
	seed, err := n.core.Encrypt(tester, kms.OTPSeedKey, []byte("seed"), nil)
	if err != nil {
		t.Fatal(err)
	}
	n.synced(s)
	p.hold.Store(true)
	n.put("a", "1") // and that is on its way for a long time
	time.Sleep(50 * time.Millisecond)
	stop := make(chan struct{})
	done := make(chan time.Duration)
	go func() {
		var worst time.Duration
		for {
			select {
			case <-stop:
				done <- worst
				return
			case <-time.After(5 * time.Millisecond):
			}
			at := time.Now()
			if _, err := n.core.Decrypt(tester, kms.OTPSeedKey, seed, nil); err != nil {
				t.Error(err)
			}
			worst = max(worst, time.Since(at))
		}
	}()
	for i := range 20 {
		at := time.Now()
		if _, err := n.core.CreateKey(tester, "app-1", kms.TypeAES); !errors.Is(err, recovery.ErrUnconfirmed) {
			t.Fatalf("a key: %v", err)
		}
		if took := time.Since(at); i > 0 && took > 300*time.Millisecond {
			t.Errorf("number %d waited %v", i, took)
		}
		time.Sleep(50 * time.Millisecond)
	}
	close(stop)
	if worst := <-done; worst > 3500*time.Millisecond {
		t.Errorf("a login waited %v", worst)
	}
	p.hold.Store(false)
	n.synced(s)
	if _, err := n.core.CreateKey(tester, "app-1", kms.TypeAES); err != nil {
		t.Errorf("a key, when it answers again: %v", err)
	}
}

// What happens last is what one wants to know about.
func TestTheLastThingIsThere(t *testing.T) {
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.synced(s)
	there := func(what string) {
		t.Helper()
		seq, _ := n.log.Head()
		until(t, what, func() bool { return s.state().Audit.Number == seq && n.status().Waiting == 0 })
	}
	for i := range 5 {
		n.put("x", time.Now().String())
		if err := n.core.Seal(tester); err != nil {
			t.Fatal(err)
		}
		there("that it was sealed")
		n.unseal()
		n.synced(s)
		// It stops in good order: sealed first, as kmsd does it.
		n.put("y", time.Now().String())
		n.core.Seal(tester)
		seq, _ := n.log.Head()
		n.stop()
		if got := s.state().Audit.Number; got != seq {
			t.Errorf("%d: stopped at %d, and %d is there", i, seq, got)
		}
		n.close()
		n.open()
		n.unseal()
		n.synced(s)
	}
}

// A recovery server that is away for long does not fill the audit log.
func TestAwayIsQuiet(t *testing.T) {
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.synced(s)
	s.stop()
	until(t, "it is noticed", func() bool { return n.status().Problem != "" })
	before := strings.Count(n.audit(), "\n")
	time.Sleep(500 * time.Millisecond) // ten tries or more
	if more := strings.Count(n.audit(), "\n") - before; more > 1 {
		t.Errorf("%d entries", more)
	}
}

// A recovery server that lies about what it has: it leaves out the entries
// of the log and gives out the changes, or the other way round.
func TestOneKindLeftOut(t *testing.T) {
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.synced(s)
	if _, err := n.core.CreateKey(tester, "app-1", kms.TypeAES); err != nil {
		t.Fatal(err)
	}
	n.put("a", "1")
	n.synced(s)
	n.entry("last")
	n.synced(s)
	var out bytes.Buffer
	if _, err := depot.Export(&out, s.dir, depot.Pick{}); err != nil {
		t.Fatal(err)
	}
	o, whole, frames := parts(t, &out)
	bundle := func(keep func(i int, f stream.Frame) bool) *bytes.Buffer {
		var raw, out bytes.Buffer
		for i, f := range frames {
			if keep(i, f) {
				raw.Write(f.Append(nil))
			}
		}
		if err := stream.WriteBundle(&out, stream.Opening(o), int64(len(whole)), bytes.NewReader(whole), int64(raw.Len()), &raw, time.Now()); err != nil {
			t.Fatal(err)
		}
		return &out
	}
	if _, err := restore(t.TempDir(), bundle(func(int, stream.Frame) bool { return true }), n.shares, true); err != nil {
		t.Fatalf("as it is: %v", err)
	}
	for name, kind := range map[string]byte{"no changes": stream.Audit, "no entries of the log": stream.Change} {
		if _, err := restore(t.TempDir(), bundle(func(_ int, f stream.Frame) bool { return f.Kind == kind }), n.shares, true); err == nil || !strings.Contains(err.Error(), "missing") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A gap between the whole copy and the first of them.
	last := map[byte]uint64{}
	for _, f := range frames {
		last[f.Kind] = f.Number
	}
	if _, err := restore(t.TempDir(), bundle(func(i int, f stream.Frame) bool { return i == len(frames)-1 }), n.shares, true); err == nil || !strings.Contains(err.Error(), "missing between") {
		t.Errorf("only the last: %v (%v)", err, last)
	}
}

// Whoever has the key of the key node's certificate, and not that of the
// stream, can add one frame that is nothing. It is said what to do then.
func TestJunkAtTheEnd(t *testing.T) {
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.put("a", "1")
	n.synced(s)
	n.stop()
	st := s.state()
	time.Sleep(1100 * time.Millisecond) // times are typed in seconds
	good := time.Now()
	time.Sleep(20 * time.Millisecond)
	k, err := stream.NewKey(bytes.Repeat([]byte{1}, stream.KeySize), st.Stream)
	if err != nil {
		t.Fatal(err)
	}
	f, err := k.Seal(stream.Change, st.Change, st.Audit, []byte("junk"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.srv.Depot().Add(st.Stream, bytes.NewReader(f.Append(nil))); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if _, err := depot.Export(&out, s.dir, depot.Pick{}); err != nil {
		t.Fatal(err)
	}
	if _, err := restore(t.TempDir(), &out, n.shares, true); err == nil || !strings.Contains(err.Error(), "-before") {
		t.Errorf("not said what to do: %v", err)
	}
	restored(t, s, n.shares, good)
}

// A key without which the key node cannot reach the recovery server, or
// issue a certificate, is not to be deleted.
func TestKeysThatStay(t *testing.T) {
	n := newNode(t)
	for _, k := range []string{kms.RecoveryKey, kms.NodeCAKey, kms.MailCredKey, kms.OTPSeedKey, kms.AuditKey, kms.VaultKey("kr")} {
		if _, err := n.core.DisableKey(tester, k); err == nil {
			if _, err := n.core.ScheduleKeyDeletion(tester, k); !errors.Is(err, kms.ErrInvalid) {
				t.Errorf("%s: %v", k, err)
			}
		}
		if internal := k != kms.AuditKey && k != kms.VaultKey("kr"); kms.Internal(k) != internal {
			t.Errorf("%s: for callers of the key API: %v", k, !kms.Internal(k))
		}
	}
}

// A stream does not go on for ever.
func TestALongStream(t *testing.T) {
	defer recovery.RenewAfter(40)()
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.synced(s)
	first := s.state().Stream
	for range 60 {
		n.entry("x")
	}
	until(t, "another stream", func() bool { return s.state().Stream != first })
	n.synced(s)
	if got := n.notices(); got != "set" {
		t.Errorf("told: %s", got)
	}
	restored(t, s, n.shares, time.Time{})
}

// The whole copy that is ready belongs to a stream the recovery server has
// not heard of yet.
func TestACopyOfAnotherStream(t *testing.T) {
	s, n := newServer(t), newNode(t)
	n.pair(s)
	n.synced(s)
	was := s.state().Copy.ID
	n.mu.Lock()
	n.of = "00112233445566778899aabbccddeeff"
	n.mu.Unlock()
	n.later(25 * time.Hour)
	n.put("a", "1")
	time.Sleep(300 * time.Millisecond)
	if s.state().Copy.ID != was {
		t.Error("it is taken for one of this stream")
	}
	n.mu.Lock()
	n.of = ""
	n.mu.Unlock()
	n.put("a", "2")
	until(t, "the next one", func() bool { return s.state().Copy.ID != was })
}

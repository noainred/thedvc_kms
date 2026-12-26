package storage

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	bolt "go.etcd.io/bbolt"
)

func journaling(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "kms.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	update(t, s, func(tx *Tx) error { _, err := tx.KeepJournal(true); return err })
	return s
}

func update(t *testing.T, s *Store, fn func(*Tx) error) {
	t.Helper()
	if err := s.Update(fn); err != nil {
		t.Fatal(err)
	}
}

func waiting(t *testing.T, s *Store, after uint64) []Entry {
	t.Helper()
	var list []Entry
	if err := s.View(func(tx *Tx) (err error) { list, err = tx.Waiting(after, 1<<20); return err }); err != nil {
		t.Fatal(err)
	}
	return list
}

// contents is everything the journal is about.
func contents(t *testing.T, s *Store) string {
	t.Helper()
	var out bytes.Buffer
	err := s.View(func(tx *Tx) error {
		for _, b := range buckets {
			if b == bucketOutbox || b == BucketRecovery {
				continue
			}
			if err := tx.ForEach(b, func(k string, v []byte) error {
				if journaled(b, k) {
					fmt.Fprintf(&out, "%s/%s=%q\n", b, k, v)
				}
				return nil
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// A copy of the store, with the changes of after it put on, is the store.
func TestJournalMakesTheSameStore(t *testing.T) {
	s := journaling(t)
	put := func(b, k, v string) func(*Tx) error {
		return func(tx *Tx) error { return tx.Put(b, k, []byte(v)) }
	}
	update(t, s, put(BucketAccounts, "a", "1"))
	update(t, s, put(BucketVault, "x", "old"))
	snap, err := s.Snapshot(func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "copy.db")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	snap.WriteTo(f)
	snap.Close()
	f.Close()

	update(t, s, func(tx *Tx) error {
		return errors.Join(tx.Put(BucketAccounts, "a", []byte("2")), tx.Put(BucketAccounts, "a", []byte("3")), tx.Put(BucketNodes, "n", nil), tx.Delete(BucketVault, "x"))
	})
	if err := s.Update(func(tx *Tx) error { tx.Put(BucketAccounts, "b", []byte("undone")); return errors.New("no") }); err == nil {
		t.Fatal("no error")
	}
	update(t, s, func(tx *Tx) error { tx.Get(BucketAccounts, "a"); return nil })                   // no change, no entry
	update(t, s, func(tx *Tx) error { return tx.Put(BucketRecovery, "far", []byte("not in it")) }) // not part of it
	update(t, s, put(BucketAccounts, "c", "4"))

	c, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var from uint64
	c.View(func(tx *Tx) error { from, _ = tx.Journal(); return nil })
	if from != 2 {
		t.Fatalf("the copy is of change %d", from)
	}
	list := waiting(t, s, from)
	if len(list) != 2 {
		t.Fatalf("%d entries after the copy, not 2: %+v", len(list), list)
	}
	// Not in another order, and none left out.
	if err := c.Update(func(tx *Tx) error { return tx.Apply(list[1].Raw) }); err == nil {
		t.Error("a change was put on without the one before it")
	}
	for _, e := range list {
		update(t, c, func(tx *Tx) error { return tx.Apply(e.Raw) })
	}
	if a, b := contents(t, s), contents(t, c); a != b {
		t.Errorf("the copy is\n%s\nand the store\n%s", b, a)
	}
	if err := c.Update(func(tx *Tx) error { return tx.Apply(list[1].Raw) }); err == nil {
		t.Error("a change was put on twice")
	}
	for _, bad := range []string{`{"n":5,"w":[{"b":"recovery","k":"link"}]}`, `{"n":5,"w":[{"b":"nowhere","k":"x"}]}`, `{"n":5,"w":`, `{"n":5,"w":[{"b":"outbox","k":"on"}]}`} {
		if err := c.Update(func(tx *Tx) error { return tx.Apply([]byte(bad)) }); err == nil {
			t.Errorf("%s was put on", bad)
		}
	}
}

func TestJournalForgetsWhatWasTaken(t *testing.T) {
	s := journaling(t)
	told := 0
	s.SetNotify(func() { told++ })
	for i := range 5 {
		update(t, s, func(tx *Tx) error { return tx.Put(BucketAccounts, "a", []byte{byte(i)}) })
	}
	if told != 5 {
		t.Errorf("told %d times", told)
	}
	update(t, s, func(tx *Tx) error { return tx.Taken(3) })
	if told != 5 {
		t.Error("told about its own bookkeeping")
	}
	if l := waiting(t, s, 3); len(l) != 2 || l[0].Number != 4 || l[1].Number != 5 {
		t.Errorf("waiting after 3: %+v", l)
	}
	if err := s.View(func(tx *Tx) error { _, err := tx.Waiting(1, 1<<20); return err }); !errors.Is(err, ErrOverrun) {
		t.Errorf("entries that are gone: %v", err)
	}
	// One at a time if they are large.
	s.View(func(tx *Tx) error {
		if l, err := tx.Waiting(3, 1); err != nil || len(l) != 1 {
			t.Errorf("%d entries, %v", len(l), err)
		}
		return nil
	})
	update(t, s, func(tx *Tx) error { return tx.Taken(5) })
	if l := waiting(t, s, 5); len(l) != 0 {
		t.Errorf("waiting after all: %+v", l)
	}
	s.View(func(tx *Tx) error {
		if n := count(tx.tx.Bucket([]byte(bucketOutbox)), outboxSize); n != 0 {
			t.Errorf("%d bytes are left of nothing", n)
		}
		return nil
	})
}

// What waits does not grow without end. The gap shows.
func TestJournalOverrun(t *testing.T) {
	n, b := maxWaiting, maxWaitingBytes
	defer func() { maxWaiting, maxWaitingBytes = n, b }()
	for name, set := range map[string]func(){"entries": func() { maxWaiting = 4 }, "bytes": func() { maxWaitingBytes = 400 }} {
		t.Run(name, func(t *testing.T) {
			maxWaiting, maxWaitingBytes = n, b
			set()
			s := journaling(t)
			for range 9 {
				update(t, s, func(tx *Tx) error { return tx.Put(BucketAccounts, "a", make([]byte, 30)) })
			}
			err := s.View(func(tx *Tx) error { _, err := tx.Waiting(0, 1<<20); return err })
			if !errors.Is(err, ErrOverrun) {
				t.Errorf("the gap is not reported: %v", err)
			}
			s.View(func(tx *Tx) error {
				if head, on := tx.Journal(); head != 9 || !on {
					t.Errorf("the journal is at %d, %v", head, on)
				}
				return nil
			})
			// A new beginning.
			var head uint64
			update(t, s, func(tx *Tx) (err error) { head, err = tx.KeepJournal(true); return err })
			update(t, s, func(tx *Tx) error { return tx.Put(BucketAccounts, "a", nil) })
			if l := waiting(t, s, head); len(l) != 1 || l[0].Number != 10 {
				t.Errorf("after the new beginning: %+v", l)
			}
		})
	}
}

// A change that must be safe elsewhere first is not made when it is not.
func TestConfirm(t *testing.T) {
	s := journaling(t)
	c := &confirmer{t: t}
	key := func(tx *Tx) error { return errors.Join(tx.Confirm(), tx.Put(BucketSys, "keyring", []byte("new"))) }
	if err := s.Update(key); err == nil {
		t.Error("made with nobody to take it")
	}
	s.SetConfirmer(c)
	update(t, s, func(tx *Tx) error { return tx.Put(BucketAccounts, "a", nil) })
	has := func(want string) {
		t.Helper()
		s.View(func(tx *Tx) error {
			if v := string(tx.Get(BucketSys, "keyring")); v != want {
				t.Errorf("the key is %q, not %q", v, want)
			}
			return nil
		})
	}
	c.ready = errors.New("no connection")
	if err := s.Update(func(tx *Tx) error { return tx.Confirm() }); !errors.Is(err, c.ready) {
		t.Errorf("not ready: %v", err)
	}
	c.ready, c.answer = nil, errors.New("no answer")
	if err := s.Update(key); !errors.Is(err, c.answer) {
		t.Errorf("no answer: %v", err)
	}
	has("")
	if c.settled != "" {
		t.Errorf("settled without having taken it: %s", c.settled)
	}
	c.answer = nil
	// Taken, and then the disk is full.
	commit := s.commit
	s.SetCommit(func(func() error) error { return errDisk })
	if err := s.Update(key); err == nil {
		t.Error("made on a full disk")
	}
	s.commit = commit
	has("")
	if c.settled != "n" {
		t.Errorf("settled: %q", c.settled)
	}
	update(t, s, key)
	has("new")
	if c.settled != "ny" || len(c.got) != 3 || c.got[0].Number != 2 || c.got[2].Number != 2 {
		t.Errorf("settled %q, taken: %+v", c.settled, c.got)
	}
	// It waits like any other: whoever took it says so later.
	if l := waiting(t, s, 1); len(l) != 1 || !bytes.Equal(l[0].Raw, c.got[2].Raw) {
		t.Errorf("waiting: %+v", l)
	}
	// Without a journal nobody is asked.
	update(t, s, func(tx *Tx) error { _, err := tx.KeepJournal(false); return err })
	c.ready = errors.New("not asked")
	update(t, s, key)
	if len(c.got) != 3 {
		t.Error("asked without a journal")
	}
}

type confirmer struct {
	t             *testing.T
	ready, answer error
	got           []Entry
	settled       string
}

func (c *confirmer) Ready() error { return c.ready }

func (c *confirmer) Take(tx *Tx, e Entry) error {
	// What waits before it can be read.
	if l, err := tx.Waiting(0, 1<<20); err != nil || len(l) != 1 {
		c.t.Errorf("%d wait before it: %v", len(l), err)
	}
	c.got = append(c.got, e)
	return c.answer
}

func (c *confirmer) Settled(kept bool) { c.settled += map[bool]string{true: "y", false: "n"}[kept] }

// A new root key: what comes after cannot be read with what opened the
// journal before.
func TestAnotherProgramWrote(t *testing.T) {
	s := journaling(t)
	put := func(key string) {
		update(t, s, func(tx *Tx) error { return tx.Put(BucketAccounts, key, []byte("1")) })
	}
	reopen := func(between func(*bolt.DB)) (err error) {
		t.Helper()
		path := s.path
		s.Close()
		if between != nil {
			db, err := bolt.Open(path, 0o600, nil)
			if err != nil {
				t.Fatal(err)
			}
			between(db)
			db.Close()
		}
		if s, err = Open(path); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		return s.View(func(tx *Tx) error { _, err := tx.Waiting(0, 1<<20); return err })
	}
	put("a")
	if err := reopen(nil); err != nil {
		t.Errorf("opened again: %v", err)
	}
	// What only this package does leaves no gap, whatever it is.
	put("b")
	update(t, s, func(tx *Tx) error { return tx.Put(BucketRecovery, "x", []byte("1")) })
	update(t, s, func(tx *Tx) error { return tx.Delete(BucketVault, "x") })
	if err := s.Scrub(); err != nil {
		t.Fatal(err)
	}
	if err := reopen(nil); err != nil {
		t.Errorf("written anew: %v", err)
	}
	if err := reopen(func(db *bolt.DB) { db.View(func(*bolt.Tx) error { return nil }) }); err != nil {
		t.Errorf("read by another program: %v", err)
	}
	err := reopen(func(db *bolt.DB) {
		if err := db.Update(func(tx *bolt.Tx) error { return tx.Bucket([]byte(BucketAccounts)).Put([]byte("a"), []byte("2")) }); err != nil {
			t.Fatal(err)
		}
	})
	if !errors.Is(err, ErrOverrun) {
		t.Errorf("written to by another program: %v", err)
	}
	put("c")
	if err := reopen(nil); !errors.Is(err, ErrOverrun) {
		t.Errorf("the gap is gone: %v", err)
	}
}

func TestBreakJournal(t *testing.T) {
	s := journaling(t)
	update(t, s, func(tx *Tx) error { return tx.Put(BucketAccounts, "a", nil) })
	update(t, s, func(tx *Tx) error { tx.BreakJournal(); return tx.Put(BucketSys, "keyring", []byte("new")) })
	update(t, s, func(tx *Tx) error { return tx.Put(BucketAccounts, "a", nil) })
	for _, after := range []uint64{0, 1} {
		if err := s.View(func(tx *Tx) error { _, err := tx.Waiting(after, 1<<20); return err }); !errors.Is(err, ErrOverrun) {
			t.Errorf("after %d: %v", after, err)
		}
	}
	if l := waiting(t, s, 2); len(l) != 1 || l[0].Number != 3 {
		t.Errorf("%+v", l)
	}
}

// What was taken out of the store is not to stay in what waits either.
func TestScrubAgainAfterTheOutbox(t *testing.T) {
	s := journaling(t)
	secret := []byte("a value nobody shall find again")
	update(t, s, func(tx *Tx) error { return tx.Put(BucketVault, "x", secret) })
	update(t, s, func(tx *Tx) error { return tx.Delete(BucketVault, "x") })
	if err := s.Scrub(); err != nil {
		t.Fatal(err)
	}
	if s.ScrubDue() {
		t.Error("due again while the entries still wait")
	}
	if l := waiting(t, s, 0); len(l) != 2 {
		t.Fatalf("%d entries are left of 2", len(l))
	}
	update(t, s, func(tx *Tx) error { return tx.Taken(2) })
	if !s.ScrubDue() {
		t.Fatal("not due with the entries gone")
	}
	if err := s.Scrub(); err != nil {
		t.Fatal(err)
	}
	if s.ScrubDue() {
		t.Error("due for ever")
	}
	b, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	// In the journal it is in base64, like every value in JSON.
	if bytes.Contains(b, secret) || bytes.Contains(b, []byte("YSB2YWx1ZSBub2JvZHkgc2hhbGwgZmluZCBhZ2Fpb")) {
		t.Error("it is still in the file")
	}
}

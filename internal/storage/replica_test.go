package storage

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// others stands for the other stores. It keeps what it is given.
type others struct {
	ready, err error
	place      uint64
	log        [][]byte
	scrubs     int
	settled    string
}

func (o *others) Ready() error { return o.ready }

func (o *others) Propose(change []byte, scrub bool) (uint64, error) {
	if o.err != nil {
		return 0, o.err
	}
	if scrub {
		o.scrubs++
	}
	o.place += 3 // other things have places of their own
	o.log = append(o.log, slices.Clone(change))
	return o.place, nil
}

func (o *others) Settled(kept bool) { o.settled += map[bool]string{true: "y", false: "n"}[kept] }

func follow(t *testing.T, s *Store, o *others) {
	t.Helper()
	for i, raw := range o.log {
		if _, err := s.Follow(uint64(i+1)*3, raw); err != nil {
			t.Fatalf("change %d: %v", i, err)
		}
	}
}

func recoveryBucket(t *testing.T, s *Store) (out string) {
	t.Helper()
	s.View(func(tx *Tx) error {
		return tx.ForEach(BucketRecovery, func(k string, v []byte) error { out += fmt.Sprintf("%s=%s;", k, v); return nil })
	})
	return out
}

func TestTheOthersBecomeTheSame(t *testing.T) {
	s, _ := open(t)
	put(t, s, BucketAccounts, "before", []byte("the cluster"))
	snap, err := s.Live()
	if err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(t.TempDir(), "kms.db.received")
	f, _ := os.OpenFile(copied, os.O_CREATE|os.O_WRONLY, 0o600)
	if _, err := snap.WriteTo(f); err != nil {
		t.Fatal(err)
	}
	snap.Close()
	f.Close()

	o := &others{}
	s.SetReplicator(o)
	put(t, s, BucketVault, "stg-01", []byte("sealed 1"))
	update(t, s, func(tx *Tx) error {
		if err := errors.Join(tx.Put(BucketVault, "stg-01", []byte("sealed 2")), tx.Put(BucketVault, "stg-02", []byte("x")), tx.Delete(BucketAccounts, "before")); err != nil {
			return err
		}
		return tx.Put(BucketRecovery, "state", []byte("how far it is"))
	})
	update(t, s, func(tx *Tx) error { return errors.Join(tx.Put(BucketSys, "keyring", []byte("k")), tx.Scrub()) })
	update(t, s, func(tx *Tx) error { return nil }) // nothing to say
	if len(o.log) != 3 || o.settled != "yyy" || o.scrubs != 2 {
		t.Fatalf("%d changes went out, settled %q, %d of them to be cleared", len(o.log), o.settled, o.scrubs)
	}

	// Another one, with a life of its own before.
	other, path := open(t)
	mark := secret(t, 48)
	put(t, other, BucketVault, "its own", mark)
	if err := Check(copied); err != nil {
		t.Fatal(err)
	}
	if err := other.Replace(copied); err != nil {
		t.Fatal(err)
	}
	if onDisk(t, path, mark) {
		t.Error("what it held is still on its disk")
	}
	if _, err := os.Stat(copied); !os.IsNotExist(err) {
		t.Error("what was received is still there under its first name")
	}
	follow(t, other, o)
	follow(t, other, o) // a second time nothing happens
	if a, b := contents(t, s), contents(t, other); a != b {
		t.Errorf("they are not the same:\n%s\n%s", a, b)
	}
	if got := recoveryBucket(t, other); got != "state=how far it is;" {
		t.Errorf("how far the recovery server is: %q", got)
	}
	if !other.ScrubDue() {
		t.Error("what was taken out is not cleared there")
	}
	var a, b uint64
	s.View(func(tx *Tx) error { a = tx.Applied(); return nil })
	other.View(func(tx *Tx) error { b = tx.Applied(); return nil })
	if a != 9 || b != 9 {
		t.Errorf("the places are %d and %d", a, b)
	}
	if err := other.ForgetPlace(); err != nil {
		t.Fatal(err)
	}
	other.View(func(tx *Tx) error { b = tx.Applied(); return nil })
	if b != 0 {
		t.Errorf("the place is still %d", b)
	}
	// It leads now, and its own changes go on where the other one was.
	next := &others{}
	other.SetReplicator(next)
	put(t, other, BucketVault, "stg-03", []byte("y"))
	if len(next.log) != 1 || !bytes.Contains(next.log[0], []byte(`"n":4`)) {
		t.Errorf("its first change as the leader: %q", next.log)
	}
}

func TestAChangeTheOthersDoNotHave(t *testing.T) {
	s, _ := open(t)
	o := &others{ready: errors.New("another one leads")}
	s.SetReplicator(o)
	ran := false
	if err := s.Update(func(tx *Tx) error { ran = true; return nil }); !errors.Is(err, o.ready) || ran {
		t.Fatalf("a change where another one leads: %v", err)
	}
	o.ready = nil
	for _, err := range []error{errors.New("not enough of them"), fmt.Errorf("%w (x)", ErrUnsettled)} {
		o.err = err
		got := s.Update(func(tx *Tx) error { return tx.Put(BucketVault, "stg-01", []byte("x")) })
		if !errors.Is(got, err) || get(t, s, BucketVault, "stg-01") != nil || s.InDoubt() {
			t.Fatalf("%v: %v", err, got)
		}
	}
	if a := Undone("x", fmt.Errorf("a: %w", ErrUnsettled)); a != "x.in-doubt" {
		t.Errorf("the record of a change that may come through: %s", a)
	}
}

func TestWhatIsNotFollowed(t *testing.T) {
	s, _ := open(t)
	s.SetReplicator(&others{}) // so that its changes have numbers
	put(t, s, BucketVault, "stg-01", []byte("x"))
	for name, c := range map[string]struct {
		raw  string
		want error
	}{
		"not a change":             {`{`, ErrUnknownChange},
		"a field nobody knows":     {`{"change":{"n":2,"at":"2026-12-24T00:00:00Z","w":[]},"then":1}`, ErrUnknownChange},
		"one is missing":           {`{"change":{"n":3,"at":"2026-12-24T00:00:00Z","w":[]}}`, ErrDiverged},
		"one that is there":        {`{"change":{"n":1,"at":"2026-12-24T00:00:00Z","w":[]}}`, ErrDiverged},
		"a bucket nobody knows":    {`{"change":{"n":2,"at":"2026-12-24T00:00:00Z","w":[{"b":"later","k":"a","v":"eA=="}]}}`, ErrUnknownChange},
		"into the outbox":          {`{"change":{"n":2,"at":"2026-12-24T00:00:00Z","w":[{"b":"` + bucketOutbox + `","k":"head","v":"eA=="}]}}`, ErrUnknownChange},
		"on the side":              {`{"side":[{"b":"vault","k":"stg-01","v":"eA=="}]}`, ErrUnknownChange},
		"half of it is all right":  {`{"change":{"n":2,"at":"2026-12-24T00:00:00Z","w":[{"b":"vault","k":"stg-01","v":"eQ=="},{"b":"later","k":"a","v":"eA=="}]}}`, ErrUnknownChange},
		"what must not come later": {`{"change":{"n":2,"at":"2026-12-24T00:00:00Z","w":[{"b":"sys","k":"scrub","v":"eA=="}]}}`, ErrUnknownChange},
	} {
		if _, err := s.Follow(7, []byte(c.raw)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := string(get(t, s, BucketVault, "stg-01")); got != "x" {
		t.Errorf("a change that was refused wrote %q", got)
	}
	if sys, err := s.Follow(7, []byte(`{"change":{"n":2,"at":"2026-12-24T00:00:00Z","w":[{"b":"sys","k":"seal","v":"eA=="}]}}`)); err != nil || !sys {
		t.Errorf("a change of what is kept in memory: %v, %v", sys, err)
	}
}

// A store that led and kept a journal for a recovery server gives that up
// when it follows: the leader sends.
func TestAFollowerKeepsNoJournal(t *testing.T) {
	s := journaling(t)
	put(t, s, BucketVault, "stg-01", []byte("x"))
	if len(waiting(t, s, 0)) != 1 {
		t.Fatal("nothing waits")
	}
	if _, err := s.Follow(5, []byte(`{"change":{"n":2,"at":"2026-12-24T00:00:00Z","w":[{"b":"vault","k":"stg-02","v":"eA=="}]}}`)); err != nil {
		t.Fatal(err)
	}
	s.View(func(tx *Tx) error {
		if head, on := tx.Journal(); on || head != 2 {
			t.Errorf("a journal: %v, at %d", on, head)
		}
		return nil
	})
}

func TestReplaceRefuses(t *testing.T) {
	s, path := open(t)
	put(t, s, BucketVault, "stg-01", []byte("x"))
	bad := filepath.Join(t.TempDir(), "bad")
	os.WriteFile(bad, []byte(strings.Repeat("not a store ", 1000)), 0o600)
	if err := Check(bad); err == nil {
		t.Error("it is taken for a store")
	}
	if err := s.Replace(bad); err == nil {
		t.Error("it took the place of the store")
	}
	if string(get(t, s, BucketVault, "stg-01")) != "x" {
		t.Error("the store is not what it was")
	}
	if _, err := os.Stat(path); err != nil {
		t.Error(err)
	}
}

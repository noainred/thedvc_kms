package kms

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// twin is another key node with the store and the log of the first one, as
// a member of its cluster has.
func (n *node) twin() *node {
	n.t.Helper()
	o := &node{t: n.t, dir: n.t.TempDir(), clock: n.clock, shares: n.shares}
	o.open()
	n.t.Cleanup(o.close)
	o.same(n)
	return o
}

// same gives a key node what the leader has.
func (n *node) same(as *node) {
	n.t.Helper()
	snap, err := as.store.Live()
	if err != nil {
		n.t.Fatal(err)
	}
	defer snap.Close()
	path := filepath.Join(n.dir, "received")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		n.t.Fatal(err)
	}
	if _, err := snap.WriteTo(f); err != nil {
		n.t.Fatal(err)
	}
	f.Close()
	if err := n.store.Replace(path); err != nil {
		n.t.Fatal(err)
	}
	log, err := as.log.Snapshot()
	if err != nil {
		n.t.Fatal(err)
	}
	defer log.Close()
	raw, _ := io.ReadAll(log.Reader())
	if _, err := n.log.Replace(bytes.NewReader(raw)); err != nil {
		n.t.Fatal(err)
	}
}

func TestOneThatFollows(t *testing.T) {
	a := ready(t)
	b := a.twin()
	b.core.Follow()
	if err := b.core.Refresh(); err != nil {
		t.Fatal(err)
	}
	if st := b.core.Status(); !st.Initialized || !st.Sealed {
		t.Fatalf("%+v", st)
	}
	b.unseal(0, 1, 2)
	// The leader makes a key and a secret.
	if _, err := a.core.CreateKey(tester, "app-1", TypeAES); err != nil {
		t.Fatal(err)
	}
	if _, err := a.core.PutSecret(tester, "stg-01", "root", "password", []byte("new")); err != nil {
		t.Fatal(err)
	}
	b.same(a)
	if err := b.core.Refresh(); err != nil {
		t.Fatal(err)
	}
	if err := b.core.Lead(); err != nil {
		t.Fatal(err)
	}
	if got, _, err := b.core.GetSecret(tester, "stg-01", "root", 0, "x"); err != nil || string(got) != "new" {
		t.Fatalf("%q, %v", got, err)
	}
	ct, err := a.core.Encrypt(tester, "app-1", []byte("x"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := b.core.Decrypt(tester, "app-1", ct, nil); err != nil || string(got) != "x" {
		t.Fatalf("with a key the leader before it made: %q, %v", got, err)
	}
}

// One that follows makes nothing by itself, not even a key this version
// needs. The leader does.
func TestMissingKeysAreForTheLeader(t *testing.T) {
	a := ready(t)
	b := a.twin()
	b.core.Follow()
	b.core.Refresh()
	b.unseal(0, 1, 2)
	b.core.mu.Lock()
	b.core.follows = false
	err := b.core.mutateRing(tester, "test.drop", RecoveryKey, nil, func(r *keyring) error { delete(r.Keys, RecoveryKey); return nil })
	b.core.follows = true
	b.core.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	b.core.Seal(tester)
	before := b.auditText()
	b.unseal(0, 1, 2)
	if text := strings.TrimPrefix(b.auditText(), before); strings.Contains(text, "key.create") {
		t.Fatalf("one that follows made a key:\n%s", text)
	}
	if err := b.core.Lead(); err != nil {
		t.Fatal(err)
	}
	if text := strings.TrimPrefix(b.auditText(), before); !strings.Contains(text, "key.create") {
		t.Error("the leader did not make the key it needs")
	}
}

// When the root key is changed at the leader, the shares that opened this
// one are not those of the store any more.
func TestTheRootKeyWasChangedElsewhere(t *testing.T) {
	a := ready(t)
	b := a.twin()
	b.core.Follow()
	b.core.Refresh()
	b.unseal(0, 1, 2)
	a.clock = a.clock.Add(time.Hour)
	h := a.beginRekey(fiveHolders, 3)
	shares := a.handOver(h)
	if err := a.core.FinishHandover(tester, h.ID, HandoverRekey); err != nil {
		t.Fatal(err)
	}
	b.same(a)
	if err := b.core.Refresh(); err != nil {
		t.Fatal(err)
	}
	if st := b.core.Status(); !st.Sealed {
		t.Fatal("it is open with a root key that is not in use any more")
	}
	if _, _, err := b.core.GetSecret(tester, "x", "y", 0, "x"); !errors.Is(err, ErrSealed) {
		t.Fatalf("%v", err)
	}
	if !strings.Contains(b.auditText(), "the root key was changed at another key node") {
		t.Error("nobody is told why it is sealed")
	}
	b.shares = shares
	b.unseal(0, 1, 2)
	if b.core.Status().Sealed {
		t.Fatal("the new shares do not open it")
	}
}

// Shares typed in at one that follows while the root key is changed at the
// leader do not count for the new one.
func TestSharesOfBeforeDoNotCount(t *testing.T) {
	a := ready(t)
	b := a.twin()
	b.core.Follow()
	b.core.Refresh()
	for _, s := range b.shares[:2] {
		if _, err := b.core.Unseal(tester, bytes.Clone(s)); err != nil {
			t.Fatal(err)
		}
	}
	if st := b.core.Status(); st.Progress != 2 {
		t.Fatalf("%+v", st)
	}
	a.clock = a.clock.Add(time.Hour)
	h := a.beginRekey(fiveHolders, 3)
	a.handOver(h)
	if err := a.core.FinishHandover(tester, h.ID, HandoverRekey); err != nil {
		t.Fatal(err)
	}
	b.same(a)
	if err := b.core.Refresh(); err != nil {
		t.Fatal(err)
	}
	if st := b.core.Status(); st.Progress != 0 {
		t.Fatalf("%d shares of the old root key count still", st.Progress)
	}
}

// Holds is for when nobody leads and nothing can be recorded.
func TestHolds(t *testing.T) {
	a := ready(t)
	b := a.twin()
	b.core.Follow()
	if err := b.core.Refresh(); err != nil {
		t.Fatal(err)
	}
	seq, _ := b.log.Head()
	if got, err := b.core.Holds(b.shares[1:4]); err != nil || got != "2,3,4" {
		t.Fatalf("%q, %v", got, err)
	}
	other := newNode(t)
	other.init()
	bad := bytes.Clone(b.shares[2])
	bad[5] ^= 1
	for name, shares := range map[string][][]byte{
		"too few": b.shares[:2], "one twice": {b.shares[0], b.shares[0], b.shares[1]}, "a wrong one": {b.shares[0], b.shares[1], bad},
		"those of another key node": other.shares[:3], "none": nil,
	} {
		if _, err := b.core.Holds(shares); err == nil {
			t.Errorf("%s was enough", name)
		}
	}
	if st := b.core.Status(); !st.Sealed || st.Progress != 0 {
		t.Errorf("it opened: %+v", st)
	}
	if now, _ := b.log.Head(); now != seq {
		t.Error("it recorded something although it follows")
	}
}

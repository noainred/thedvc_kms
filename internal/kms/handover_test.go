package kms

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/storage"
)

// older turns the node into one initialized by a version that stored no
// checks of the key shares.
func (n *node) older() {
	n.t.Helper()
	err := n.store.Update(func(tx *storage.Tx) error {
		var sc map[string]any
		if err := json.Unmarshal(tx.Get(storage.BucketSys, storeKeySeal), &sc); err != nil {
			return err
		}
		for k := range sc {
			switch k {
			case "format", "shares", "threshold", "created":
			default:
				delete(sc, k)
			}
		}
		raw, err := json.Marshal(sc)
		if err != nil {
			return err
		}
		return tx.Put(storage.BucketSys, storeKeySeal, raw)
	})
	if err != nil {
		n.t.Fatal(err)
	}
	n.restart()
}

// handOver has every holder look at their share and enter it again.
func (n *node) handOver(h Handover) [][]byte {
	n.t.Helper()
	var got [][]byte
	for i := 1; i <= h.Shares; i++ {
		s, err := n.core.Share(tester, h.ID, i)
		if err != nil {
			n.t.Fatal(err)
		}
		got = append(got, append([]byte{}, s...))
		left, err := n.core.ConfirmShare(tester, h.ID, i, s)
		if err != nil || left != h.Shares-i {
			n.t.Fatalf("share %d: %d left, %v", i, left, err)
		}
	}
	return got
}

var fiveHolders = []string{"a@corp.example", "b@corp.example", "c@corp.example", "d@corp.example", "safe"}

func (n *node) beginRekey(holders []string, threshold int) Handover {
	n.t.Helper()
	h, err := n.core.BeginRekey(tester, Rekey{Holders: holders, Threshold: threshold, Reason: "lee left", By: []string{"jung@corp.example", "kim@corp.example"}})
	if err != nil {
		n.t.Fatal(err)
	}
	return h
}

func (n *node) stored(key string) []byte {
	n.t.Helper()
	var out []byte
	if err := n.store.View(func(tx *storage.Tx) error {
		out = bytes.Clone(tx.Get(storage.BucketSys, key))
		return nil
	}); err != nil {
		n.t.Fatal(err)
	}
	return out
}

func TestInitByHandover(t *testing.T) {
	n := newNode(t)
	h, err := n.core.BeginInit(tester, 5, 3)
	if err != nil {
		t.Fatal(err)
	}
	if h.Shares != 5 || h.Threshold != 3 || !h.Until.Equal(n.clock.Add(HandoverFor)) {
		t.Fatalf("handover: %+v", h)
	}
	// Until all of them are kept there is no key node.
	mustErr(t, n.core.FinishHandover(tester, h.ID, HandoverRekey), ErrInvalid)
	if n.core.Status().Initialized || n.stored(storeKeySeal) != nil || n.stored(storeKeyKeyring) != nil {
		t.Fatal("initialized before the shares were handed over")
	}
	n.shares = n.handOver(h)
	mustErr(t, n.core.FinishHandover(tester, h.ID, HandoverRekey), ErrInvalid)
	if err := n.core.FinishHandover(tester, h.ID, HandoverInit); err != nil {
		t.Fatal(err)
	}
	if st := n.core.Status(); !st.Initialized || !st.Sealed {
		t.Fatalf("after it: %+v", st)
	}
	n.unseal(0, 2, 4)
	n.restart()
	n.unseal(1, 2, 3)
	_, err = n.core.BeginInit(tester, 5, 3)
	mustErr(t, err, ErrAlreadyInitialized)
	mustErr(t, n.core.FinishHandover(tester, h.ID, HandoverRekey), ErrHandover)
	k, err := n.core.RootKey()
	if err != nil || len(k.Holders) != 0 || len(k.Past) != 1 || !k.Since.Equal(n.clock) {
		t.Fatalf("root key: %+v %v", k, err)
	}
}

func TestHandover(t *testing.T) {
	n := newNode(t)
	_, err := n.core.BeginInit(tester, 5, 1)
	mustErr(t, err, ErrInvalid)
	h, err := n.core.BeginInit(tester, 5, 3)
	if err != nil {
		t.Fatal(err)
	}
	s, err := n.core.Share(tester, h.ID, 2)
	if err != nil {
		t.Fatal(err)
	}
	other, err := n.core.Share(tester, h.ID, 3)
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]byte{"nothing": nil, "another one": other, "cut short": s[:32], "one bit off": append(bytes.Clone(s[:32]), s[32]^1)} {
		if left, err := n.core.ConfirmShare(tester, h.ID, 2, bad); !errors.Is(err, ErrInvalid) || left != 5 {
			t.Errorf("%s: %d left, %v", name, left, err)
		}
	}
	// Whoever wrote it down wrong looks again.
	if again, err := n.core.Share(tester, h.ID, 2); err != nil || !bytes.Equal(again, s) {
		t.Fatalf("again: %v", err)
	}
	if left, err := n.core.ConfirmShare(tester, h.ID, 2, s); err != nil || left != 4 {
		t.Fatalf("%d left, %v", left, err)
	}
	// Once it is kept nobody sees it again.
	_, err = n.core.Share(tester, h.ID, 2)
	mustErr(t, err, ErrInvalid)
	_, err = n.core.ConfirmShare(tester, h.ID, 2, s)
	mustErr(t, err, ErrInvalid)
	for _, number := range []int{0, 6, -1} {
		_, err = n.core.Share(tester, h.ID, number)
		mustErr(t, err, ErrInvalid)
	}
	for _, id := range []string{"", "0", strings.Repeat("0", 32)} {
		_, err = n.core.Share(tester, id, 1)
		mustErr(t, err, ErrHandover)
		mustErr(t, n.core.FinishHandover(tester, id, HandoverRekey), ErrHandover)
		mustErr(t, n.core.DropHandover(tester, id), ErrHandover)
	}
	// Another one replaces it.
	h2, err := n.core.BeginInit(tester, 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	_, err = n.core.Share(tester, h.ID, 1)
	mustErr(t, err, ErrHandover)
	// It does not wait for ever.
	n.clock = n.clock.Add(HandoverFor - time.Second)
	if _, err := n.core.Share(tester, h2.ID, 1); err != nil {
		t.Fatal(err)
	}
	n.clock = n.clock.Add(time.Second)
	_, err = n.core.Share(tester, h2.ID, 1)
	mustErr(t, err, ErrHandover)
	if n.core.handover != nil {
		t.Fatal("the shares are still in memory")
	}
	// It can be broken off.
	h3, err := n.core.BeginInit(tester, 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.core.DropHandover(tester, h3.ID); err != nil {
		t.Fatal(err)
	}
	mustErr(t, n.core.FinishHandover(tester, h3.ID, HandoverRekey), ErrHandover)
	if n.core.Status().Initialized {
		t.Fatal("initialized")
	}
	if text := n.auditText(); strings.Contains(text, hex.EncodeToString(s)) || strings.Contains(text, hex.EncodeToString(s[1:])) || !strings.Contains(text, `"action":"sys.share.show","target":"2"`) {
		t.Fatal("the audit log is not what it should be")
	}
}

func TestRekey(t *testing.T) {
	for name, older := range map[string]bool{"a new key node": false, "one of an earlier version": true} {
		t.Run(name, func(t *testing.T) {
			n := newNode(t)
			_, err := n.core.BeginRekey(tester, Rekey{Holders: fiveHolders, Threshold: 3})
			mustErr(t, err, ErrNotInitialized)
			n.init()
			if older {
				n.older()
			}
			_, err = n.core.BeginRekey(tester, Rekey{Holders: fiveHolders, Threshold: 3})
			mustErr(t, err, ErrSealed)
			n.unseal(0, 1, 2)
			first := n.shares
			if _, err := n.core.PutSecret(tester, "powermax-01", "root", "password", []byte("hunter2")); err != nil {
				t.Fatal(err)
			}
			set, blob := n.core.KeySet(), n.stored(storeKeyKeyring)
			n.clock = n.clock.Add(24 * time.Hour)

			_, err = n.core.BeginRekey(tester, Rekey{Holders: fiveHolders, Threshold: 6})
			mustErr(t, err, ErrInvalid)
			h := n.beginRekey(fiveHolders[:4], 2)
			// Up to the end the old root key and its shares are what counts.
			if n.core.KeySet() != set || !bytes.Equal(n.stored(storeKeyKeyring), blob) {
				t.Fatal("something changed before the shares were handed over")
			}
			shares := n.handOver(h)
			if err := n.core.Quorum(tester, "a test", first[:3]); err != nil {
				t.Fatalf("the old shares before the end: %v", err)
			}
			// A key made meanwhile is not lost.
			if _, err := n.core.RotateKey(tester, VaultKey("kr")); err != nil {
				t.Fatal(err)
			}
			var before uint64
			journal := func(on bool) {
				if err := n.store.Update(func(tx *storage.Tx) (err error) { before, err = tx.KeepJournal(on); return err }); err != nil {
					t.Fatal(err)
				}
			}
			journal(true)
			if err := n.core.FinishHandover(tester, h.ID, HandoverRekey); err != nil {
				t.Fatal(err)
			}
			// Whoever follows the journal with the shares of before cannot go
			// on from here.
			if err := n.store.View(func(tx *storage.Tx) error { _, err := tx.Waiting(before, 1<<20); return err }); !errors.Is(err, storage.ErrOverrun) {
				t.Errorf("the journal goes on over a new root key: %v", err)
			}
			journal(false)
			if n.core.KeySet() == set {
				t.Fatal("the root key is the same")
			}
			check := func(when string) {
				t.Helper()
				if v, _, err := n.core.GetSecret(tester, "powermax-01", "root", 0, "a test"); err != nil || string(v) != "hunter2" {
					t.Fatalf("%s: the vault: %q %v", when, v, err)
				}
				if k, err := n.core.Key(VaultKey("kr")); err != nil || k.Latest != 2 {
					t.Fatalf("%s: the rotated key: %+v %v", when, k, err)
				}
			}
			check("after the change")
			if err := n.core.Quorum(tester, "a test", shares[:2]); err != nil {
				t.Fatalf("the new shares: %v", err)
			}
			if err := n.core.Quorum(tester, "a test", first[:3]); err == nil {
				t.Fatal("the old shares still count")
			}

			n.restart()
			// An old share is known for what it is, and does not take the
			// new ones entered before it away.
			if st, err := n.core.Unseal(tester, shares[3]); err != nil || st.Progress != 1 {
				t.Fatalf("%+v %v", st, err)
			}
			for _, s := range first {
				if st, err := n.core.Unseal(tester, s); !errors.Is(err, ErrInvalid) || !st.Sealed || st.Progress != 1 {
					t.Fatalf("an old share: %+v %v", st, err)
				}
			}
			if st, err := n.core.Unseal(tester, shares[1]); err != nil || st.Sealed {
				t.Fatalf("%+v %v", st, err)
			}
			check("after a restart")

			k, err := n.core.RootKey()
			if err != nil {
				t.Fatal(err)
			}
			if k.Shares != 4 || k.Threshold != 2 || strings.Join(k.Holders, " ") != strings.Join(fiveHolders[:4], " ") || !k.Since.Equal(n.clock) || len(k.Past) != 2 {
				t.Fatalf("root key: %+v", k)
			}
			if a, b := k.Past[0], k.Past[1]; a.Shares != 5 || a.Threshold != 3 || a.Reason != "" || !a.At.Equal(n.clock.Add(-24*time.Hour)) || b.Reason != "lee left" || len(b.By) != 2 || !b.At.Equal(n.clock) {
				t.Fatalf("history: %+v", k.Past)
			}
			text := n.auditText()
			if !strings.Contains(text, `"action":"sys.rekey","outcome":"ok","detail":{"approver_1":"jung@corp.example"`) {
				t.Fatalf("the change is not on record:\n%s", text)
			}
			disk, err := os.ReadFile(filepath.Join(n.dir, "kms.db"))
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range append(append([][]byte{}, first...), shares...) {
				if strings.Contains(text, hex.EncodeToString(s[1:])) || bytes.Contains(disk, s[1:]) || bytes.Contains(disk, []byte(hex.EncodeToString(s[1:]))) {
					t.Fatal("a key share was written down")
				}
			}
		})
	}
}

// Sealing ends a handover, and what cannot be recorded does not happen.
func TestRekeyFails(t *testing.T) {
	n := ready(t)
	set, blob := n.core.KeySet(), n.stored(storeKeyKeyring)
	h := n.beginRekey(fiveHolders, 3)
	if err := n.core.Seal(tester); err != nil {
		t.Fatal(err)
	}
	if n.core.handover != nil {
		t.Fatal("sealed, and new key shares in memory")
	}
	mustErr(t, n.core.FinishHandover(tester, h.ID, HandoverRekey), ErrHandover)
	n.unseal(0, 1, 2)

	h = n.beginRekey(fiveHolders, 3)
	n.handOver(h)
	n.log.Close()
	mustErr(t, n.core.FinishHandover(tester, h.ID, HandoverRekey), ErrAudit)
	if n.core.KeySet() != set || !bytes.Equal(n.stored(storeKeyKeyring), blob) {
		t.Fatal("the root key was changed without a record")
	}
	_, err := n.core.BeginRekey(tester, Rekey{Holders: fiveHolders, Threshold: 3})
	mustErr(t, err, ErrAudit)
	n.restart()
	n.unseal(0, 1, 2)
	if n.core.KeySet() != set {
		t.Fatal("another root key after the restart")
	}
	// The record says no when the store does.
	h = n.beginRekey(fiveHolders, 3)
	n.handOver(h)
	n.store.Close()
	if err := n.core.FinishHandover(tester, h.ID, HandoverRekey); err == nil {
		t.Fatal("changed without a store")
	}
	if n.core.KeySet() != set {
		t.Fatal("the root key in memory is not the one on disk")
	}
}

// A mistyped share is found by itself.
func TestMistypedShare(t *testing.T) {
	n := newNode(t)
	n.init()
	bad := bytes.Clone(n.shares[1])
	bad[20] ^= 4
	n.core.Unseal(tester, n.shares[0])
	n.core.Unseal(tester, n.shares[2])
	if st, err := n.core.Unseal(tester, bad); !errors.Is(err, ErrInvalid) || st.Progress != 2 {
		t.Fatalf("%+v %v", st, err)
	}
	if st, err := n.core.Unseal(tester, n.shares[1]); err != nil || st.Sealed {
		t.Fatalf("%+v %v", st, err)
	}
}

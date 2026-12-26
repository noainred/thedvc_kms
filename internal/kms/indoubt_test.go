package kms

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/noainred/thedvc_kms/internal/storage"
)

var errDisk = errors.New("input/output error")

func (n *node) audited(want ...string) {
	n.t.Helper()
	b, err := os.ReadFile(filepath.Join(n.dir, "audit.log"))
	if err != nil {
		n.t.Fatal(err)
	}
	for _, w := range want {
		if !strings.Contains(string(b), w) {
			n.t.Errorf("not on record: %s", w)
		}
	}
}

func (n *node) onDisk(what []byte) bool {
	n.t.Helper()
	b, err := os.ReadFile(filepath.Join(n.dir, "kms.db"))
	if err != nil {
		n.t.Fatal(err)
	}
	return bytes.Contains(b, what[:64])
}

// The disk fails at the very end of a change of the root key. Whatever it
// kept, one of the two sets of shares opens the key node, and nothing is
// written that would make it neither.
func TestRekeyInDoubt(t *testing.T) {
	for name, kept := range map[string]bool{"kept": true, "not kept": false} {
		t.Run(name, func(t *testing.T) {
			n := ready(t)
			set := n.core.KeySet()
			h := n.beginRekey(fiveHolders, 3)
			shares := n.handOver(h)
			n.store.SetCommit(func(commit func() error) error {
				if !kept {
					return errDisk
				}
				return errors.Join(commit(), errDisk)
			})
			err := n.core.FinishHandover(tester, h.ID, HandoverRekey)
			if !kept {
				if err == nil || errors.Is(err, storage.ErrInDoubt) || n.core.KeySet() != set {
					t.Fatalf("%v", err)
				}
				n.audited(`"action":"sys.rekey.reverted"`)
				n.restart()
				n.unseal(0, 1, 2)
				return
			}
			mustErr(t, err, storage.ErrInDoubt)
			if !n.core.Status().Sealed {
				t.Fatal("it goes on with keys that may not be those on the disk")
			}
			_, err = n.core.RootKey()
			mustErr(t, err, storage.ErrInDoubt)
			n.audited(`"action":"sys.rekey.in-doubt"`)
			n.restart()
			if _, err := n.core.Unseal(tester, n.shares[0]); !errors.Is(err, ErrInvalid) {
				t.Fatalf("a share of before: %v", err)
			}
			n.shares = shares
			n.unseal(0, 2, 4)
			if _, err := n.core.RotateKey(tester, AuditKey); err != nil {
				t.Fatal(err)
			}
			n.restart()
			n.unseal(1, 2, 3)
		})
	}
}

// Any other change in doubt: the keys leave the memory, too.
func TestRotationInDoubt(t *testing.T) {
	n := ready(t)
	n.store.SetCommit(func(commit func() error) error { return errors.Join(commit(), errDisk) })
	_, err := n.core.RotateKey(tester, OTPSeedKey)
	mustErr(t, err, storage.ErrInDoubt)
	if !n.core.Status().Sealed {
		t.Fatal("not sealed")
	}
	n.restart()
	n.unseal(0, 1, 2)
	keys, err := n.core.ListKeys()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if k.Name == OTPSeedKey && k.Latest != 2 {
			t.Fatalf("version %d", k.Latest)
		}
	}
}

// Nothing is written over a keyring of another root key.
func TestAForeignKeyringStays(t *testing.T) {
	n := ready(t)
	foreign, err := sealKeyring(bytes.Repeat([]byte{7}, keySize), &keyring{Keys: map[string]*keyEntry{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.store.Update(func(tx *storage.Tx) error { return tx.Put(storage.BucketSys, storeKeyKeyring, foreign) }); err != nil {
		t.Fatal(err)
	}
	if _, err := n.core.RotateKey(tester, AuditKey); err == nil {
		t.Fatal("a rotation was written over it")
	}
	h := n.beginRekey(fiveHolders, 3)
	n.handOver(h)
	if err := n.core.FinishHandover(tester, h.ID, HandoverRekey); err == nil {
		t.Fatal("a change of the root key was written over it")
	}
	if !bytes.Equal(n.stored(storeKeyKeyring), foreign) {
		t.Fatal("it is not there any more")
	}
}

// What was replaced or destroyed is not left in the store's file.
func TestTheFileForgets(t *testing.T) {
	n := ready(t)
	old := n.stored(storeKeyKeyring)
	if !n.onDisk(old) {
		t.Fatal("this test does not look in the right place")
	}
	n.rekey(t)
	if n.onDisk(old) {
		t.Fatal("the keyring of before the change is still in the file: the old shares open it")
	}
	if _, err := n.core.CreateKey(tester, "app-x", TypeAES); err != nil {
		t.Fatal(err)
	}
	old = n.stored(storeKeyKeyring)
	if _, err := n.core.RotateKey(tester, VaultKey("kr")); err != nil {
		t.Fatal(err)
	}
	if n.store.ScrubDue() {
		t.Fatal("a rotation takes nothing out")
	}
	if _, err := n.core.RetireVersion(tester, VaultKey("kr"), 1); err != nil {
		t.Fatal(err)
	}
	if n.onDisk(old) {
		t.Fatal("a version that was retired is still in the file")
	}
	old = n.stored(storeKeyKeyring)
	if _, err := n.core.DisableKey(tester, "app-x"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.core.ScheduleKeyDeletion(tester, "app-x"); err != nil {
		t.Fatal(err)
	}
	n.clock = n.clock.AddDate(0, 0, 400)
	if k, err := n.core.PurgeDue(System); err != nil || k != 1 {
		t.Fatalf("destroyed %d: %v", k, err)
	}
	if n.onDisk(old) {
		t.Fatal("a key that was destroyed is still in the file")
	}
	n.restart()
	n.unseal(0, 1, 2)
}

func (n *node) rekey(t *testing.T) {
	t.Helper()
	h := n.beginRekey(fiveHolders, 3)
	shares := n.handOver(h)
	if err := n.core.FinishHandover(tester, h.ID, HandoverRekey); err != nil {
		t.Fatal(err)
	}
	n.shares = shares
}

// A share that is not on record does not count.
func TestAShareWithoutARecord(t *testing.T) {
	n := newNode(t)
	n.init()
	n.log.Close()
	for i := 0; i < 2; i++ {
		st, err := n.core.Unseal(tester, n.shares[i])
		mustErr(t, err, ErrAudit)
		if st.Progress != 0 {
			t.Fatalf("share %d counts: %+v", i, st)
		}
	}
}

func TestStopHandover(t *testing.T) {
	n := ready(t)
	if was, err := n.core.StopHandover(tester, "x"); was || err != nil {
		t.Fatalf("stopped nothing: %v %v", was, err)
	}
	set := n.core.KeySet()
	h := n.beginRekey(fiveHolders, 3)
	holders, by, err := n.core.HandedOver(h.ID)
	if err != nil || strings.Join(holders, " ") != strings.Join(fiveHolders, " ") || len(by) == 0 {
		t.Fatalf("%v %v %v", holders, by, err)
	}
	_, _, err = n.core.HandedOver("0")
	mustErr(t, err, ErrHandover)
	n.handOver(h)
	if was, err := n.core.StopHandover(tester, "an approver was locked"); !was || err != nil {
		t.Fatalf("%v %v", was, err)
	}
	mustErr(t, n.core.FinishHandover(tester, h.ID, HandoverRekey), ErrHandover)
	if n.core.KeySet() != set {
		t.Fatal("another root key")
	}
	n.audited(`"action":"sys.rekey.dropped","outcome":"ok","detail":{"reason":"an approver was locked"}`)
}

func TestFits(t *testing.T) {
	n := ready(t)
	ring := func() (k StoredKeyring) {
		n.store.View(func(tx *storage.Tx) error { k = Keyring(tx); return nil })
		return k
	}
	key, err := n.core.BackupKey()
	if err != nil {
		t.Fatal(err)
	}
	before := ring()
	if err := n.core.Fits(key, before); err != nil {
		t.Fatal(err)
	}
	n.rekey(t)
	mustErr(t, n.core.Fits(key, ring()), ErrRekeyed)
	if key, err = n.core.BackupKey(); err != nil {
		t.Fatal(err)
	}
	if err := n.core.Fits(key, before); err == nil {
		t.Fatal("the new shares outside and the old ones inside")
	}
	if err := n.core.Fits(key, ring()); err != nil {
		t.Fatal(err)
	}
	n.core.Seal(tester)
	mustErr(t, n.core.Fits(key, before), ErrSealed)
}

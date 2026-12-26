package backup

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

const (
	secret  = "Device-password-1!"
	address = "han.dr@corp.example"
)

var tester = kms.Actor{Name: "test"}

// rig is a key node, as far as backups are concerned.
type rig struct {
	t      *testing.T
	dir    string
	mu     sync.Mutex // of the clock
	clock  time.Time
	store  *storage.Store
	log    *audit.Log
	core   *kms.Core
	shares [][]byte
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, dir: t.TempDir(), clock: time.Date(2026, 12, 25, 1, 0, 0, 0, time.Local)}
	r.open()
	var err error
	if r.shares, err = r.core.Init(tester, 5, 3); err != nil {
		t.Fatal(err)
	}
	r.unseal()
	if _, err := r.core.PutSecret(tester, "stg-01", "root", "password", []byte(secret)); err != nil {
		t.Fatal(err)
	}
	err = r.store.Update(func(tx *storage.Tx) error {
		return errors.Join(tx.Put(storage.BucketAccounts, address, []byte(`{"email":"`+address+`"}`)),
			tx.Put(storage.BucketAcctAux, "session/1", []byte(`{}`)), tx.Put(storage.BucketAcctAux, "ticket/1", []byte(`{}`)),
			tx.Put(storage.BucketAcctAux, "rate/1", []byte(`{}`)))
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rig) now() time.Time { r.mu.Lock(); defer r.mu.Unlock(); return r.clock }

func (r *rig) tick(d time.Duration) { r.mu.Lock(); defer r.mu.Unlock(); r.clock = r.clock.Add(d) }

// rekey changes the root key and notes the new shares under their name.
func (r *rig) rekey(sets map[string][][]byte) {
	h, err := r.core.BeginRekey(tester, kms.Rekey{Holders: []string{"a@corp.example", "b@corp.example", "c@corp.example", "d@corp.example"}, Threshold: 3, Reason: "x"})
	if err != nil {
		r.t.Error(err)
		return
	}
	var shares [][]byte
	for i := 1; i <= h.Shares; i++ {
		s, err := r.core.Share(tester, h.ID, i)
		if err == nil {
			_, err = r.core.ConfirmShare(tester, h.ID, i, s)
		}
		if err != nil {
			r.t.Error(err)
			return
		}
		shares = append(shares, s)
	}
	if err := r.core.FinishHandover(tester, h.ID, kms.HandoverRekey); err != nil {
		r.t.Error(err)
		return
	}
	sets[r.core.KeySet()] = shares
}

func (r *rig) open() {
	r.t.Helper()
	var err error
	if r.store, err = storage.Open(filepath.Join(r.dir, "kms.db")); err != nil {
		r.t.Fatal(err)
	}
	if r.log, err = audit.Open(filepath.Join(r.dir, "audit.log")); err != nil {
		r.t.Fatal(err)
	}
	r.log.SetClock(r.now)
	if r.core, err = kms.New(kms.Config{Store: r.store, Audit: r.log, Region: "kr", Now: r.now}); err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(r.close)
}

func (r *rig) close() {
	r.core.Seal(tester)
	r.log.Close()
	r.store.Close()
}

func (r *rig) unseal() {
	r.t.Helper()
	for _, s := range r.shares[:3] {
		if _, err := r.core.Unseal(tester, s); err != nil {
			r.t.Fatal(err)
		}
	}
}

func (r *rig) backup() []byte {
	r.t.Helper()
	key, err := r.core.BackupKey()
	if err != nil {
		r.t.Fatal(err)
	}
	var b bytes.Buffer
	m, _, err := Write(&b, Source{Store: r.store, Audit: r.log, Key: key, Config: []byte(`{"region":"kr"}`), Region: "kr", Version: "1.2.3", Now: r.clock})
	if err != nil {
		r.t.Fatal(err)
	}
	if seq, hash := r.log.Head(); m.AuditSeq != seq || m.AuditHash != hash || m.Threshold != 3 {
		r.t.Fatalf("the manifest: %+v", m)
	}
	return b.Bytes()
}

func (r *rig) audit() string {
	r.t.Helper()
	raw, err := os.ReadFile(filepath.Join(r.dir, "audit.log"))
	if err != nil {
		r.t.Fatal(err)
	}
	return string(raw)
}

// read opens a backup with shares and returns the files in it.
func read(b []byte, shares [][]byte) (map[string][]byte, Manifest, error) {
	files := map[string][]byte{}
	m, err := Read(bytes.NewReader(b), func(Header) (*kms.BackupKey, error) { return kms.BackupKeyFrom(shares) },
		func(name string, size int64, r io.Reader) error {
			raw, err := io.ReadAll(r)
			if err == nil && int64(len(raw)) != size {
				err = errors.New("another size")
			}
			files[name] = raw
			return err
		})
	return files, m, err
}

func TestBackupOpensWithTheShares(t *testing.T) {
	r := newRig(t)
	b := r.backup()
	for _, plain := range []string{address, "stg-01", "audit", "kms.db", "manifest", `"region"`} {
		if bytes.Contains(b, []byte(plain)) {
			t.Errorf("the backup shows %q", plain)
		}
	}
	// Any three shares open it, not only those it was unsealed with.
	files, m, err := read(b, r.shares[2:5])
	if err != nil {
		t.Fatal(err)
	}
	if m.Region != "kr" || m.Version != "1.2.3" || !m.Created.Equal(r.clock) || m.Set != r.core.KeySet() {
		t.Errorf("the manifest: %+v", m)
	}
	if string(files[FileAudit]) != r.audit() || string(files[FileConfig]) != `{"region":"kr"}` {
		t.Error("the audit log or the configuration is not what it was")
	}
	path := filepath.Join(t.TempDir(), "kms.db")
	if err := os.WriteFile(path, files[FileStore], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := storage.Check(path); err != nil {
		t.Fatal(err)
	}

	other := newRig(t)
	forged := append([]byte{}, r.shares[0]...)
	forged[5] ^= 1
	for name, shares := range map[string][][]byte{
		"two shares":             r.shares[:2],
		"shares of another node": other.shares[:3],
		"a share that is wrong":  {forged, r.shares[1], r.shares[2]},
		"the same share twice":   {r.shares[0], r.shares[0], r.shares[1]},
		"no shares":              nil,
		"half a share":           {r.shares[0][:20], r.shares[1], r.shares[2]},
	} {
		if files, _, err := read(b, shares); err == nil || len(files) != 0 {
			t.Errorf("%s: it opened (%v)", name, err)
		}
	}
}

// Whatever is done to a backup, it is noticed.
func TestADamagedBackupIsNotOne(t *testing.T) {
	r := newRig(t)
	b := r.backup()
	if len(b) < 2000 {
		t.Fatalf("only %d bytes", len(b))
	}
	step := len(b)/150 + 1
	for n := 0; n < len(b); n += step {
		if _, _, err := read(b[:n], r.shares[:3]); err == nil {
			t.Fatalf("cut to %d of %d bytes it still passed", n, len(b))
		}
		bad := append([]byte{}, b...)
		bad[n] ^= 0x20
		if _, _, err := read(bad, r.shares[:3]); err == nil {
			t.Fatalf("changed at byte %d it still passed", n)
		}
	}
	if _, _, err := read(b[:len(b)-1], r.shares[:3]); !errors.Is(err, ErrFile) {
		t.Errorf("one byte short: %v", err)
	}
	if _, _, err := read(append(append([]byte{}, b...), 0), r.shares[:3]); !errors.Is(err, ErrFile) {
		t.Errorf("one byte long: %v", err)
	}
	// The set in the header is what the holders are asked for. A changed
	// one must not pass even with the right shares.
	other := bytes.Replace(b, []byte(r.core.KeySet()+" 3"), []byte("00000000 3"), 1)
	if bytes.Equal(other, b) {
		t.Fatal("the header does not name the set")
	}
	if _, _, err := read(other, r.shares[:3]); err == nil {
		t.Error("another set in the header passed")
	}
}

func TestASealedKeyNodeMakesNoBackup(t *testing.T) {
	r := newRig(t)
	if err := r.core.Seal(tester); err != nil {
		t.Fatal(err)
	}
	if _, err := r.core.BackupKey(); !errors.Is(err, kms.ErrSealed) {
		t.Fatalf("a key without the root key: %v", err)
	}
}

func FuzzRead(f *testing.F) {
	key, err := kms.BackupKeyFrom([][]byte{append([]byte{1}, make([]byte, 32)...), append([]byte{2}, bytes.Repeat([]byte{7}, 32)...)})
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte("age-encryption.org/v1\n-> dvc-gate-kms 00000000 3\nAAAA\n--- AAAA\n"))
	f.Add([]byte("age-encryption.org/v1\n-> X25519 AAAA\nAAAA\n--- AAAA\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, err := Read(bytes.NewReader(b), func(h Header) (*kms.BackupKey, error) {
			if !setRE.MatchString(h.Set) || h.Threshold < 2 {
				t.Fatalf("asked for the shares of %+v", h)
			}
			return key, nil
		}, func(string, int64, io.Reader) error { t.Fatal("a file without the key"); return nil })
		if err == nil {
			t.Fatal("something that is no backup passed")
		}
	})
}

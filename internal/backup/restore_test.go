package backup

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// restore is a restore of b onto a new server, whose directory it returns.
func (r *rig) restore(b []byte) (Restore, string) {
	dir := r.t.TempDir()
	return Restore{From: bytes.NewReader(b), Name: "the.backup", DataDir: dir, AuditDir: dir, Region: "kr", Now: r.now,
		Shares: func(h Header) ([][]byte, error) {
			var out [][]byte
			for _, s := range r.shares[1:4] {
				out = append(out, append([]byte{}, s...))
			}
			return out, nil
		}}, dir
}

// at is the key node in a directory, unsealed with the shares of r.
func (r *rig) at(dir string) *rig {
	r.t.Helper()
	n := &rig{t: r.t, dir: dir, clock: r.clock, shares: r.shares}
	n.open()
	n.unseal()
	return n
}

func (r *rig) password() string {
	r.t.Helper()
	v, _, err := r.core.GetSecret(tester, "stg-01", "root", 0, "a test")
	if err != nil {
		r.t.Fatal(err)
	}
	return string(v)
}

func (r *rig) has(bucket, key string) (yes bool) {
	r.store.View(func(tx *storage.Tx) error { yes = tx.Get(bucket, key) != nil; return nil })
	return yes
}

func TestRestoreOnANewServer(t *testing.T) {
	r := newRig(t)
	b := r.backup()
	do, dir := r.restore(b)
	out, err := do.Do()
	if err != nil {
		t.Fatal(err)
	}
	if out.Accounts != 1 || out.Keys != 6 || out.LogKept || out.Aside != "" || len(out.Later) != 0 {
		t.Errorf("the report: %+v", out)
	}
	if raw, err := os.ReadFile(out.Config); err != nil || string(raw) != `{"region":"kr"}` {
		t.Errorf("the configuration: %q %v", raw, err)
	}
	if got := names(t, dir); len(got) != 3 {
		t.Errorf("in the directory: %v", got)
	}
	n := r.at(dir)
	if n.password() != secret {
		t.Error("the vault is not what it was")
	}
	if n.has(storage.BucketAcctAux, "session/1") || n.has(storage.BucketAcctAux, "ticket/1") {
		t.Error("a login of before goes on")
	}
	if !n.has(storage.BucketAcctAux, "rate/1") || !n.has(storage.BucketAccounts, address) {
		t.Error("more than the logins is gone")
	}
	if !strings.Contains(n.audit(), `"actor":"restore","action":"sys.restore","target":"the.backup","outcome":"ok"`) {
		t.Error("the restore is not on record")
	}
	f, _ := os.Open(filepath.Join(dir, "audit.log"))
	defer f.Close()
	if rep, err := audit.Verify(f, nil); err != nil || rep.LastSeq <= out.AuditSeq {
		t.Errorf("the audit log: %+v %v", rep, err)
	}
}

func TestADrillChangesNothing(t *testing.T) {
	r := newRig(t)
	b := r.backup()
	do, _ := r.restore(b)
	do.DataDir, do.AuditDir, do.Check = r.dir, r.dir, true // the running key node's own
	before, log := names(t, r.dir), r.audit()
	out, err := do.Do()
	if err != nil {
		t.Fatal(err)
	}
	if out.Keys != 6 || out.Config != "" {
		t.Errorf("the report: %+v", out)
	}
	if got := names(t, r.dir); strings.Join(got, " ") != strings.Join(before, " ") {
		t.Errorf("left behind: %v", got)
	}
	if r.audit() != log || r.password() != secret {
		t.Error("the running key node was touched")
	}
}

func TestARestoreReplacesNoKeyNode(t *testing.T) {
	r := newRig(t)
	b := r.backup()
	r.close()
	do, _ := r.restore(b)
	do.DataDir, do.AuditDir = r.dir, r.dir
	asked := false
	do.Shares = func(Header) ([][]byte, error) { asked = true; return nil, errors.New("asked") }
	before := names(t, r.dir)
	if _, err := do.Do(); !errors.Is(err, ErrInPlace) || asked {
		t.Fatalf("a key node with keys in the place: %v (asked for shares: %v)", err, asked)
	}
	if got := names(t, r.dir); strings.Join(got, " ") != strings.Join(before, " ") {
		t.Errorf("the directory: %v", got)
	}
}

// One of several gets what it lacks from the others.
func TestAMemberOfAClusterIsNotRestored(t *testing.T) {
	r := newRig(t)
	b := r.backup()
	do, dir := r.restore(b)
	if err := os.WriteFile(filepath.Join(dir, "cluster.db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	asked := false
	do.Shares = func(Header) ([][]byte, error) { asked = true; return nil, errors.New("asked") }
	if _, err := do.Do(); !errors.Is(err, errInCluster) || asked {
		t.Fatalf("%v (asked for shares: %v)", err, asked)
	}
	if got := names(t, dir); len(got) != 1 {
		t.Errorf("something was put there: %v", got)
	}
}

// A key node that was just installed and started has an empty store and
// maybe a few records of its own.
func TestRestoreOverAFreshInstall(t *testing.T) {
	r := newRig(t)
	b := r.backup()
	do, dir := r.restore(b)
	fresh := &rig{t: t, dir: dir, clock: r.clock}
	fresh.open()
	if err := fresh.core.Denied(tester, "api.denied", "x", "y"); err != nil {
		t.Fatal(err)
	}
	if _, err := do.Do(); err == nil || !strings.Contains(err.Error(), "running") {
		t.Fatalf("over a running key node: %v", err)
	}
	old := fresh.audit()
	fresh.close()
	do.From = bytes.NewReader(b)
	out, err := do.Do()
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(out.Aside); err != nil || string(raw) != old || out.LogKept {
		t.Errorf("the log that was there: %q %v", raw, err)
	}
	if n := r.at(dir); n.password() != secret {
		t.Error("the vault is not what it was")
	}
}

// The store's disk broke and the audit log's did not: what happened after
// the backup is known, and goes on being known.
func TestTheLogThatOutlivedTheStoreIsKept(t *testing.T) {
	r := newRig(t)
	b := r.backup()
	if _, err := r.core.RotateKey(tester, kms.VaultKey("kr")); err != nil {
		t.Fatal(err)
	}
	if err := r.core.DeleteSecret(tester, "stg-01", "root"); err != nil {
		t.Fatal(err)
	}
	log := r.audit()
	do, dir := r.restore(b)
	// The last line was being written when the power went.
	if err := os.WriteFile(filepath.Join(dir, "audit.log"), []byte(log+`{"seq":99`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := do.Do()
	if err != nil {
		t.Fatal(err)
	}
	var later []string
	for _, e := range out.Later {
		later = append(later, e.Action)
	}
	if got := strings.Join(later, " "); !out.LogKept || out.Aside != "" || got != "key.rotate vault.delete" {
		t.Errorf("later: %q, %+v", got, out)
	}
	n := r.at(dir)
	if !strings.HasPrefix(n.audit(), log) {
		t.Error("the records after the backup are gone")
	}
	if n.password() != secret {
		t.Error("the vault is not that of the backup")
	}
}

func TestALogThatWasTamperedWithIsPutAside(t *testing.T) {
	r := newRig(t)
	b := r.backup()
	if _, err := r.core.RotateKey(tester, kms.VaultKey("kr")); err != nil {
		t.Fatal(err)
	}
	do, dir := r.restore(b)
	bad := strings.Replace(r.audit(), `"key.rotate"`, `"key.sign"`, 1)
	if err := os.WriteFile(filepath.Join(dir, "audit.log"), []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := do.Do()
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(out.Aside); out.LogKept || string(raw) != bad {
		t.Errorf("a changed log was gone on with: %+v", out)
	}
}

func TestARestoreThatFailsLeavesNothing(t *testing.T) {
	r := newRig(t)
	b := r.backup()
	cut := b[:len(b)-1]
	other := newRig(t)
	for name, c := range map[string]struct {
		b      []byte
		change func(*Restore)
	}{
		"cut short":      {cut, func(*Restore) {}},
		"another region": {b, func(d *Restore) { d.Region = "us" }},
		"wrong shares": {b, func(d *Restore) {
			d.Shares = func(Header) ([][]byte, error) { return other.shares[:3], nil }
		}},
		"too few shares": {b, func(d *Restore) {
			d.Shares = func(Header) ([][]byte, error) { return r.shares[:2], nil }
		}},
		"holders who gave up": {b, func(d *Restore) {
			d.Shares = func(Header) ([][]byte, error) { return nil, errors.New("no") }
		}},
	} {
		do, dir := r.restore(c.b)
		c.change(&do)
		if _, err := do.Do(); err == nil {
			t.Errorf("%s: restored", name)
		}
		if got := names(t, dir); len(got) != 0 {
			t.Errorf("%s: left behind: %v", name, got)
		}
	}
}

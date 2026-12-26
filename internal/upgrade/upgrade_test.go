package upgrade

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/release"
	rt "github.com/noainred/thedvc_kms/internal/release/releasetest"
)

// rig is an installer around a pretend service: "restarting" it reads the
// version file behind the link, and versions listed in broken never come up.
type rig struct {
	t        *testing.T
	in       *Installer
	dir      string
	logPath  string
	running  string
	restarts int
	broken   map[string]bool
}

func newRig(t *testing.T) (*rig, func(version string, edit func(*release.Manifest)) rt.Files) {
	t.Helper()
	pub, priv := rt.Key(t)
	trust, err := release.NewTrust(1, pub)
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	root := filepath.Join(base, "opt")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, dir: base, logPath: filepath.Join(base, "upgrade-audit.log"), broken: map[string]bool{}}
	log, err := audit.Open(r.logPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	r.in = &Installer{
		Root: root, Trust: trust, Audit: log, Actor: "tester", Keep: 2, OS: "linux", Arch: "amd64",
		MaxValidity: rt.MaxValidity, Now: func() time.Time { return rt.Now },
		HealthTimeout: 60 * time.Millisecond, HealthInterval: 5 * time.Millisecond,
		Restart: func(context.Context) error {
			r.restarts++
			raw, err := os.ReadFile(filepath.Join(root, "current", "VERSION"))
			if err != nil {
				return err
			}
			r.running = strings.TrimSpace(string(raw))
			return nil
		},
		Healthy: func(_ context.Context, version string) error {
			if r.broken[r.running] {
				return errors.New("no answer")
			}
			if r.running != version {
				return errors.New("running " + r.running)
			}
			return nil
		},
	}
	releases := filepath.Join(base, "incoming")
	if err := os.Mkdir(releases, 0o755); err != nil {
		t.Fatal(err)
	}
	return r, func(version string, edit func(*release.Manifest)) rt.Files {
		return rt.Write(t, releases, version, rt.Plain(t, version), edit, priv)
	}
}

func (r *rig) install(f rt.Files) error {
	_, err := r.in.Install(context.Background(), f.Manifest, f.Signatures, f.Bundle)
	return err
}

func (r *rig) mustInstall(f rt.Files) {
	r.t.Helper()
	if err := r.install(f); err != nil {
		r.t.Fatal(err)
	}
}

// want checks the link, the state and the releases on disk.
func (r *rig) want(current string, previous ...string) {
	r.t.Helper()
	linked, err := r.in.linked()
	if err != nil || linked != current {
		r.t.Fatalf("link points to %q (err %v), want %q", linked, err, current)
	}
	st, err := r.in.Status()
	if err != nil {
		r.t.Fatal(err)
	}
	if st.Current != current || strings.Join(st.Previous, ",") != strings.Join(previous, ",") || st.Pending != nil {
		r.t.Fatalf("state %+v, want current %q previous %v", st, current, previous)
	}
	onDisk := map[string]bool{}
	entries, _ := os.ReadDir(filepath.Join(r.in.Root, "releases"))
	for _, e := range entries {
		onDisk[e.Name()] = true
	}
	wantDisk := append([]string{}, previous...)
	if current != "" {
		wantDisk = append(wantDisk, current)
	}
	if len(onDisk) != len(wantDisk) {
		r.t.Fatalf("releases on disk %v, want %v", onDisk, wantDisk)
	}
	for _, v := range wantDisk {
		if !onDisk[v] {
			r.t.Fatalf("release %s is not on disk (have %v)", v, onDisk)
		}
	}
	if current != "" && r.running != current {
		r.t.Fatalf("the service runs %q, want %q", r.running, current)
	}
}

func (r *rig) actions() []string {
	r.t.Helper()
	raw, err := os.ReadFile(r.logPath)
	if err != nil {
		r.t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if i := strings.Index(line, `"action":"`); i >= 0 {
			rest := line[i+len(`"action":"`):]
			out = append(out, rest[:strings.Index(rest, `"`)])
		}
	}
	return out
}

func TestInstallAndKeepTwo(t *testing.T) {
	r, make := newRig(t)
	r.mustInstall(make("1.0.0", nil))
	r.want("1.0.0")
	r.mustInstall(make("1.1.0", nil))
	r.want("1.1.0", "1.0.0")
	r.mustInstall(make("1.2.0", nil))
	r.mustInstall(make("1.3.0", nil))
	// Two previous versions stay; 1.0.0 is gone.
	r.want("1.3.0", "1.2.0", "1.1.0")
	if got := strings.Join(r.actions(), " "); got != strings.TrimSpace(strings.Repeat("upgrade.start upgrade.done ", 4)) {
		t.Fatalf("audit actions: %s", got)
	}
	rep, err := verifyLog(r.logPath)
	if err != nil || rep != 8 {
		t.Fatalf("audit log: %d entries, err %v", rep, err)
	}
}

func verifyLog(path string) (uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	rep, err := audit.Verify(f, nil)
	return rep.LastSeq, err
}

func TestInstallRefusesOlderAndSame(t *testing.T) {
	r, make := newRig(t)
	older, same := make("1.4.9", nil), make("1.5.0", nil)
	r.mustInstall(same)
	for name, f := range map[string]rt.Files{"older": older, "same": same} {
		if err := r.install(f); !errors.Is(err, ErrNotNewer) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
	r.want("1.5.0")
	if r.restarts != 1 {
		t.Fatalf("the service was restarted %d times", r.restarts)
	}
	if a := r.actions(); a[len(a)-1] != "upgrade.refused" {
		t.Fatalf("audit actions: %v", a)
	}
}

// A release past its validity period, or signed for longer than this
// server allows, is refused like a bad signature: nothing changes, and the
// refusal is on record.
func TestInstallRefusesAnExpiredRelease(t *testing.T) {
	r, make := newRig(t)
	r.mustInstall(make("1.0.0", nil))
	f := make("1.1.0", nil)

	expires, _ := time.Parse(time.RFC3339, rt.Expires)
	r.in.Now = func() time.Time { return expires }
	if err := r.install(f); !errors.Is(err, release.ErrValidity) {
		t.Fatalf("at the moment it expires: err = %v", err)
	}
	r.in.Now = func() time.Time { return rt.Now }
	r.in.MaxValidity = 30 * 24 * time.Hour
	if err := r.install(f); !errors.Is(err, release.ErrValidity) {
		t.Fatalf("signed for 90 days, 30 allowed: err = %v", err)
	}
	r.want("1.0.0")
	if r.restarts != 1 {
		t.Fatalf("the service was restarted %d times", r.restarts)
	}
	if a := r.actions(); a[len(a)-1] != "upgrade.refused" || a[len(a)-2] != "upgrade.refused" {
		t.Fatalf("audit actions: %v", a)
	}
	// The version that is installed keeps running after its own release
	// has expired, and can still be gone back to.
	r.in.MaxValidity = rt.MaxValidity
	r.mustInstall(f)
	r.in.Now = func() time.Time { return expires.Add(365 * 24 * time.Hour) }
	if _, err := r.in.Rollback(context.Background()); err != nil {
		t.Fatalf("rollback after the releases expired: %v", err)
	}
	r.want("1.0.0")
	// Without a limit the installer does nothing at all.
	r.in.MaxValidity = 0
	if err := r.install(make("1.2.0", nil)); err == nil {
		t.Fatal("installed without a validity limit")
	}
}

// With two keys pinned and both required, one signature installs nothing.
func TestInstallNeedsEverySignature(t *testing.T) {
	r, _ := newRig(t)
	pubA, privA := rt.Key(t)
	pubB, privB := rt.Key(t)
	r.in.Trust, _ = release.NewTrust(2, pubA, pubB)
	dir := t.TempDir()
	one := rt.Write(t, dir, "1.0.0", rt.Plain(t, "1.0.0"), nil, privA)
	if err := r.install(one); !errors.Is(err, release.ErrSignature) {
		t.Fatalf("one of two signatures: err = %v", err)
	}
	r.want("")
	both := rt.Write(t, dir, "1.0.0", rt.Plain(t, "1.0.0"), nil, privA, privB)
	res, err := r.in.Install(context.Background(), both.Manifest, both.Signatures, both.Bundle)
	if err != nil || len(res.Signers) != 2 {
		t.Fatalf("both signatures: signers %v, err %v", res.Signers, err)
	}
	r.want("1.0.0")
}

func TestInstallRefusesBadSignatureAndBundle(t *testing.T) {
	r, make := newRig(t)
	r.mustInstall(make("1.0.0", nil))

	f := make("1.1.0", nil)
	_, stranger := rt.Key(t)
	raw, _ := os.ReadFile(f.Manifest)
	if err := os.WriteFile(f.Signatures, release.EncodeSignatures(release.Sign(raw, stranger)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := r.install(f); !errors.Is(err, release.ErrSignature) {
		t.Fatalf("stranger's signature: err = %v", err)
	}

	g := make("1.2.0", nil)
	if err := os.WriteFile(g.Bundle, rt.Plain(t, "1.2.1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := r.install(g); !errors.Is(err, release.ErrBundle) {
		t.Fatalf("swapped bundle: err = %v", err)
	}
	r.want("1.0.0")
	if r.restarts != 1 {
		t.Fatalf("the service was restarted %d times", r.restarts)
	}
	if got := strings.Join(r.actions(), " "); got != "upgrade.start upgrade.done upgrade.refused upgrade.start upgrade.failed" {
		t.Fatalf("audit actions: %s", got)
	}
}

func TestInstallRollsBackWhenTheServiceDoesNotComeUp(t *testing.T) {
	r, make := newRig(t)
	r.mustInstall(make("1.0.0", nil))
	r.broken["1.1.0"] = true
	if err := r.install(make("1.1.0", nil)); !errors.Is(err, ErrRolledBack) {
		t.Fatalf("err = %v", err)
	}
	// Back on 1.0.0, the failed release is gone, nothing is pending.
	r.want("1.0.0")
	if a := r.actions(); a[len(a)-1] != "upgrade.rolled-back" {
		t.Fatalf("audit actions: %v", a)
	}
	// The same release can be tried again once it works.
	delete(r.broken, "1.1.0")
	r.mustInstall(make("1.1.0", nil))
	r.want("1.1.0", "1.0.0")
}

// A release that starts and never says that it is up: the service manager
// goes on waiting, and the installer does not.
func TestInstallRollsBackWhenTheRestartHangs(t *testing.T) {
	r, make := newRig(t)
	r.mustInstall(make("1.0.0", nil))
	restart := r.in.Restart
	r.in.Restart = func(ctx context.Context) error {
		if err := restart(ctx); err != nil || r.running != "1.1.0" {
			return err
		}
		<-ctx.Done()
		return ctx.Err()
	}
	if err := r.install(make("1.1.0", nil)); !errors.Is(err, ErrRolledBack) {
		t.Fatalf("err = %v", err)
	}
	r.want("1.0.0")
	if r.running != "1.0.0" {
		t.Errorf("%s is running", r.running)
	}
}

func TestFirstInstallThatFailsLeavesNothing(t *testing.T) {
	r, make := newRig(t)
	r.broken["1.0.0"] = true
	if err := r.install(make("1.0.0", nil)); !errors.Is(err, ErrRolledBack) {
		t.Fatalf("err = %v", err)
	}
	r.want("")
}

func TestNoAuditNoInstall(t *testing.T) {
	r, make := newRig(t)
	r.mustInstall(make("1.0.0", nil))
	r.in.Audit.Close() // every further record fails
	if err := r.install(make("1.1.0", nil)); !errors.Is(err, ErrAudit) {
		t.Fatalf("err = %v", err)
	}
	if _, err := r.in.Rollback(context.Background()); !errors.Is(err, ErrNoPrevious) {
		t.Fatalf("rollback: err = %v", err)
	}
	linked, _ := r.in.linked()
	if linked != "1.0.0" || r.restarts != 1 {
		t.Fatalf("link %q, restarts %d", linked, r.restarts)
	}
	if _, err := os.Stat(r.in.dir("1.1.0")); !os.IsNotExist(err) {
		t.Fatal("the release was unpacked although the audit record failed")
	}
}

func TestRollback(t *testing.T) {
	r, make := newRig(t)
	if _, err := r.in.Rollback(context.Background()); !errors.Is(err, ErrNoPrevious) {
		t.Fatalf("err = %v", err)
	}
	r.mustInstall(make("1.0.0", nil))
	r.mustInstall(make("1.1.0", nil))
	r.mustInstall(make("1.2.0", nil))

	res, err := r.in.Rollback(context.Background())
	if err != nil || res.From != "1.2.0" || res.To != "1.1.0" {
		t.Fatalf("res %+v, err %v", res, err)
	}
	// 1.2.0 is not kept: going forward again takes a signed release.
	r.want("1.1.0", "1.0.0")

	// A rollback to a version that does not come up returns to where it was.
	r.broken["1.0.0"] = true
	if _, err := r.in.Rollback(context.Background()); !errors.Is(err, ErrRolledBack) {
		t.Fatalf("err = %v", err)
	}
	r.want("1.1.0", "1.0.0")

	// After the rollback, the release that was left counts as newer again.
	r.mustInstall(make("1.2.0", nil))
	r.want("1.2.0", "1.1.0", "1.0.0")
}

func TestRevokedKeyStaysRevoked(t *testing.T) {
	r, _ := newRig(t)
	pubA, privA := rt.Key(t)
	pubB, privB := rt.Key(t)
	r.in.Trust, _ = release.NewTrust(1, pubA, pubB)
	dir := t.TempDir()
	write := func(version string, edit func(*release.Manifest), keys ...ed25519.PrivateKey) rt.Files {
		return rt.Write(t, dir, version, rt.Plain(t, version), edit, keys...)
	}
	r.mustInstall(write("1.0.0", nil, privA))
	// 1.1.0, signed by B, revokes A.
	r.mustInstall(write("1.1.0", func(m *release.Manifest) { m.RevokedKeys = []string{release.KeyID(pubA)} }, privB))
	st, _ := r.in.Status()
	if len(st.Revoked) != 1 || st.Revoked[0] != release.KeyID(pubA) {
		t.Fatalf("revoked: %v", st.Revoked)
	}
	// A is still in the trust set given to the installer, and still refused.
	if err := r.install(write("1.2.0", nil, privA)); !errors.Is(err, release.ErrSignature) {
		t.Fatalf("err = %v", err)
	}
	r.mustInstall(write("1.2.0", nil, privB))
	r.want("1.2.0", "1.1.0", "1.0.0")
}

func TestRevocationIsKeptEvenWhenTheInstallFails(t *testing.T) {
	r, _ := newRig(t)
	pubA, privA := rt.Key(t)
	pubB, privB := rt.Key(t)
	r.in.Trust, _ = release.NewTrust(1, pubA, pubB)
	dir := t.TempDir()
	r.mustInstall(rt.Write(t, dir, "1.0.0", rt.Plain(t, "1.0.0"), nil, privA))
	r.broken["1.1.0"] = true
	f := rt.Write(t, dir, "1.1.0", rt.Plain(t, "1.1.0"), func(m *release.Manifest) { m.RevokedKeys = []string{release.KeyID(pubA)} }, privB)
	if err := r.install(f); !errors.Is(err, ErrRolledBack) {
		t.Fatalf("err = %v", err)
	}
	st, _ := r.in.Status()
	if len(st.Revoked) != 1 {
		t.Fatalf("revoked: %v", st.Revoked)
	}
	r.want("1.0.0")
}

func TestRecoverAfterAnInterruptedSwitch(t *testing.T) {
	r, make := newRig(t)
	r.mustInstall(make("1.0.0", nil))
	// What a crash between switching the link and finishing leaves behind:
	// the new release unpacked, the link on it, the state still pending.
	f := make("1.1.0", nil)
	m, _, a, err := r.in.verify(&State{Current: "1.0.0"}, f.Manifest, f.Signatures)
	if err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(r.in.staging(), 0o700)
	if err := release.Unpack(f.Bundle, m, a, r.in.staging(), r.in.dir("1.1.0")); err != nil {
		t.Fatal(err)
	}
	if err := r.in.saveState(&State{Current: "1.0.0", Pending: &Pending{From: "1.0.0", To: "1.1.0"}}); err != nil {
		t.Fatal(err)
	}
	if err := r.in.point("1.1.0"); err != nil {
		t.Fatal(err)
	}

	if err := r.install(make("1.2.0", nil)); !errors.Is(err, ErrInterrupted) {
		t.Fatalf("install: err = %v", err)
	}
	if _, err := r.in.Rollback(context.Background()); !errors.Is(err, ErrInterrupted) {
		t.Fatalf("rollback: err = %v", err)
	}
	if _, err := r.in.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.want("1.0.0")
	r.mustInstall(make("1.2.0", nil))
	r.want("1.2.0", "1.0.0")
}

func TestRefusesAStateThatDoesNotMatchTheDisk(t *testing.T) {
	r, make := newRig(t)
	r.mustInstall(make("1.0.0", nil))
	r.mustInstall(make("1.1.0", nil))
	// Someone moved the link by hand.
	if err := r.in.point("1.0.0"); err != nil {
		t.Fatal(err)
	}
	if err := r.install(make("1.2.0", nil)); !errors.Is(err, ErrState) {
		t.Fatalf("err = %v", err)
	}
}

func TestRefusesARootOthersCanWrite(t *testing.T) {
	r, make := newRig(t)
	if err := os.Chmod(r.in.Root, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := r.install(make("1.0.0", nil)); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Fatalf("err = %v", err)
	}
}

func TestOneAtATime(t *testing.T) {
	r, make := newRig(t)
	unlock, err := lock(filepath.Join(r.in.Root, "lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := r.install(make("1.0.0", nil)); !errors.Is(err, ErrBusy) {
		t.Fatalf("err = %v", err)
	}
}

func TestCheckChangesNothing(t *testing.T) {
	r, make := newRig(t)
	f := make("1.0.0", nil)
	m, signers, err := r.in.Check(f.Manifest, f.Signatures, f.Bundle)
	if err != nil || m.Version != "1.0.0" || len(signers) != 1 {
		t.Fatalf("m %+v, signers %v, err %v", m, signers, err)
	}
	if entries, _ := os.ReadDir(r.in.Root); len(entries) != 0 {
		t.Fatalf("check left %d entries under the root", len(entries))
	}
	if err := os.WriteFile(f.Bundle, []byte("other"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.in.Check(f.Manifest, f.Signatures, f.Bundle); !errors.Is(err, release.ErrBundle) {
		t.Fatalf("err = %v", err)
	}
}

// A write that fails must not replace the file: the state on disk stays the
// one that was there. /dev/full refuses every write with "no space left".
func TestWriteAtomicKeepsTheOldFileWhenTheWriteFails(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("no /dev/full on this system")
	}
	file := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(file, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/full", file+".tmp"); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic(file, []byte("new\n")); err == nil {
		t.Fatal("a write that failed was reported as done")
	}
	got, err := os.ReadFile(file)
	if err != nil || string(got) != "old\n" {
		t.Fatalf("the file is now %q, %v", got, err)
	}
}

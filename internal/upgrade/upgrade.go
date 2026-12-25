// Package upgrade replaces the installed program with a verified release
// and goes back to the previous one when the new one does not come up.
//
// Everything lives under one directory that only the installer can write:
//
//	<root>/releases/<version>/   one unpacked release each
//	<root>/current               symbolic link to the release in use
//	<root>/state.json            what is installed, what was, revoked keys
//	<root>/staging/              bundles being checked
//
// The service runs from <root>/current as its own account and cannot write
// anywhere under <root>, so a compromised service cannot replace its own
// program. The installer is a separate program, run as root.
//
// Order of an install: verify the signature, check the version is newer,
// write the audit record, unpack, switch the link, restart, wait for the
// service to report the new version. If it does not, the link goes back
// and the service is restarted on the old version. No audit record, no
// install.
//
// Not reviewed by an independent party yet.
package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/release"
)

var (
	// ErrBusy: another install or rollback is running.
	ErrBusy = errors.New("upgrade: another upgrade is in progress")
	// ErrNotNewer: the release is not newer than the installed one.
	ErrNotNewer = errors.New("upgrade: the release is not newer than the installed version")
	// ErrAudit: the audit record could not be written, so nothing was done.
	ErrAudit = errors.New("upgrade: audit record could not be written")
	// ErrRolledBack: the new version did not come up; the old one is back.
	ErrRolledBack = errors.New("upgrade: the new version did not come up and was rolled back")
	// ErrInterrupted: an earlier run stopped half way; Recover has to run.
	ErrInterrupted = errors.New("upgrade: an earlier upgrade was interrupted; run recover first")
	// ErrState: what is on disk does not match the recorded state.
	ErrState = errors.New("upgrade: the installation directory does not match its recorded state")
	// ErrNoPrevious: there is no earlier version to go back to.
	ErrNoPrevious = errors.New("upgrade: no previous version is kept")
)

// State is what the installer remembers between runs.
type State struct {
	Current string `json:"current,omitempty"`
	// Previous lists the versions kept for a rollback, most recent first.
	Previous []string `json:"previous,omitempty"`
	// Revoked lists signing keys a signed manifest has revoked. They stay
	// refused even if they are still in the trust file.
	Revoked []string `json:"revoked_keys,omitempty"`
	// Pending is set while the link is being switched.
	Pending *Pending `json:"pending,omitempty"`
}

// Pending names a switch that has started and not finished.
type Pending struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// Installer installs releases under Root.
type Installer struct {
	Root  string
	Trust release.Trust
	Audit *audit.Log
	// Actor is who runs the installer, for the audit log.
	Actor string
	// Restart restarts the service so that it runs from Root/current.
	Restart func(ctx context.Context) error
	// Healthy returns nil once the service is up and reports version.
	Healthy func(ctx context.Context, version string) error
	// HealthTimeout is how long the service gets to restart, and then to
	// say which version it is.
	HealthTimeout  time.Duration
	HealthInterval time.Duration
	// Keep is how many previous versions stay on disk.
	Keep int
	// MaxValidity is the longest validity period a release may be signed
	// for. A release that is expired, or signed for longer, is refused.
	MaxValidity time.Duration
	// Now is the clock. Nil means the system clock.
	Now      func() time.Time
	OS, Arch string
}

// Result describes a finished install or rollback.
type Result struct {
	From, To string
	Signers  []string
}

func (i *Installer) now() time.Time {
	if i.Now != nil {
		return i.Now()
	}
	return time.Now()
}

func (i *Installer) dir(version string) string { return filepath.Join(i.Root, "releases", version) }
func (i *Installer) link() string              { return filepath.Join(i.Root, "current") }
func (i *Installer) statePath() string         { return filepath.Join(i.Root, "state.json") }
func (i *Installer) staging() string           { return filepath.Join(i.Root, "staging") }

// open takes the lock, reads the state and checks it against the disk.
func (i *Installer) open(allowPending bool) (*State, func(), error) {
	if i.Audit == nil || i.Restart == nil || i.Healthy == nil || i.MaxValidity <= 0 {
		return nil, nil, errors.New("upgrade: installer is not fully configured")
	}
	if err := checkOwned(i.Root); err != nil {
		return nil, nil, err
	}
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{{filepath.Join(i.Root, "releases"), 0o755}, {i.staging(), 0o700}} {
		if err := os.MkdirAll(d.path, d.mode); err != nil {
			return nil, nil, fmt.Errorf("upgrade: %w", err)
		}
	}
	unlock, err := lock(filepath.Join(i.Root, "lock"))
	if err != nil {
		return nil, nil, err
	}
	st, err := i.readState()
	if err != nil {
		unlock()
		return nil, nil, err
	}
	if st.Pending != nil {
		if !allowPending {
			unlock()
			return nil, nil, fmt.Errorf("%w (%s to %s)", ErrInterrupted, orNone(st.Pending.From), st.Pending.To)
		}
		return st, unlock, nil
	}
	linked, err := i.linked()
	if err != nil {
		unlock()
		return nil, nil, err
	}
	if linked != st.Current {
		unlock()
		return nil, nil, fmt.Errorf("%w: the link points to %s, the state says %s", ErrState, orNone(linked), orNone(st.Current))
	}
	return st, unlock, nil
}

// checkOwned refuses a root directory that others could write to: whoever
// can write there can replace the program without a signature.
func checkOwned(root string) error {
	fi, err := os.Lstat(root)
	if err != nil {
		return fmt.Errorf("upgrade: %w", err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("upgrade: %s is not a directory", root)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("upgrade: %s is writable by group or others", root)
	}
	if err := ownedByCaller(fi, root); err != nil {
		return err
	}
	return Trusted(root)
}

func (i *Installer) readState() (*State, error) {
	raw, err := os.ReadFile(i.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return &State{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("upgrade: %w", err)
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("%w: state file: %v", ErrState, err)
	}
	for _, v := range append([]string{st.Current}, st.Previous...) {
		if v == "" {
			continue
		}
		if _, err := release.ParseVersion(v); err != nil {
			return nil, fmt.Errorf("%w: state file names version %q", ErrState, v)
		}
	}
	return &st, nil
}

func (i *Installer) saveState(st *State) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(i.statePath(), append(raw, '\n'))
}

// writeAtomic replaces a file so that a crash leaves the old or the new
// content, never half of one.
func writeAtomic(file string, data []byte) error {
	tmp := file + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("upgrade: %w", err)
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, file)
	}
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("upgrade: %w", err)
	}
	return syncDir(filepath.Dir(file))
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("upgrade: %w", err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("upgrade: %w", err)
	}
	return nil
}

// linked returns the version the link points to, "" if there is no link.
func (i *Installer) linked() (string, error) {
	target, err := os.Readlink(i.link())
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrState, err)
	}
	version, ok := strings.CutPrefix(filepath.ToSlash(target), "releases/")
	if _, perr := release.ParseVersion(version); !ok || perr != nil {
		return "", fmt.Errorf("%w: the link points to %q", ErrState, target)
	}
	return version, nil
}

// point switches the link in one step. version "" removes it.
func (i *Installer) point(version string) error {
	if version == "" {
		if err := os.Remove(i.link()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("upgrade: %w", err)
		}
		return syncDir(i.Root)
	}
	tmp := i.link() + ".new"
	os.Remove(tmp)
	if err := os.Symlink(filepath.Join("releases", version), tmp); err != nil {
		return fmt.Errorf("upgrade: %w", err)
	}
	if err := os.Rename(tmp, i.link()); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("upgrade: %w", err)
	}
	return syncDir(i.Root)
}

// activate switches to version, restarts the service and waits until it
// reports that version.
func (i *Installer) activate(ctx context.Context, version string) error {
	if err := i.point(version); err != nil {
		return err
	}
	if version == "" {
		return nil
	}
	timeout, interval := i.HealthTimeout, i.HealthInterval
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	if interval <= 0 {
		interval = time.Second
	}
	// The service manager answers once the service says that it is up. One
	// that never says so must not keep the old version from coming back.
	restart, done := context.WithTimeout(ctx, timeout)
	err := i.Restart(restart)
	done()
	if err != nil {
		return fmt.Errorf("restarting the service: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		err := i.Healthy(ctx, version)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the service did not come up as %s: %w", version, err)
		case <-time.After(interval):
		}
	}
}

func (i *Installer) record(action, target, outcome string, detail map[string]string) error {
	_, err := i.Audit.Append(audit.Event{
		Actor: i.Actor, Source: "installer", Action: action, Target: target,
		Outcome: outcome, Detail: detail,
	})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAudit, err)
	}
	return nil
}

// Check verifies a release without installing anything. bundle may be ""
// to check the manifest alone.
func (i *Installer) Check(manifestFile, signatureFile, bundle string) (*release.Manifest, []string, error) {
	st, err := i.readState()
	if err != nil {
		return nil, nil, err
	}
	m, signers, a, err := i.verify(st, manifestFile, signatureFile)
	if err != nil {
		return nil, nil, err
	}
	if bundle == "" {
		return m, signers, nil
	}
	tmp, err := os.MkdirTemp("", "dvc-upgrade-check-")
	if err != nil {
		return nil, nil, fmt.Errorf("upgrade: %w", err)
	}
	defer os.RemoveAll(tmp)
	if err := release.Unpack(bundle, m, a, tmp, filepath.Join(tmp, "out")); err != nil {
		return nil, nil, err
	}
	return m, signers, nil
}

func (i *Installer) verify(st *State, manifestFile, signatureFile string) (*release.Manifest, []string, release.Artifact, error) {
	manifest, err := release.ReadSmall(manifestFile)
	if err != nil {
		return nil, nil, release.Artifact{}, fmt.Errorf("upgrade: manifest: %w", err)
	}
	signatures, err := release.ReadSmall(signatureFile)
	if err != nil {
		return nil, nil, release.Artifact{}, fmt.Errorf("upgrade: signature file: %w", err)
	}
	m, signers, err := release.Verify(manifest, signatures, i.Trust.Without(st.Revoked), i.now(), i.MaxValidity)
	if err != nil {
		return nil, nil, release.Artifact{}, err
	}
	if st.Current != "" {
		cur, _ := release.ParseVersion(st.Current)
		next, _ := release.ParseVersion(m.Version)
		if next.Compare(cur) <= 0 {
			return nil, nil, release.Artifact{}, fmt.Errorf("%w: installed %s, release %s", ErrNotNewer, st.Current, m.Version)
		}
	}
	a, err := m.Artifact(i.OS, i.Arch)
	if err != nil {
		return nil, nil, release.Artifact{}, err
	}
	return m, signers, a, nil
}

// Install verifies the release and switches to it.
func (i *Installer) Install(ctx context.Context, manifestFile, signatureFile, bundle string) (Result, error) {
	st, unlock, err := i.open(false)
	if err != nil {
		return Result{}, err
	}
	defer unlock()

	m, signers, a, err := i.verify(st, manifestFile, signatureFile)
	if err != nil {
		// A refused release is worth a record, but a failure to write
		// that record must not hide why the release was refused.
		i.record("upgrade.refused", "", audit.OutcomeDenied, map[string]string{"reason": err.Error(), "installed": st.Current})
		return Result{}, err
	}
	res := Result{From: st.Current, To: m.Version, Signers: signers}
	detail := map[string]string{
		"from": st.Current, "sha256": a.SHA256, "signed_by": strings.Join(signers, " "),
	}
	// From here on things change. Nothing changes without this record.
	if err := i.record("upgrade.start", m.Version, audit.OutcomeOK, detail); err != nil {
		return res, err
	}
	// What the signed manifest revokes stays revoked, whatever happens next.
	if added := merge(&st.Revoked, m.RevokedKeys); added {
		if err := i.saveState(st); err != nil {
			return res, i.failed(m.Version, err)
		}
	}
	dest := i.dir(m.Version)
	// A directory of this version can only be what a failed run left.
	if err := os.RemoveAll(dest); err != nil {
		return res, i.failed(m.Version, err)
	}
	if err := release.Unpack(bundle, m, a, i.staging(), dest); err != nil {
		return res, i.failed(m.Version, err)
	}
	if err := syncDir(filepath.Dir(dest)); err != nil {
		os.RemoveAll(dest)
		return res, i.failed(m.Version, err)
	}

	st.Pending = &Pending{From: st.Current, To: m.Version}
	if err := i.saveState(st); err != nil {
		os.RemoveAll(dest)
		return res, i.failed(m.Version, err)
	}
	if err := i.activate(ctx, m.Version); err != nil {
		return res, i.back(ctx, st, err)
	}
	if st.Current != "" {
		st.Previous = append([]string{st.Current}, st.Previous...)
	}
	st.Current, st.Pending = m.Version, nil
	if err := i.saveState(st); err != nil {
		return res, fmt.Errorf("upgrade: %s is running, but the state could not be saved: %w", m.Version, err)
	}
	pruneErr := i.prune(st)
	if err := i.record("upgrade.done", m.Version, audit.OutcomeOK, map[string]string{"from": res.From}); err != nil {
		return res, fmt.Errorf("%s is running, but: %w", m.Version, err)
	}
	return res, pruneErr
}

// failed records an install that stopped before the link was touched.
func (i *Installer) failed(version string, cause error) error {
	if err := i.record("upgrade.failed", version, audit.OutcomeError, map[string]string{"reason": cause.Error()}); err != nil {
		return fmt.Errorf("%v; and %w", cause, err)
	}
	return cause
}

// back undoes a switch that did not work: link and service return to
// Pending.From, and the release that failed is removed unless it is one of
// the kept versions.
func (i *Installer) back(ctx context.Context, st *State, cause error) error {
	p := st.Pending
	undo := i.activate(ctx, p.From)
	if undo == nil {
		if !contains(st.Previous, p.To) {
			os.RemoveAll(i.dir(p.To))
		}
		st.Pending = nil
		undo = i.saveState(st)
	}
	detail := map[string]string{"reason": cause.Error(), "back_to": p.From}
	outcome := audit.OutcomeError
	if undo != nil {
		detail["rollback_error"] = undo.Error()
	}
	recErr := i.record("upgrade.rolled-back", p.To, outcome, detail)
	switch {
	case undo != nil:
		return fmt.Errorf("upgrade: %s did not come up (%v) and going back to %s failed too: %v; run recover", p.To, cause, orNone(p.From), undo)
	case recErr != nil:
		return fmt.Errorf("%w: %v; and %v", ErrRolledBack, cause, recErr)
	}
	return fmt.Errorf("%w: %v", ErrRolledBack, cause)
}

// prune removes kept versions beyond Keep.
func (i *Installer) prune(st *State) error {
	keep := i.Keep
	if keep < 0 {
		keep = 0
	}
	if len(st.Previous) <= keep {
		return nil
	}
	drop := st.Previous[keep:]
	st.Previous = st.Previous[:keep]
	if err := i.saveState(st); err != nil {
		return err
	}
	for _, v := range drop {
		if err := os.RemoveAll(i.dir(v)); err != nil {
			return fmt.Errorf("upgrade: removing old version %s: %w", v, err)
		}
	}
	return nil
}

// Rollback goes back to the most recent kept version.
func (i *Installer) Rollback(ctx context.Context) (Result, error) {
	st, unlock, err := i.open(false)
	if err != nil {
		return Result{}, err
	}
	defer unlock()
	if len(st.Previous) == 0 {
		return Result{}, ErrNoPrevious
	}
	target := st.Previous[0]
	res := Result{From: st.Current, To: target}
	if fi, err := os.Stat(i.dir(target)); err != nil || !fi.IsDir() {
		return res, fmt.Errorf("%w: kept version %s is not on disk", ErrState, target)
	}
	if err := i.record("rollback.start", target, audit.OutcomeOK, map[string]string{"from": st.Current}); err != nil {
		return res, err
	}
	st.Pending = &Pending{From: st.Current, To: target}
	if err := i.saveState(st); err != nil {
		return res, i.failed(target, err)
	}
	if err := i.activate(ctx, target); err != nil {
		return res, i.back(ctx, st, err)
	}
	left := st.Current
	st.Current, st.Previous, st.Pending = target, st.Previous[1:], nil
	if err := i.saveState(st); err != nil {
		return res, fmt.Errorf("upgrade: %s is running, but the state could not be saved: %w", target, err)
	}
	// The version that was left is not kept: going forward again takes a
	// signed release, like any other install.
	rmErr := os.RemoveAll(i.dir(left))
	if err := i.record("rollback.done", target, audit.OutcomeOK, map[string]string{"from": left}); err != nil {
		return res, fmt.Errorf("%s is running, but: %w", target, err)
	}
	if rmErr != nil {
		return res, fmt.Errorf("upgrade: removing %s: %w", left, rmErr)
	}
	return res, nil
}

// Recover finishes what an interrupted run left: it goes back to the
// version that ran before the switch began.
func (i *Installer) Recover(ctx context.Context) (Result, error) {
	st, unlock, err := i.open(true)
	if err != nil {
		return Result{}, err
	}
	defer unlock()
	if st.Pending == nil {
		return Result{From: st.Current, To: st.Current}, nil
	}
	p := *st.Pending
	res := Result{From: p.To, To: p.From}
	if err := i.record("recover.start", p.From, audit.OutcomeOK, map[string]string{"interrupted": p.To}); err != nil {
		return res, err
	}
	if err := i.activate(ctx, p.From); err != nil {
		i.record("recover.failed", p.From, audit.OutcomeError, map[string]string{"reason": err.Error()})
		return res, fmt.Errorf("upgrade: recover: %w", err)
	}
	if !contains(st.Previous, p.To) {
		os.RemoveAll(i.dir(p.To))
	}
	st.Pending = nil
	if err := i.saveState(st); err != nil {
		return res, err
	}
	return res, i.record("recover.done", p.From, audit.OutcomeOK, nil)
}

// Status returns the recorded state without changing anything.
func (i *Installer) Status() (*State, error) { return i.readState() }

func merge(dst *[]string, add []string) bool {
	added := false
	for _, a := range add {
		if !contains(*dst, a) {
			*dst = append(*dst, a)
			added = true
		}
	}
	return added
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func orNone(v string) string {
	if v == "" {
		return "none"
	}
	return v
}

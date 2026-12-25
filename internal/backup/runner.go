package backup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// Assumed values.
const (
	DefaultAt   = "02:00"
	DefaultKeep = 30

	retryAfter = time.Hour      // after a backup that failed
	tooLong    = time.Hour      // a backup still running is reported as failed
	mailAgain  = 24 * time.Hour // while backups keep failing
)

const action = "sys.backup"

// ErrBusy is returned while another backup is being made.
var ErrBusy = errors.New("backup: one is being made already")

// Config is what NewRunner needs.
type Config struct {
	Store   *storage.Store
	Audit   *audit.Log
	Core    *kms.Core
	Conf    []byte // the configuration file
	Version string

	Dir  string // where the backups go
	At   string // when, every day, by the server's clock: "02:00"
	Keep int    // how many are kept; 0 keeps all
	Work string // a directory on the key node for the one being made

	// Failed tells people that a backup failed. May be nil.
	Failed func(a kms.Actor, reason string) error
	Logf   func(string, ...any)
	Now    func() time.Time // nil means time.Now
	// Busy is held while a backup is made. Runners that follow each other
	// share it: one of before may still be waiting for its disk.
	Busy *sync.Mutex // nil: one of its own
}

// Runner makes the backups of a key node: every day, and soon after a
// change of the keys, for a key that is in no backup is lost with the disk.
type Runner struct {
	cfg Config
	at  time.Duration // since midnight
}

// Last is what is known of the backups, kept in the store.
type Last struct {
	At       time.Time `json:"at"` // when the last good one was made
	File     string    `json:"file,omitempty"`
	Size     int64     `json:"size,omitempty"`
	Seq      uint64    `json:"seq,omitempty"`     // the last audit entry in it
	Keyring  string    `json:"keyring,omitempty"` // the mark of the keyring in it
	Set      string    `json:"set,omitempty"`     // the key shares that open it
	FailedAt time.Time `json:"failed_at"`         // zero after a good one
	Reason   string    `json:"reason,omitempty"`
	MailedAt time.Time `json:"mailed_at"`
}

const storeKeyLast = "backup"

var atRE = regexp.MustCompile(`^([01][0-9]|2[0-3]):([0-5][0-9])$`)

// ParseAt reads a time of day.
func ParseAt(s string) (time.Duration, error) {
	m := atRE.FindStringSubmatch(s)
	if m == nil {
		return 0, fmt.Errorf("%q is not a time of day such as 02:00", s)
	}
	h, _ := strconv.Atoi(m[1])
	min, _ := strconv.Atoi(m[2])
	return time.Duration(h)*time.Hour + time.Duration(min)*time.Minute, nil
}

// NewRunner checks the configuration. It does not need the directory to be
// there yet: a disk that is not mounted keeps no key node from starting.
func NewRunner(cfg Config) (*Runner, error) {
	if cfg.Store == nil || cfg.Audit == nil || cfg.Core == nil || cfg.Work == "" {
		return nil, errors.New("backup: a store, an audit log, a core and a work directory are required")
	}
	if !filepath.IsAbs(cfg.Dir) {
		return nil, errors.New("backup: the directory has to be an absolute path")
	}
	if cfg.Keep < 0 {
		return nil, errors.New("backup: how many are kept cannot be negative")
	}
	at, err := ParseAt(cfg.At)
	if err != nil {
		return nil, fmt.Errorf("backup: %w", err)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.Busy == nil {
		cfg.Busy = new(sync.Mutex)
	}
	return &Runner{cfg: cfg, at: at}, nil
}

// Run makes the backups that are due until ctx is done.
func (r *Runner) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		if r.Due() {
			r.watched()
		}
		select {
		case <-t.C:
		case <-ctx.Done():
			return
		}
	}
}

// watched makes one and reports it when it takes too long: a network disk
// that stopped answering gives no error, it just never ends.
func (r *Runner) watched() {
	late := time.AfterFunc(tooLong, func() {
		r.failed(kms.System, "a backup has been running for more than "+tooLong.String()+"; the directory may have stopped answering")
	})
	defer late.Stop()
	if _, err := r.Make(kms.System); err != nil && !errors.Is(err, ErrBusy) {
		r.cfg.Logf("backup: %v", err)
	}
}

// Due reports whether a backup should be made now.
func (r *Runner) Due() bool {
	if st := r.cfg.Core.Status(); !st.Initialized || st.Sealed {
		return false
	}
	var last Last
	keyring := ""
	err := r.cfg.Store.View(func(tx *storage.Tx) (err error) {
		keyring = kms.KeyringMark(tx)
		last, err = lastOf(tx)
		return err
	})
	if err != nil {
		r.cfg.Logf("backup: %v", err)
		return false
	}
	now := r.cfg.Now()
	if !last.FailedAt.IsZero() && now.Sub(last.FailedAt) < retryAfter && !now.Before(last.FailedAt) {
		// Not after a change of the root key: until there is a backup the
		// new key shares open, those of before cannot be thrown away.
		if root, err := r.cfg.Core.RootKey(); err != nil || !root.Since.After(last.FailedAt) {
			return false
		}
	}
	return last.At.Before(r.slot(now)) || last.Keyring != keyring
}

// slot is the last time of day a backup was due before now.
func (r *Runner) slot(now time.Time) time.Time {
	l := now.Local()
	at := func(day int) time.Time {
		return time.Date(l.Year(), l.Month(), day, 0, int(r.at/time.Minute), 0, 0, l.Location())
	}
	if t := at(l.Day()); !t.After(now) {
		return t
	}
	return at(l.Day() - 1)
}

func lastOf(tx *storage.Tx) (Last, error) {
	var l Last
	raw := tx.Get(storage.BucketSys, storeKeyLast)
	if raw == nil {
		return l, nil
	}
	if err := json.Unmarshal(raw, &l); err != nil {
		return l, fmt.Errorf("backup: what is kept about the last one is unreadable: %w", err)
	}
	return l, nil
}

// Last returns what is known of the backups.
func (r *Runner) Last() (l Last, err error) {
	err = r.cfg.Store.View(func(tx *storage.Tx) (err error) { l, err = lastOf(tx); return err })
	return l, err
}

// SameDisk reports whether the backups are on the same file system as the
// store. One broken disk would then take both.
func (r *Runner) SameDisk() bool { return sameDisk(r.cfg.Dir, r.cfg.Work) }

// Dir is where the backups go.
func (r *Runner) Dir() string { return r.cfg.Dir }

// Running reports whether one is being made.
func (r *Runner) Running() bool {
	if r.cfg.Busy.TryLock() {
		r.cfg.Busy.Unlock()
		return false
	}
	return true
}

// Start begins one and does not wait for it: Last tells what became of it.
func (r *Runner) Start(a kms.Actor) error {
	switch st := r.cfg.Core.Status(); {
	case !st.Initialized:
		return kms.ErrNotInitialized
	case st.Sealed:
		return kms.ErrSealed
	}
	if !r.cfg.Busy.TryLock() {
		return ErrBusy
	}
	go func() {
		defer r.cfg.Busy.Unlock()
		if _, err := r.locked(a); err != nil {
			r.cfg.Logf("backup: %v", err)
		}
	}()
	return nil
}

// Make makes one now. It is on record whether it worked or not, and one
// that is not on record is not kept.
func (r *Runner) Make(a kms.Actor) (Last, error) {
	if !r.cfg.Busy.TryLock() {
		return Last{}, ErrBusy
	}
	defer r.cfg.Busy.Unlock()
	return r.locked(a)
}

func (r *Runner) locked(a kms.Actor) (Last, error) {
	last, err := r.make(a)
	if err == nil {
		r.thin()
		return last, nil
	}
	if errors.Is(err, kms.ErrSealed) || errors.Is(err, kms.ErrNotInitialized) {
		return Last{}, err
	}
	r.failed(a, err.Error())
	return Last{}, err
}

func (r *Runner) make(a kms.Actor) (last Last, err error) {
	if info, err := os.Stat(r.cfg.Dir); err != nil {
		return last, fmt.Errorf("backup: the directory: %w", err)
	} else if !info.IsDir() {
		return last, fmt.Errorf("backup: %s is not a directory", r.cfg.Dir)
	}
	now := r.cfg.Now().UTC().Truncate(time.Second)

	// It is written on the key node's own disk first. The store must not
	// be held while a network disk takes its time: changes would wait.
	work := filepath.Join(r.cfg.Work, "backup.tmp")
	tmp, err := create(work)
	if err != nil {
		return last, fmt.Errorf("backup: %w", err)
	}
	defer os.Remove(work)
	defer tmp.Close()
	key, m, keyring, err := r.cfg.whole(tmp, now)
	if err != nil {
		return last, err
	}
	defer key.Wipe()
	size, err := tmp.Seek(0, io.SeekCurrent)
	if err != nil {
		return last, fmt.Errorf("backup: %w", err)
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return last, fmt.Errorf("backup: %w", err)
	}

	name := r.name(now)
	path := filepath.Join(r.cfg.Dir, name)
	if _, err := os.Lstat(path); err == nil {
		return last, fmt.Errorf("backup: %s is there already", path)
	}
	part := path + ".part"
	out, err := create(part)
	if err != nil {
		return last, fmt.Errorf("backup: %w", err)
	}
	defer os.Remove(part) // gone already if all went well
	_, err = io.Copy(out, tmp)
	if err = errors.Join(err, out.Sync(), out.Close()); err != nil {
		return last, fmt.Errorf("backup: writing %s: %w", part, err)
	}
	// Read back from where it is kept, with the key it is to be opened
	// with. A backup nobody has opened is a guess.
	if err := verify(part, key, m); err != nil {
		return last, fmt.Errorf("backup: reading %s back: %w", part, err)
	}
	if err := errors.Join(os.Rename(part, path), syncDir(r.cfg.Dir)); err != nil {
		return last, fmt.Errorf("backup: %w", err)
	}
	last = Last{At: now, File: name, Size: size, Seq: m.AuditSeq, Keyring: keyring.Mark(), Set: m.Set}
	err = r.keep(last, func() error {
		return r.cfg.Core.Report(a, action, name, map[string]string{
			"size": strconv.FormatInt(size, 10), "audit_seq": strconv.FormatUint(m.AuditSeq, 10), "key_set": m.Set}, nil)
	})
	if err != nil {
		return Last{}, errors.Join(err, os.Remove(path))
	}
	r.cfg.Logf("backup: %s, %d bytes", path, size)
	return last, nil
}

// Whole makes a backup at path, for somebody who takes it elsewhere: the
// recovery server. It is read back as any other. Of the configuration it
// takes what Write needs.
func Whole(path string, cfg Config) (m Manifest, err error) {
	f, err := create(path)
	if err != nil {
		return m, fmt.Errorf("backup: %w", err)
	}
	defer f.Close()
	defer func() {
		if err != nil {
			os.Remove(path)
		}
	}()
	key, m, _, err := cfg.whole(f, cfg.Now().UTC().Truncate(time.Second))
	if err != nil {
		return m, err
	}
	defer key.Wipe()
	if err := errors.Join(f.Sync(), verify(path, key, m)); err != nil {
		return m, fmt.Errorf("backup: reading %s back: %w", path, err)
	}
	return m, nil
}

// whole fills tmp with a backup, and begins again if the root key is
// changed meanwhile.
func (cfg *Config) whole(tmp *os.File, now time.Time) (*kms.BackupKey, Manifest, kms.StoredKeyring, error) {
	key, m, ring, err := cfg.write(tmp, now)
	for try := 1; errors.Is(err, kms.ErrRekeyed) && try < 3; try++ {
		key, m, ring, err = cfg.write(tmp, now)
	}
	return key, m, ring, err
}

// write fills tmp with a backup and returns the key it is encrypted with.
func (cfg *Config) write(tmp *os.File, now time.Time) (*kms.BackupKey, Manifest, kms.StoredKeyring, error) {
	fail := func(err error) (*kms.BackupKey, Manifest, kms.StoredKeyring, error) {
		return nil, Manifest{}, nil, err
	}
	if err := tmp.Truncate(0); err != nil {
		return fail(fmt.Errorf("backup: %w", err))
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return fail(fmt.Errorf("backup: %w", err))
	}
	key, err := cfg.Core.BackupKey()
	if err != nil {
		return fail(err)
	}
	m, keyring, err := Write(tmp, Source{Store: cfg.Store, Audit: cfg.Audit, Key: key,
		Config: cfg.Conf, Region: cfg.Core.Region(), Version: cfg.Version, Now: now})
	if err == nil {
		err = cfg.Core.Fits(key, keyring)
	}
	if err != nil {
		key.Wipe()
		return fail(err)
	}
	return key, m, keyring, nil
}

// keep stores what is known, together with what goes on record.
func (r *Runner) keep(l Last, record func() error) error {
	raw, err := json.Marshal(l)
	if err != nil {
		return err
	}
	return r.cfg.Store.Update(func(tx *storage.Tx) error {
		if err := tx.Put(storage.BucketSys, storeKeyLast, raw); err != nil {
			return err
		}
		return record()
	})
}

// failed puts a failure on record and tells people of it, the first time
// and then once a day.
func (r *Runner) failed(a kms.Actor, reason string) {
	now := r.cfg.Now().UTC()
	last, err := r.Last()
	if err != nil {
		r.cfg.Logf("%v", err)
	}
	mail := last.FailedAt.IsZero() || now.Sub(last.MailedAt) >= mailAgain
	last.FailedAt, last.Reason = now, reason
	if mail && r.cfg.Failed != nil {
		if err := r.cfg.Failed(a, reason); err != nil {
			r.cfg.Logf("backup: telling the administrators: %v", err)
		} else {
			last.MailedAt = now
		}
	}
	err = r.keep(last, func() error {
		// Report hands back the failure it was given; what counts here is
		// whether it could write it down.
		if err := r.cfg.Core.Report(a, action, "", nil, errors.New(reason)); errors.Is(err, kms.ErrAudit) {
			return err
		}
		return nil
	})
	if err != nil {
		r.cfg.Logf("backup: recording a failure: %v", err)
	}
}

func (r *Runner) name(at time.Time) string {
	return "dvc-kms-" + r.cfg.Core.Region() + "-" + at.Format("20060102T150405Z") + ".backup"
}

// thin removes the oldest of this key node's backups. A disk that does not
// let go of them, as one for backups should not, is no failure.
func (r *Runner) thin() {
	if r.cfg.Keep == 0 {
		return
	}
	entries, err := os.ReadDir(r.cfg.Dir)
	if err != nil {
		r.cfg.Logf("backup: %v", err)
		return
	}
	mine := regexp.MustCompile(`^dvc-kms-` + regexp.QuoteMeta(r.cfg.Core.Region()) + `-[0-9]{8}T[0-9]{6}Z\.backup$`)
	var names []string
	for _, e := range entries {
		if mine.MatchString(e.Name()) && e.Type().IsRegular() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for len(names) > r.cfg.Keep {
		if err := os.Remove(filepath.Join(r.cfg.Dir, names[0])); err != nil {
			r.cfg.Logf("backup: an old one stays: %v", err)
			return
		}
		names = names[1:]
	}
}

// verify opens a backup and reads it to the end.
func verify(path string, key *kms.BackupKey, want Manifest) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	got, err := Read(f, func(Header) (*kms.BackupKey, error) { return key, nil },
		func(name string, size int64, r io.Reader) error {
			if name != FileAudit {
				return nil
			}
			rep, err := audit.Verify(r, nil)
			if err != nil {
				return err
			}
			if rep.LastSeq != want.AuditSeq || rep.LastHash != want.AuditHash {
				return errors.New("the audit log in it is another one")
			}
			return nil
		})
	if err != nil {
		return err
	}
	if !got.Created.Equal(want.Created) || got.StoreSize != want.StoreSize {
		return errors.New("it is another backup")
	}
	return nil
}

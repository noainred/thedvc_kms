package backup

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/nodes"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// ErrInPlace is returned for a key node that is there and holds keys. A
// restore never replaces one.
var ErrInPlace = errors.New("backup: there is a key node with keys here already; a restore does not replace it")

// Restore is a restore to be done.
type Restore struct {
	From     io.Reader // the backup
	Name     string    // and what it is called, for the record
	DataDir  string
	AuditDir string
	Region   string // of the configuration; the backup has to be of the same
	// Shares is asked for the key shares.
	Shares func(Header) ([][]byte, error)
	// Check does everything but put the files in place: a drill.
	Check bool
	Now   func() time.Time // nil means time.Now
}

// Restored is what a restore found and did.
type Restored struct {
	Manifest
	Accounts int
	Keys     int
	// Nodes had a certificate then. They are enrolled again.
	Nodes int
	// Later is what the key node's own audit log says happened after the
	// backup was made, if that log is still here. None of it is in what was
	// restored.
	Later []audit.Entry
	// LogKept says that the log that is still here was gone on with, and
	// not the one in the backup.
	LogKept bool
	// Aside is where a log that belongs to something else was moved.
	Aside string
	// Config is where the backup's configuration file was put.
	Config string
}

const (
	restoring = ".restoring"
	maxLater  = 10000 // entries of a later log that are listed
)

// Do restores a key node from a backup: it opens it with the key shares,
// checks everything in it, unseals what comes out as a key node would, and
// only then puts the files in place. If anything is wrong nothing is
// changed. The key node must not be running.
func (r Restore) Do() (out Restored, err error) {
	if r.Now == nil {
		r.Now = time.Now
	}
	store, log := filepath.Join(r.DataDir, "kms.db"), filepath.Join(r.AuditDir, "audit.log")
	if !r.Check {
		if err := vacant(store); err != nil {
			return out, err
		}
	}
	newStore, newLog, conf := store+restoring, log+restoring, filepath.Join(r.DataDir, "kmsd.json.restored")
	if r.Check {
		newStore, newLog = store+".checking", log+".checking"
	}
	defer os.Remove(newStore)
	defer os.Remove(newLog)

	var shares [][]byte
	defer func() {
		for _, s := range shares {
			wipe(s)
		}
	}()
	var config []byte
	out.Manifest, err = Read(r.From, func(h Header) (*kms.BackupKey, error) {
		if shares, err = r.Shares(h); err != nil {
			return nil, err
		}
		if len(shares) != h.Threshold {
			return nil, fmt.Errorf("backup: %d key shares are needed", h.Threshold)
		}
		key, err := kms.BackupKeyFrom(shares)
		if err != nil {
			return nil, err
		}
		if key.Set() != h.Set {
			return nil, fmt.Errorf("%w: they are of the set %s, and it takes %s", ErrShares, key.Set(), h.Set)
		}
		return key, nil
	}, func(name string, _ int64, in io.Reader) error {
		switch name {
		case FileConfig:
			var err error
			config, err = io.ReadAll(in)
			return err
		case FileStore:
			return write(newStore, in)
		case FileAudit:
			return write(newLog, in)
		}
		return nil
	})
	if err != nil {
		return out, err
	}
	if out.Region != r.Region {
		return out, fmt.Errorf("backup: it is of a key node in region %q, and this one is configured for %q", out.Region, r.Region)
	}
	if err := storage.Check(newStore); err != nil {
		return out, err
	}
	if err := r.follow(log, newLog, &out); err != nil {
		return out, err
	}
	if err := r.tryOut(newStore, newLog, shares, &out); err != nil {
		return out, err
	}
	if r.Check {
		return out, nil
	}

	// The store goes last: until it is there, nothing was restored, and
	// this can be done again.
	if len(config) > 0 {
		if err := write(conf, bytes.NewReader(config)); err != nil {
			return out, err
		}
		out.Config = conf
	}
	if !out.LogKept {
		if _, err := os.Lstat(log); err == nil {
			aside := log + ".before-restore-" + r.Now().UTC().Format("20060102T150405Z")
			if err := os.Rename(log, aside); err != nil {
				return out, err
			}
			out.Aside = aside
		}
	}
	return out, errors.Join(os.Rename(newLog, log), syncDir(r.AuditDir), os.Rename(newStore, store), syncDir(r.DataDir))
}

// vacant makes sure there is nothing to lose at the store's place: no
// store, or one that was never initialized, such as a key node that was
// just installed has.
func vacant(path string) error {
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	s, err := storage.Open(path)
	if err != nil {
		return fmt.Errorf("%w (is the key node running? stop it first)", err)
	}
	defer s.Close()
	inUse, err := kms.Initialized(s)
	if err != nil {
		return err
	}
	if inUse {
		return ErrInPlace
	}
	return nil
}

// follow looks at the audit log that is still here. If it is the same log
// and only longer, it says what happened since the backup, and it is the
// one to go on with: the records of what was lost are not lost with it.
func (r Restore) follow(log, newLog string, out *Restored) error {
	f, err := os.Open(log)
	if os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	defer f.Close()
	var later []audit.Entry
	switch err := audit.After(f, out.AuditSeq, out.AuditHash, func(e *audit.Entry) error {
		if len(later) < maxLater {
			later = append(later, *e)
		}
		return nil
	}); {
	case errors.Is(err, audit.ErrNotAfter) || errors.Is(err, audit.ErrCorrupt):
		return nil // another log, or one that does not hold: it is put aside
	case err != nil:
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := write(newLog, f); err != nil {
		return err
	}
	out.LogKept, out.Later = true, later
	return nil
}

// tryOut runs the restored files as a key node for a moment. It has to
// unseal with the shares, and every signature in the audit log has to be
// one of its keys. What it then puts on record is part of what is restored.
func (r Restore) tryOut(newStore, newLog string, shares [][]byte, out *Restored) error {
	s, err := storage.Open(newStore)
	if err != nil {
		return err
	}
	defer s.Close()
	log, err := audit.Open(newLog)
	if err != nil {
		return err
	}
	defer log.Close()
	core, err := kms.New(kms.Config{Store: s, Audit: log, Region: r.Region, Now: r.Now})
	if err != nil {
		return err
	}
	defer core.Seal(kms.System)
	actor := kms.Actor{Name: "restore"}
	for _, share := range shares {
		if _, err := core.Unseal(actor, share); err != nil {
			return err
		}
	}
	if st := core.Status(); !st.Initialized || st.Sealed {
		return errors.New("backup: the key node in it does not unseal with these shares")
	}
	pubs, err := core.PublicKeys(kms.AuditKey)
	if err != nil {
		return err
	}
	keys := map[int]ed25519.PublicKey{}
	for v, k := range pubs {
		keys[v] = k
	}
	f, err := os.Open(newLog)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := audit.Verify(f, keys); err != nil {
		return err
	}
	ks, err := core.ListKeys()
	if err != nil {
		return err
	}
	out.Keys = len(ks)
	// Nobody goes on with a login of before.
	if out.Accounts, err = account.AfterRestore(s); err != nil {
		return err
	}
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	if out.Nodes, err = nodes.AfterRestore(s, now()); err != nil {
		return err
	}
	return core.Report(actor, "sys.restore", r.Name, map[string]string{
		"made":      out.Created.Format(time.RFC3339),
		"audit_seq": strconv.FormatUint(out.AuditSeq, 10),
		"later":     strconv.Itoa(len(out.Later)),
	}, nil)
}

func write(path string, in io.Reader) error {
	f, err := create(path)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, in)
	return errors.Join(err, f.Sync(), f.Close())
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

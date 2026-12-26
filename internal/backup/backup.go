// Package backup writes and reads backups of a key node: its store, its
// audit log and its configuration, in one encrypted file.
//
// The file is an age file (age-encryption.org/v1, a published format with
// more than one implementation), whose file key is encrypted with a key
// derived from the root key instead of an age recipient. It is opened with
// as many key shares as the key node is. Without them it shows its size,
// which set of shares it needs and how many of them.
//
// Inside is a gzip-compressed tar archive with manifest.json first.
//
// What is in a backup opens with the shares of the time it was made. When
// the root key is changed, old backups still open with the old shares.
package backup

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"time"

	"filippo.io/age"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/recovery"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// Names in the archive.
const (
	FileStore  = "kms.db"
	FileAudit  = "audit.log"
	FileConfig = "kmsd.json"

	fileManifest = "manifest.json"
	stanzaType   = "dvc-gate-kms"
	formatOne    = 1

	maxManifest = 64 << 10
	maxConfig   = 1 << 20
)

var (
	// ErrShares reports key shares that do not open the backup.
	ErrShares = errors.New("backup: the key shares do not open this backup")
	// ErrFile reports a file that is not a whole backup.
	ErrFile = errors.New("backup: not a backup of a key node, or damaged")
)

// Header is what a backup shows to anybody. Nothing vouches for it until
// the backup has been opened.
type Header struct {
	Set       string // which key shares open it
	Threshold int    // and how many of them
}

// Manifest says what a backup holds.
type Manifest struct {
	Format    int       `json:"format"`
	Created   time.Time `json:"created"`
	Version   string    `json:"version"` // of the program that wrote it
	Region    string    `json:"region"`
	Set       string    `json:"key_set"`
	Threshold int       `json:"threshold"`
	AuditSeq  uint64    `json:"audit_seq"` // the last entry of the audit log
	AuditHash string    `json:"audit_hash"`
	StoreSize int64     `json:"store_size"`
	AuditSize int64     `json:"audit_size"`
	// Stream is the one to the recovery server that went on then.
	Stream string `json:"stream,omitempty"`
}

// Source is what a backup is made of.
type Source struct {
	Store   *storage.Store
	Audit   *audit.Log
	Key     *kms.BackupKey
	Config  []byte // the configuration file, which holds no secret
	Region  string
	Version string
	Now     time.Time
}

// Write writes a backup to w. It also returns the keyring that is in it,
// for Core.Fits. The store and the audit log are those of the same moment.
func Write(w io.Writer, s Source) (Manifest, kms.StoredKeyring, error) {
	var log *audit.Snapshot
	// It fails for a damaged store: backups of one would, day by day, push
	// out the good ones.
	store, err := s.Store.Snapshot(func() (err error) {
		log, err = s.Audit.Snapshot()
		return err
	})
	if err != nil {
		if log != nil {
			log.Close()
		}
		return Manifest{}, nil, err
	}
	defer log.Close()
	defer store.Close()
	m := Manifest{Format: formatOne, Created: s.Now.UTC(), Version: s.Version, Region: s.Region,
		Set: s.Key.Set(), Threshold: s.Key.Threshold(), AuditSeq: log.Seq, AuditHash: log.Hash,
		StoreSize: store.Size(), AuditSize: log.Size}
	if m.Stream, err = recovery.StreamIn(store.Tx()); err != nil {
		return Manifest{}, nil, err
	}
	first, err := json.Marshal(m)
	if err != nil {
		return Manifest{}, nil, err
	}
	enc, err := age.Encrypt(w, recipient{s.Key})
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("backup: %w", err)
	}
	zip := gzip.NewWriter(enc)
	arc := tar.NewWriter(zip)
	add := func(name string, size int64, write func(io.Writer) error) error {
		if err := arc.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: size, ModTime: m.Created, Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		return write(arc)
	}
	bytes := func(b []byte) func(io.Writer) error {
		return func(w io.Writer) error { _, err := w.Write(b); return err }
	}
	err = errors.Join(
		add(fileManifest, int64(len(first)), bytes(first)),
		add(FileConfig, int64(len(s.Config)), bytes(s.Config)),
		add(FileStore, m.StoreSize, func(w io.Writer) error { _, err := store.WriteTo(w); return err }),
		add(FileAudit, m.AuditSize, func(w io.Writer) error { _, err := io.Copy(w, log.Reader()); return err }),
		// Only closing all three writes what marks the end: a file cut
		// short does not pass for a whole one.
		arc.Close(), zip.Close(), enc.Close(),
	)
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("backup: writing: %w", err)
	}
	return m, kms.Keyring(store.Tx()), nil
}

// Read reads a backup from r. open is asked for the key once the header is
// known; take is given each file in turn: the configuration, the store,
// the audit log. What take was given is a whole backup only if Read
// returns no error.
func Read(r io.Reader, open func(Header) (*kms.BackupKey, error), take func(name string, size int64, r io.Reader) error) (Manifest, error) {
	var m Manifest
	id := &identity{open: open}
	plain, err := age.Decrypt(r, id)
	switch {
	case id.err != nil:
		return m, id.err
	case err != nil:
		return m, fmt.Errorf("%w: %v", ErrFile, err)
	}
	damaged := func(err error) error { return fmt.Errorf("%w: %v", ErrFile, err) }
	zip, err := gzip.NewReader(plain)
	if err != nil {
		return m, damaged(err)
	}
	arc := tar.NewReader(zip)
	for _, want := range []string{fileManifest, FileConfig, FileStore, FileAudit} {
		h, err := arc.Next()
		if err != nil {
			return m, damaged(err)
		}
		if h.Name != want || h.Typeflag != tar.TypeReg {
			return m, damaged(fmt.Errorf("%q where %q should be", h.Name, want))
		}
		switch want {
		case fileManifest:
			if h.Size > maxManifest {
				return m, damaged(errors.New("the manifest is too long"))
			}
			if err := json.NewDecoder(arc).Decode(&m); err != nil {
				return m, damaged(err)
			}
			if m.Format != formatOne {
				return m, fmt.Errorf("backup: format %d is newer than this program knows", m.Format)
			}
			if m.Set != id.header.Set || m.Threshold != id.header.Threshold {
				return m, damaged(errors.New("the header is that of another backup"))
			}
			continue
		case FileConfig:
			if h.Size > maxConfig {
				return m, damaged(errors.New("the configuration is too long"))
			}
		case FileStore:
			if h.Size != m.StoreSize {
				return m, damaged(errors.New("the store is not as long as the manifest says"))
			}
		case FileAudit:
			if h.Size != m.AuditSize {
				return m, damaged(errors.New("the audit log is not as long as the manifest says"))
			}
		}
		// What comes out of the archive and what take does with it can
		// both fail, and the difference matters to whoever reads it.
		in := &source{r: arc}
		if err := take(want, h.Size, in); err != nil {
			if in.err != nil {
				return m, damaged(in.err)
			}
			return m, err
		}
		if _, err := io.Copy(io.Discard, in); err != nil {
			return m, damaged(err)
		}
	}
	if _, err := arc.Next(); err != io.EOF {
		return m, damaged(errors.New("it goes on after its last file"))
	}
	// To the end of the encryption, or a cut there would go unseen.
	if _, err := io.Copy(io.Discard, zip); err != nil {
		return m, damaged(err)
	}
	if _, err := io.Copy(io.Discard, plain); err != nil {
		return m, damaged(err)
	}
	return m, nil
}

// source remembers an error of its own.
type source struct {
	r   io.Reader
	err error
}

func (s *source) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil && err != io.EOF {
		s.err = err
	}
	return n, err
}

// recipient encrypts the file key with the backup key.
type recipient struct{ key *kms.BackupKey }

func (r recipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	body, err := r.key.Wrap(fileKey)
	if err != nil {
		return nil, err
	}
	return []*age.Stanza{{Type: stanzaType, Args: []string{r.key.Set(), strconv.Itoa(r.key.Threshold())}, Body: body}}, nil
}

// identity finds the file key, asking for the shares when it knows which.
type identity struct {
	open   func(Header) (*kms.BackupKey, error)
	header Header
	err    error // what went wrong other than the format
}

var setRE = regexp.MustCompile(`^[0-9a-f]{8}$`)

func (i *identity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	if len(stanzas) != 1 || stanzas[0].Type != stanzaType || len(stanzas[0].Args) != 2 {
		return nil, age.ErrIncorrectIdentity
	}
	s := stanzas[0]
	n, err := strconv.Atoi(s.Args[1])
	if !setRE.MatchString(s.Args[0]) || err != nil || n < 2 || n > 255 {
		return nil, age.ErrIncorrectIdentity
	}
	i.header = Header{Set: s.Args[0], Threshold: n}
	key, err := i.open(i.header)
	if err != nil {
		i.err = err
		return nil, err
	}
	fileKey, err := key.Unwrap(s.Body)
	if err != nil {
		i.err = ErrShares
		return nil, i.err
	}
	return fileKey, nil
}

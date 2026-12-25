package storage

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Snapshot is the store as it was at one moment. The store goes on being
// used while it is read. Close it soon: until then the store file can only
// grow, and at some point it has to wait.
type Snapshot struct {
	tx *bolt.Tx
}

// Snapshot takes one. at is called while no change is under way, so that
// what it looks at belongs to the same moment.
func (s *Store) Snapshot(at func() error) (*Snapshot, error) {
	// A write transaction that writes nothing keeps other changes out.
	hold, err := s.db.Begin(true)
	if err != nil {
		return nil, fmt.Errorf("storage: %w", err)
	}
	defer hold.Rollback()
	if err := at(); err != nil {
		return nil, err
	}
	tx, err := s.db.Begin(false)
	if err != nil {
		return nil, fmt.Errorf("storage: %w", err)
	}
	return &Snapshot{tx}, nil
}

// Tx reads from the snapshot.
func (s *Snapshot) Tx() *Tx { return &Tx{s.tx} }

// Size is how many bytes WriteTo writes.
func (s *Snapshot) Size() int64 { return s.tx.Size() }

// WriteTo writes a store file.
func (s *Snapshot) WriteTo(w io.Writer) (int64, error) { return s.tx.WriteTo(w) }

// Check reports whether the store holds together.
func (s *Snapshot) Check() error { return check(s.tx) }

// Close lets go of the snapshot.
func (s *Snapshot) Close() error { return s.tx.Rollback() }

// ErrDamaged reports a store file whose pages do not fit together.
var ErrDamaged = errors.New("storage: the store file is damaged")

// Check reads every page of the store file at path and reports whether it
// holds together. It changes nothing and does not make a file.
func Check(path string) (err error) {
	if _, err := os.Stat(path); err != nil {
		return err
	}
	// A file cut or changed in the wrong place makes the library panic.
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: %v", ErrDamaged, r)
		}
	}()
	db, err := bolt.Open(path, 0o600, &bolt.Options{ReadOnly: true, Timeout: 2 * time.Second})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDamaged, err)
	}
	defer db.Close()
	return db.View(check)
}

func check(tx *bolt.Tx) error {
	var first error
	for err := range tx.Check() {
		if first == nil {
			first = fmt.Errorf("%w: %v", ErrDamaged, err)
		}
	}
	return first
}

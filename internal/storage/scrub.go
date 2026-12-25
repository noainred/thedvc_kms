package storage

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"
)

// The library behind the store writes a change into free pages of the file
// and leaves the pages of before as they are until they are needed again,
// which can take years. A keyring that was replaced would stay readable for
// whoever has the key shares of its time and a copy of the file, and a key
// that was destroyed would not be gone. So the store is written into a new
// file when something was taken out of it that must not come back.

const storeKeyScrub = "scrub"

// Scrub notes, in the same transaction, that what it takes out must not
// remain in the file. The note stays until Store.Scrub has seen to it.
// Deleting a secret or a person's record notes it by itself.
func (t *Tx) Scrub() error {
	t.scrubs = true
	return t.Put(BucketSys, storeKeyScrub, []byte{1})
}

// ScrubDue reports whether something waits for Scrub.
func (s *Store) ScrubDue() bool {
	due := false
	err := s.View(func(tx *Tx) error {
		switch b := tx.Get(BucketSys, storeKeyScrub); len(b) {
		case 0:
		case 8:
			// Written anew already, but with entries in the outbox that can
			// hold what was taken out. Once more when those are gone.
			k, _ := tx.tx.Bucket([]byte(bucketOutbox)).Cursor().Seek([]byte("#"))
			due = len(k) != 9 || binary.BigEndian.Uint64(k[1:]) > binary.BigEndian.Uint64(b)
		default:
			due = true
		}
		return nil
	})
	return err == nil && due
}

// scrubWait is how long Scrub waits for everybody to be done with the
// store. A backup being read from it can take longer than that.
var scrubWait = 3 * time.Second

// Scrub writes what is in the store into a new file, puts that in the place
// of the old one and writes zeros over the old one. It does nothing if
// nothing waits for it. Must not be called inside a transaction.
//
// Zeros over a file reach what an ordinary disk holds. A disk that writes
// every change somewhere else, a snapshot of the file system or a copy
// keeps what it has.
func (s *Store) Scrub() error {
	if !s.ScrubDue() {
		return nil
	}
	// Not Lock: it would keep out everybody who comes while it waits for
	// those before, and one of them may be a backup being written.
	for end := time.Now().Add(scrubWait); !s.mu.TryLock(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			return errors.New("storage: the store is in use; it is written anew later")
		}
	}
	defer s.mu.Unlock()
	if s.InDoubt() {
		return ErrInDoubt
	}
	path := s.path + ".new"
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("storage: %w", err)
	}
	next, err := bolt.Open(path, 0o600, &options)
	if err != nil {
		return fmt.Errorf("storage: writing the store anew: %w", err)
	}
	undo := func(err error) error {
		return fmt.Errorf("storage: writing the store anew: %w", errors.Join(err, next.Close(), os.Remove(path)))
	}
	if err := bolt.Compact(next, s.db, 0); err != nil {
		return undo(err)
	}
	if err := next.Update(func(tx *bolt.Tx) error {
		sys, out := tx.Bucket([]byte(BucketSys)), tx.Bucket([]byte(bucketOutbox))
		if k, _ := out.Cursor().Seek([]byte("#")); len(k) == 9 {
			return errors.Join(sys.Put([]byte(storeKeyScrub), binary.BigEndian.AppendUint64(nil, headOf(out))), mine(tx))
		}
		return errors.Join(sys.Delete([]byte(storeKeyScrub)), mine(tx))
	}); err != nil {
		return undo(err)
	}
	if err := next.View(check); err != nil {
		return undo(err)
	}
	return s.swap(path, next)
}

// swap puts another file in the place of the store's and writes zeros over
// the old one. The caller holds mu for writing.
func (s *Store) swap(path string, next *bolt.DB) error {
	undo := func(err error) error {
		return fmt.Errorf("storage: putting another file in the place of the store: %w", errors.Join(err, next.Close(), os.Remove(path)))
	}
	old, err := os.OpenFile(s.path, os.O_WRONLY, 0)
	if err != nil {
		return undo(err)
	}
	defer old.Close()
	if err := os.Rename(path, s.path); err != nil {
		return undo(err)
	}
	was := s.db
	s.db = next
	was.Close()
	if err := syncDir(filepath.Dir(s.path)); err != nil {
		// Which of the two files is there after a power failure is open.
		s.fail()
		return fmt.Errorf("%w (%v)", ErrInDoubt, err)
	}
	if err := zero(old); err != nil {
		return fmt.Errorf("storage: the store was written anew, but nothing could be written over the old file: %w", err)
	}
	return nil
}

func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func zero(f *os.File) error {
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if _, err := io.CopyN(f, zeros{}, size); err != nil {
		return err
	}
	return f.Sync()
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { clear(b); return len(b), nil }

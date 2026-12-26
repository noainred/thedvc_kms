// Package storage is the key node's on-disk store: a single transactional
// file. Nothing in it is trusted to be secret on its own; the kms package
// encrypts what must stay secret before it gets here.
package storage

import (
	"errors"
	"fmt"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Buckets of the store.
const (
	BucketSys      = "sys"              // seal configuration and the encrypted keyring
	BucketVault    = "vault"            // encrypted device account secrets
	BucketAccounts = "accounts"         // user accounts, by email
	BucketRequests = "account-requests" // account applications
	BucketChanges  = "account-changes"  // requests to change an account: its IP, its roles, its approval right, its MFA
	BucketAcctAux  = "account-aux"      // counters, activation codes, login tickets, sessions, mail delivery states
	BucketMail     = "mail"             // the key node's encrypted login at the mail server
	BucketNodes    = "nodes"            // the certificates of the node CA and of the nodes
)

var buckets = []string{BucketSys, BucketVault, BucketAccounts, BucketRequests, BucketChanges, BucketAcctAux, BucketMail, BucketNodes, BucketRecovery, bucketOutbox}

// Store is an open store file.
type Store struct {
	// mu is held for reading by whoever uses db. Only Scrub, which puts
	// another file in its place, holds it for writing.
	mu   sync.RWMutex
	db   *bolt.DB
	path string

	once   sync.Once
	doubt  chan struct{} // closed when it is not known what the file holds
	commit func(*bolt.Tx) error

	// About the journal; see journal.go.
	confirm Confirmer
	notify  func()

	repl Replicator // when this is one of several; see replica.go
}

// ErrInDoubt is returned when a change was written and the disk then
// failed to say that it is there to stay. Whether it is there after the
// next start is not known. A disk that has failed once like this can claim
// success the next time without having written anything, so the store takes
// no more changes: the program has to be started again, and goes by what
// it finds then.
var ErrInDoubt = errors.New("storage: the disk did not confirm a change; whether it was kept shows only after the next start")

// options are how a store file is opened. The library maps the file into
// memory, and when the file outgrows that, a change waits for everyone who
// reads, and everyone who comes to read waits for the change. The address
// space for a far larger file than a key node will have costs nothing.
var options = bolt.Options{Timeout: 2 * time.Second, InitialMmapSize: 256 << 20}

// Open opens the store at path, creating it if it does not exist.
func Open(path string) (*Store, error) {
	db, err := bolt.Open(path, 0o600, &options)
	if err != nil {
		return nil, fmt.Errorf("storage: opening %s: %w", path, err)
	}
	var was int
	err = db.View(func(tx *bolt.Tx) error { was = tx.ID(); return nil })
	if err == nil {
		err = db.Update(func(tx *bolt.Tx) error {
			for _, b := range buckets {
				if _, err := tx.CreateBucketIfNotExists([]byte(b)); err != nil {
					return err
				}
			}
			return since(tx, was)
		})
	}
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("storage: preparing %s: %w", path, err)
	}
	return &Store{db: db, path: path, doubt: make(chan struct{}), commit: (*bolt.Tx).Commit}, nil
}

// Close closes the store file.
func (s *Store) Close() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.db.Close()
}

// View runs fn in a read-only transaction. There must be no other
// transaction inside fn: it could wait for a change that waits for fn.
func (s *Store) View(fn func(*Tx) error) error {
	defer s.enter()()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.db.View(func(tx *bolt.Tx) error { return fn(&Tx{tx: tx}) })
}

// Update runs fn in a read-write transaction. The changes are kept only if
// fn returns nil; any error undoes all of them, with one exception:
// ErrInDoubt. There must be no other transaction inside fn.
func (s *Store) Update(fn func(*Tx) error) error {
	defer s.enter()()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.InDoubt() {
		return ErrInDoubt
	}
	if s.repl != nil {
		if err := s.repl.Ready(); err != nil {
			return err
		}
	}
	tx, err := s.db.Begin(true)
	if err != nil {
		return fmt.Errorf("storage: %w", err)
	}
	defer tx.Rollback() // does nothing after a commit
	id := tx.ID()
	t := &Tx{tx: tx, confirmer: s.confirm, shared: s.repl != nil}
	kept := false
	defer func() {
		if t.taken {
			s.confirm.Settled(kept)
		}
		if t.given {
			s.repl.Settled(kept)
		}
	}()
	if _, on := t.Journal(); on || t.shared {
		t.seen = map[string]int{}
	}
	if err := fn(t); err != nil {
		return err
	}
	change, err := s.journal(t)
	if err == nil {
		err = mine(tx)
	}
	if err == nil && t.shared {
		err = t.propose(s.repl, change)
	}
	if err != nil {
		if t.given {
			s.fail()
			return fmt.Errorf("%w (%v)", ErrInDoubt, err)
		}
		return err
	}
	if err := s.commit(tx); err != nil {
		// Whoever reads now sees either the state of before, and then the
		// change never took place, or the new one.
		seen := id
		if t.given {
			// Most of the others have it. This store has to catch up from
			// what is written down of it, and that is done at a start.
			s.fail()
			return fmt.Errorf("%w (%v)", ErrInDoubt, err)
		}
		if verr := s.db.View(func(tx *bolt.Tx) error { seen = tx.ID(); return nil }); verr == nil && seen < id {
			return fmt.Errorf("storage: the change could not be written: %w", err)
		}
		s.fail()
		return fmt.Errorf("%w (%v)", ErrInDoubt, err)
	}
	kept = true
	if change != nil && s.notify != nil {
		s.notify()
	}
	return nil
}

func (s *Store) fail() { s.once.Do(func() { close(s.doubt) }) }

// Distrust says that the disk did not confirm the writing of another file
// that belongs to the store. It is the same as if it had been the store.
func (s *Store) Distrust() { s.fail() }

// Doubt is closed when ErrInDoubt was returned: it is time to stop.
func (s *Store) Doubt() <-chan struct{} { return s.doubt }

// InDoubt reports whether ErrInDoubt was returned.
func (s *Store) InDoubt() bool {
	select {
	case <-s.doubt:
		return true
	default:
		return false
	}
}

// Undone names the second audit record of a change whose first one was
// written before the store failed to keep it.
func Undone(action string, err error) string {
	if errors.Is(err, ErrInDoubt) || errors.Is(err, ErrUnsettled) {
		return action + ".in-doubt"
	}
	return action + ".reverted"
}

// SetCommit lets a test stand in for a disk that fails. commit is what
// would be done.
func (s *Store) SetCommit(f func(commit func() error) error) {
	s.mu.Lock()
	s.commit = func(tx *bolt.Tx) error { return f(tx.Commit) }
	s.mu.Unlock()
}

// Tx is a transaction on the store.
type Tx struct {
	tx *bolt.Tx

	// For the journal: what was written, and where in the list each key
	// is. seen is nil when no journal is kept.
	seen      map[string]int
	writes    []Write
	broken    bool // see BreakJournal
	confirm   bool
	taken     bool
	confirmer Confirmer

	// For the other stores, if this is one of several.
	shared bool
	side   []Write
	scrubs bool
	given  bool
}

var errNoBucket = errors.New("storage: unknown bucket")

// Get returns a copy of the value at key, or nil if there is none.
func (t *Tx) Get(bucket, key string) []byte {
	b := t.tx.Bucket([]byte(bucket))
	if b == nil {
		return nil
	}
	v := b.Get([]byte(key))
	if v == nil {
		return nil
	}
	return append([]byte{}, v...)
}

// Put stores value at key.
func (t *Tx) Put(bucket, key string, value []byte) error {
	b := t.tx.Bucket([]byte(bucket))
	if b == nil {
		return errNoBucket
	}
	t.note(Write{Bucket: bucket, Key: key, Value: append([]byte(nil), value...)})
	return b.Put([]byte(key), value)
}

// Delete removes key. Removing a key that is not there is not an error.
func (t *Tx) Delete(bucket, key string) error {
	b := t.tx.Bucket([]byte(bucket))
	if b == nil {
		return errNoBucket
	}
	switch bucket {
	case BucketVault, BucketMail, BucketAccounts, BucketRequests:
		if err := t.Scrub(); err != nil {
			return err
		}
	}
	t.note(Write{Bucket: bucket, Key: key, Gone: true})
	return b.Delete([]byte(key))
}

// ForEach calls fn for every key of the bucket, in key order, with a copy
// of its value.
func (t *Tx) ForEach(bucket string, fn func(key string, value []byte) error) error {
	b := t.tx.Bucket([]byte(bucket))
	if b == nil {
		return errNoBucket
	}
	return b.ForEach(func(k, v []byte) error {
		return fn(string(k), append([]byte{}, v...))
	})
}

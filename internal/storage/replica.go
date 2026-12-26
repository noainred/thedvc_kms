package storage

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	bolt "go.etcd.io/bbolt"
)

// The store can be one of several that hold the same (see package
// cluster). One of them, the leader, makes the changes. Before a change is
// made there the others are given it, as what it wrote, and it is made only
// once most of them have it. They follow by making the same writes.

const (
	outboxApplied = "applied" // the place in the replicated log of the last change this store has
)

// Replicator gives a change to the other stores.
type Replicator interface {
	// Ready says at once whether this store may make changes now.
	Ready() error
	// Propose returns once most of the stores have the change: its place in
	// the replicated log. With an error it is not made here. If the error
	// is ErrUnsettled, it may still come to be made, here and everywhere.
	// scrub says that what the change takes out must not remain in the
	// replicated log either.
	Propose(change []byte, scrub bool) (place uint64, err error)
	// Settled is called after Propose returned no error: whether the change
	// was then made here.
	Settled(kept bool)
}

// ErrUnsettled reports a change that this store gave to the others and then
// lost the lead over. Whether it was kept is for the next leader to say.
var ErrUnsettled = errors.New("storage: this key node lost the lead in the middle of a change; whether it was kept shows at the next leader")

// ErrUnknownChange reports a change this version cannot make.
var ErrUnknownChange = errors.New("storage: a change of a form this version does not know")

// ErrDiverged reports a store that is not what the others hold.
var ErrDiverged = errors.New("storage: this store is not the same as the leader's")

// replica is a change as the others get it.
type replica struct {
	Change *Change `json:"change,omitempty"` // what is in the journal, with its number
	Side   []Write `json:"side,omitempty"`   // what is not: how far the recovery server is
	Scrub  bool    `json:"scrub,omitempty"`  // what it takes out must not remain in the file
}

// SetReplicator makes this store one of several, or with nil one by itself.
func (s *Store) SetReplicator(r Replicator) {
	s.mu.Lock()
	s.repl = r
	s.mu.Unlock()
}

// propose gives a change to the others. It is the last thing before the
// commit. After it returned nil, this store has to make the change.
func (t *Tx) propose(r Replicator, c *Change) error {
	e := replica{Change: c, Side: t.side, Scrub: t.scrubs}
	if e.Change == nil && len(e.Side) == 0 {
		return nil
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("storage: %w", err)
	}
	place, err := r.Propose(raw, t.scrubs)
	if err != nil {
		return err
	}
	t.given = true
	return set(t.tx.Bucket([]byte(bucketOutbox)), outboxApplied, place)
}

// Applied returns the place in the replicated log of the last change this
// store has.
func (t *Tx) Applied() uint64 { return count(t.tx.Bucket([]byte(bucketOutbox)), outboxApplied) }

// ForgetPlace prepares the store for a replicated log that begins anew.
func (s *Store) ForgetPlace() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.own(func(tx *bolt.Tx) error { return tx.Bucket([]byte(bucketOutbox)).Delete([]byte(outboxApplied)) })
}

// own makes a change that is about this store alone and in no journal.
func (s *Store) own(fn func(*bolt.Tx) error) error {
	if s.InDoubt() {
		return ErrInDoubt
	}
	tx, err := s.db.Begin(true)
	if err != nil {
		return fmt.Errorf("storage: %w", err)
	}
	defer tx.Rollback()
	if err := errors.Join(fn(tx), mine(tx)); err != nil {
		return err
	}
	if err := s.commit(tx); err != nil {
		s.fail()
		return fmt.Errorf("%w (%v)", ErrInDoubt, err)
	}
	return nil
}

// Follow makes a change the leader made, which has the given place in the
// replicated log. One that is here already is passed over. It returns
// whether it wrote to the bucket BucketSys, which others keep a copy of in
// memory.
//
// A store that cannot follow is not to go on: what comes next builds on
// what it could not make.
func (s *Store) Follow(place uint64, raw []byte) (sys bool, err error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var e replica
	if err := dec.Decode(&e); err != nil {
		return false, fmt.Errorf("%w: %v", ErrUnknownChange, err)
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	err = s.own(func(tx *bolt.Tx) error {
		out := tx.Bucket([]byte(bucketOutbox))
		if place <= count(out, outboxApplied) {
			return nil
		}
		// Only the leader keeps a journal for a recovery server. One that is
		// here is from when this was the leader.
		if out.Get([]byte(outboxOn)) != nil {
			if err := errors.Join(drop(out, headOf(out)), out.Delete([]byte(outboxOn))); err != nil {
				return err
			}
		}
		var writes []Write
		if e.Change != nil {
			if head := headOf(out); e.Change.Number != head+1 {
				return fmt.Errorf("%w: change %d does not follow change %d", ErrDiverged, e.Change.Number, head)
			}
			for _, w := range e.Change.Writes {
				if !journaled(w.Bucket, w.Key) {
					return fmt.Errorf("%w: it writes where none may: %q", ErrUnknownChange, w.Bucket)
				}
			}
			writes = e.Change.Writes
			if err := set(out, outboxHead, e.Change.Number); err != nil {
				return err
			}
		}
		for _, w := range e.Side {
			if w.Bucket != BucketRecovery {
				return fmt.Errorf("%w: it writes on the side where none may: %q", ErrUnknownChange, w.Bucket)
			}
		}
		for _, w := range append(writes, e.Side...) {
			b := tx.Bucket([]byte(w.Bucket))
			if b == nil {
				return fmt.Errorf("%w: it is to %q", ErrUnknownChange, w.Bucket)
			}
			var err error
			if w.Gone {
				err = b.Delete([]byte(w.Key))
			} else {
				err = b.Put([]byte(w.Key), w.Value)
			}
			if err != nil {
				return err
			}
			sys = sys || w.Bucket == BucketSys
		}
		if e.Scrub {
			if err := tx.Bucket([]byte(BucketSys)).Put([]byte(storeKeyScrub), []byte{1}); err != nil {
				return err
			}
		}
		return set(out, outboxApplied, place)
	})
	return sys && err == nil, err
}

// Live is the store as it is right now, for a store that is to become the
// same. Close it soon.
func (s *Store) Live() (*Snapshot, error) {
	s.mu.RLock()
	tx, err := s.db.Begin(false)
	if err != nil {
		s.mu.RUnlock()
		return nil, fmt.Errorf("storage: %w", err)
	}
	return newSnapshot(tx, s.mu.RUnlock), nil
}

// Replace puts the store file at path, which must be on the same disk, in
// the place of this one, whose file is written over with zeros. The file
// has to have been looked at with Check.
func (s *Store) Replace(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.InDoubt() {
		return ErrInDoubt
	}
	next, err := bolt.Open(path, 0o600, &options)
	if err != nil {
		return fmt.Errorf("storage: opening what is to take the place of the store: %w", err)
	}
	if err := next.Update(func(tx *bolt.Tx) error {
		for _, b := range buckets {
			if _, err := tx.CreateBucketIfNotExists([]byte(b)); err != nil {
				return err
			}
		}
		// The journal there was the leader's.
		out := tx.Bucket([]byte(bucketOutbox))
		return errors.Join(drop(out, headOf(out)), out.Delete([]byte(outboxOn)), mine(tx))
	}); err != nil {
		return errors.Join(fmt.Errorf("storage: preparing what is to take the place of the store: %w", err), next.Close())
	}
	return s.swap(path, next)
}

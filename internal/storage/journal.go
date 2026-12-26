package storage

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"
)

// The store can keep a journal: every change, as what was written and
// deleted, with a number that goes up by one. A change and its entry in the
// journal are one transaction, so neither is there without the other. The
// entries wait in the store until somebody has taken them elsewhere and
// says so (see package recovery).
//
// Put on the store of another moment, the entries after it make it the
// store of now: an entry says what a key holds after the change, not what
// was done to it.

const (
	bucketOutbox = "outbox" // entries that were not taken yet, by number

	outboxOn   = "on"   // the journal is kept
	outboxHead = "head" // the number of the last change
	outboxSize = "size" // of the entries that wait, in bytes
	outboxLast = "last" // the number the library gave to the last transaction
)

// BucketRecovery holds where the changes go and how far they are. Like the
// outbox it is not part of the journal: writing down that an entry was
// taken would make another one.
const BucketRecovery = "recovery"

// KeyLink is there, in that bucket, as long as a recovery server is set.
const KeyLink = "link"

// What may wait at most. Past it the entries are of no more use than a
// whole copy of the store, which has to be taken instead. Assumed values.
var (
	maxWaiting      uint64 = 100_000
	maxWaitingBytes uint64 = 64 << 20
)

// Write is one key of the store after a change.
type Write struct {
	Bucket string `json:"b"`
	Key    string `json:"k"`
	Value  []byte `json:"v,omitempty"`
	Gone   bool   `json:"gone,omitempty"` // the key was deleted
}

// Change is an entry of the journal.
type Change struct {
	Number uint64    `json:"n"`
	At     time.Time `json:"at"`
	Writes []Write   `json:"w"`
}

// Entry is a change as it is kept: the text that Change is read from.
type Entry struct {
	Number uint64
	Raw    []byte
}

// ErrOverrun reports a journal of which entries are missing: too much
// waited for too long. It takes a whole copy of the store to go on.
var ErrOverrun = errors.New("storage: too many changes waited, and the journal has a gap")

func number(n uint64) []byte { return binary.BigEndian.AppendUint64([]byte("#"), n) }

func journaled(bucket, key string) bool {
	return bucket != bucketOutbox && bucket != BucketRecovery && !(bucket == BucketSys && key == storeKeyScrub)
}

// note remembers what a change writes. What is written twice counts once.
func (t *Tx) note(w Write) {
	list := &t.writes
	switch {
	case t.seen == nil:
		return
	case t.shared && w.Bucket == BucketRecovery:
		list = &t.side
	case !journaled(w.Bucket, w.Key):
		return
	}
	at := w.Bucket + "\x00" + w.Key
	if i, ok := t.seen[at]; ok {
		(*list)[i] = w
		return
	}
	t.seen[at] = len(*list)
	*list = append(*list, w)
}

// mine notes that a transaction is one of this program. The library counts
// all of them.
func mine(tx *bolt.Tx) error {
	return set(tx.Bucket([]byte(bucketOutbox)), outboxLast, uint64(tx.ID()))
}

// since looks, when the store is opened, whether every change up to the
// transaction was went through this package. If not, an earlier version
// that knows of no journal was at work, or another program: what it changed
// is in no entry, and the journal has a gap.
func since(tx *bolt.Tx, was int) error {
	out := tx.Bucket([]byte(bucketOutbox))
	if out.Get([]byte(outboxOn)) != nil && count(out, outboxLast) != uint64(was) {
		n := headOf(out) + 1
		if err := errors.Join(drop(out, n), set(out, outboxHead, n)); err != nil {
			return err
		}
	}
	return mine(tx)
}

// Confirm says that this change must not be made here before it is safe
// elsewhere: a new key that is lost with the disk takes with it whatever
// was encrypted with it. It fails if that cannot be had now. Without a
// recovery server it does nothing. One that is set and whose journal has not
// begun yet, or not again after another key node led, cannot have it.
func (t *Tx) Confirm() error {
	if _, on := t.Journal(); t.confirm || !on && t.Get(BucketRecovery, KeyLink) == nil {
		return nil
	}
	if t.confirmer == nil {
		return errors.New("storage: nobody is there to take a change that has to be safe elsewhere first")
	}
	if err := t.confirmer.Ready(); err != nil {
		return err
	}
	t.confirm = true
	return nil
}

// BreakJournal leaves a gap in the journal in the place of this change: a
// copy of the store can only follow this one as a whole. It is for a
// change that whoever could read the journal up to here cannot read on
// from, a new root key.
func (t *Tx) BreakJournal() { t.broken = true }

// Confirmer takes the changes that ask for Confirm.
type Confirmer interface {
	// Ready says at once whether a change could be taken now.
	Ready() error
	// Take returns once the entry is safe elsewhere, with all that wait
	// before it. With an error the change is not made. It is called while
	// the change is under way and reads the store by tx, and by nothing
	// else.
	Take(tx *Tx, e Entry) error
	// Settled is called after Take returned no error: whether the change
	// was then made here.
	Settled(kept bool)
}

// SetConfirmer sets it.
func (s *Store) SetConfirmer(c Confirmer) {
	s.mu.Lock()
	s.confirm = c
	s.mu.Unlock()
}

// SetNotify sets what is called after every change that made an entry. It
// must not wait for anything.
func (s *Store) SetNotify(f func()) {
	s.mu.Lock()
	s.notify = f
	s.mu.Unlock()
}

// journal gives the change its number and puts what it wrote into the
// outbox, if a journal is kept. It returns nil if nothing was written.
func (s *Store) journal(t *Tx) (*Change, error) {
	if len(t.writes) == 0 {
		return nil, nil
	}
	out := t.tx.Bucket([]byte(bucketOutbox))
	c := &Change{Number: headOf(out) + 1, At: time.Now().UTC(), Writes: t.writes}
	if _, on := t.Journal(); !on {
		if t.confirm {
			return nil, errors.New("storage: the journal has not begun, so the change cannot be safe elsewhere first")
		}
		return c, set(out, outboxHead, c.Number)
	}
	if t.broken {
		return c, errors.Join(drop(out, c.Number), set(out, outboxHead, c.Number))
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("storage: %w", err)
	}
	if t.confirm {
		if err := t.confirmer.Take(t, Entry{c.Number, raw}); err != nil {
			return nil, err
		}
		t.taken = true
	}
	first := c.Number
	if k, _ := out.Cursor().Seek([]byte("#")); len(k) == 9 && k[0] == '#' {
		first = binary.BigEndian.Uint64(k[1:])
	}
	size := count(out, outboxSize) + uint64(len(raw))
	if c.Number-first >= maxWaiting || size > maxWaitingBytes {
		// The gap that this leaves is what Waiting reports.
		return c, errors.Join(drop(out, c.Number), set(out, outboxHead, c.Number))
	}
	return c, errors.Join(out.Put(number(c.Number), raw), set(out, outboxSize, size), set(out, outboxHead, c.Number))
}

func headOf(out *bolt.Bucket) uint64 { return count(out, outboxHead) }

func count(out *bolt.Bucket, key string) uint64 {
	if b := out.Get([]byte(key)); len(b) == 8 {
		return binary.BigEndian.Uint64(b)
	}
	return 0
}

func set(out *bolt.Bucket, key string, n uint64) error {
	return out.Put([]byte(key), binary.BigEndian.AppendUint64(nil, n))
}

// KeepJournal starts or ends the journal. Whatever waited is dropped: it
// is for a new beginning, from the number it returns.
func (t *Tx) KeepJournal(on bool) (uint64, error) {
	out := t.tx.Bucket([]byte(bucketOutbox))
	head := headOf(out)
	if err := drop(out, head); err != nil {
		return 0, err
	}
	if !on {
		if !t.shared {
			t.seen, t.writes = nil, nil
		}
		return head, out.Delete([]byte(outboxOn))
	}
	if t.seen == nil {
		t.seen = map[string]int{}
	}
	return head, out.Put([]byte(outboxOn), []byte{1})
}

// Journal returns the number of the last change, and whether a journal is
// kept.
func (t *Tx) Journal() (head uint64, on bool) {
	out := t.tx.Bucket([]byte(bucketOutbox))
	return headOf(out), out.Get([]byte(outboxOn)) != nil
}

// Waiting returns the entries after the given number, in order, up to a
// size, but at least one if there is one.
func (t *Tx) Waiting(after uint64, size int) ([]Entry, error) {
	out := t.tx.Bucket([]byte(bucketOutbox))
	head := headOf(out)
	var list []Entry
	c := out.Cursor()
	for k, v := c.Seek(number(after + 1)); len(k) == 9 && k[0] == '#'; k, v = c.Next() {
		n := binary.BigEndian.Uint64(k[1:])
		if n != after+1 {
			return nil, ErrOverrun
		}
		if size -= len(v); size < 0 && len(list) > 0 {
			return list, nil
		}
		list = append(list, Entry{n, append([]byte(nil), v...)})
		after = n
	}
	if after < head {
		return nil, ErrOverrun
	}
	return list, nil
}

// Taken removes the entries up to the given number.
func (t *Tx) Taken(upTo uint64) error { return drop(t.tx.Bucket([]byte(bucketOutbox)), upTo) }

func drop(out *bolt.Bucket, upTo uint64) error {
	c := out.Cursor()
	var old [][]byte
	var freed uint64
	for k, v := c.Seek([]byte("#")); len(k) == 9 && k[0] == '#' && binary.BigEndian.Uint64(k[1:]) <= upTo; k, v = c.Next() {
		old = append(old, append([]byte(nil), k...))
		freed += uint64(len(v))
	}
	if len(old) == 0 {
		return nil
	}
	for _, k := range old {
		if err := out.Delete(k); err != nil {
			return err
		}
	}
	return set(out, outboxSize, count(out, outboxSize)-min(freed, count(out, outboxSize)))
}

// Apply makes a change that is in a journal to this store, which has to be
// that of the change before.
func (t *Tx) Apply(raw []byte) error {
	var c Change
	if err := json.Unmarshal(raw, &c); err != nil {
		return fmt.Errorf("storage: not a change: %w", err)
	}
	out := t.tx.Bucket([]byte(bucketOutbox))
	if head := headOf(out); c.Number != head+1 {
		return fmt.Errorf("storage: change %d does not follow change %d", c.Number, head)
	}
	for _, w := range c.Writes {
		if !journaled(w.Bucket, w.Key) {
			return fmt.Errorf("storage: change %d writes where none may: %q", c.Number, w.Bucket)
		}
		b := t.tx.Bucket([]byte(w.Bucket))
		if b == nil {
			return fmt.Errorf("storage: change %d is to %q, which this version does not know", c.Number, w.Bucket)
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
	}
	return set(out, outboxHead, c.Number)
}

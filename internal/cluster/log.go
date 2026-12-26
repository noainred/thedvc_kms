package cluster

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/raft"
	bolt "go.etcd.io/bbolt"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// What a member keeps of the replicated log, in one file: the entries, what
// it voted for, and up to where its store and its audit log have taken it.
// The entries hold what is in the store, encrypted or not as it is there.

const fileLog = "cluster.db"

var (
	bucketLogs   = []byte("logs")   // entries, by their place
	bucketStable = []byte("stable") // the library's own: the term and the vote
	bucketMeta   = []byte("meta")

	keySnap    = []byte("snapshot") // see snapMeta
	keyPromote = []byte("promote")  // see Promote
	keyMembers = []byte("joined")   // the members as the leader named them when this one joined
	keyOwn     = []byte("own")      // the public key this member has to show
	keyNotes   = []byte("notes")    // records nobody could make yet; see Node.later
	keyOwed    = []byte("owed")     // records of which it is not known whether they came through; see owing
	keyScrub   = []byte("scrub")    // the last entry that must not remain in the file
)

var logOptions = bolt.Options{Timeout: 2 * time.Second, NoFreelistSync: false}

// logFile is the file. It serves the library as its store of entries and
// of the few values it has to keep.
type logFile struct {
	path string

	// mu is held for reading by whoever uses db. Only scrub, which puts
	// another file in its place, holds it for writing.
	mu sync.RWMutex
	db *bolt.DB

	// fail is told that the disk did not confirm what was written. The
	// library goes on after that with what the file may not hold, and would
	// count this member among those that have it.
	fail   func(error)
	failed atomic.Bool
	commit func(*bolt.Tx) error // a test puts a failing disk in its place
	// raft is nil as long as nobody else is heard; see GetLog.
	raft atomic.Pointer[raft.Raft]

	known struct { // the list of members
		sync.Mutex
		turn uint64 // counts how often it was forgotten
		list *roll  // nil: it has to be looked up
	}
}

// forget has the list of members looked up again. It is called after the
// file was changed.
func (l *logFile) forget() {
	l.known.Lock()
	l.known.turn++
	l.known.list = nil
	l.known.Unlock()
}

// roll is a list of members and the entry it is from.
type roll struct {
	Index   uint64   `json:"index"`
	Members []Member `json:"members"`
}

// roll returns the last list of members in the file, decided or not: that
// is the one the library goes by. The entries may begin before what was
// received as a whole, whose list is then the newer one.
func (l *logFile) roll() (roll, error) {
	l.known.Lock()
	last, turn := l.known.list, l.known.turn
	l.known.Unlock()
	if last != nil {
		return *last, nil
	}
	var r roll
	err := l.view(func(tx *bolt.Tx) error {
		var m *snapMeta
		if err := readMeta(tx, keySnap, &m); err != nil {
			return err
		}
		if m != nil {
			r = roll{m.MembersI, members(m.Members)}
		}
		c := tx.Bucket(bucketLogs).Cursor()
		for k, v := c.Last(); len(k) == 8 && binary.BigEndian.Uint64(k) > r.Index; k, v = c.Prev() {
			if len(v) > entryHead && raft.LogType(v[8]) == raft.LogConfiguration {
				ext := int(binary.BigEndian.Uint32(v[17:]))
				if len(v) < entryHead+ext {
					return errors.New("cluster: the replicated log is damaged")
				}
				r = roll{binary.BigEndian.Uint64(k), members(raft.DecodeConfiguration(append([]byte(nil), v[entryHead+ext:]...)))}
				return nil
			}
		}
		return nil
	})
	if err == nil {
		l.known.Lock()
		if l.known.turn == turn {
			l.known.list = &r
		}
		l.known.Unlock()
	}
	return r, err
}

// rollAt returns the list of members that the entry with that number made.
func (l *logFile) rollAt(index uint64) (roll, error) {
	var e raft.Log
	if err := l.entry(index, &e); errors.Is(err, raft.ErrLogNotFound) {
		// It was cut off since. What stands for it was decided too.
		m, err := l.snap()
		if err != nil || m == nil || m.Index < index {
			return roll{}, errors.Join(err, errors.New("cluster: the list of members is not in the replicated log"))
		}
		return roll{m.MembersI, members(m.Members)}, nil
	} else if err != nil {
		return roll{}, fmt.Errorf("cluster: the list of members: %w", err)
	}
	if e.Type != raft.LogConfiguration {
		return roll{}, fmt.Errorf("cluster: entry %d is not a list of members", index)
	}
	return roll{index, members(raft.DecodeConfiguration(e.Data))}, nil
}

// waiting returns what is still to be recorded, and the records of which it
// is not known whether they came through.
func (l *logFile) waiting() (notes []audit.Event, owed []owing, err error) {
	var n *[]audit.Event
	var o *[]owing
	err = l.view(func(tx *bolt.Tx) error { return errors.Join(readMeta(tx, keyNotes, &n), readMeta(tx, keyOwed, &o)) })
	if n != nil {
		notes = *n
	}
	if o != nil {
		owed = *o
	}
	return notes, owed, err
}

func openLog(path string) (*logFile, error) {
	db, err := bolt.Open(path, 0o600, &logOptions)
	if err != nil {
		return nil, fmt.Errorf("cluster: opening %s: %w", path, err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bucketLogs, bucketStable, bucketMeta} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		db.Close()
		return nil, fmt.Errorf("cluster: preparing %s: %w", path, err)
	}
	return &logFile{path: path, db: db, commit: (*bolt.Tx).Commit}, nil
}

func (l *logFile) Close() error {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.db.Close()
}

func (l *logFile) view(fn func(*bolt.Tx) error) error {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.db.View(fn)
}

func (l *logFile) update(fn func(*bolt.Tx) error) error {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.failed.Load() {
		return fmt.Errorf("cluster: the replicated log: %w", storage.ErrInDoubt)
	}
	tx, err := l.db.Begin(true)
	if err != nil {
		return fmt.Errorf("cluster: %w", err)
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	if err := l.commit(tx); err != nil {
		err = fmt.Errorf("cluster: the replicated log: %w (%v)", storage.ErrInDoubt, err)
		if !l.failed.Swap(true) && l.fail != nil {
			l.fail(err)
		}
		return err
	}
	return nil
}

func place(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

func edge(l *logFile, last bool) (n uint64, err error) {
	err = l.view(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketLogs).Cursor()
		k, _ := c.First()
		if last {
			k, _ = c.Last()
		}
		if len(k) == 8 {
			n = binary.BigEndian.Uint64(k)
		}
		return nil
	})
	return n, err
}

// FirstIndex and the others down to DeleteRange are raft.LogStore.
func (l *logFile) FirstIndex() (uint64, error) { return edge(l, false) }

func (l *logFile) LastIndex() (uint64, error) { return edge(l, true) }

// An entry as it is kept: the term, its kind, when the leader made it, and
// what is in it.
const entryHead = 8 + 1 + 8 + 4

// stand is in what GetLog returns for the last entry that was cut off, of
// which only the term is still known.
var stand = []byte("dvc: the entry itself was cut off")

// GetLog returns an entry. A member that follows is asked for the one before
// what the leader sends, to see whether both have the same up to there. The
// library looks up the term of the last one that was cut off by itself, but
// not if there is an entry after it. If that one was never decided, because
// its leader was cut off at that moment, the two would never agree: the
// leader would send all it has again and again, and this member would not
// count. So here it gets the term. A leader does not: it would send the
// entry on, instead of everything as it is now.
func (l *logFile) GetLog(index uint64, out *raft.Log) error {
	err := l.entry(index, out)
	if !errors.Is(err, raft.ErrLogNotFound) {
		return err
	}
	if r := l.raft.Load(); r == nil || r.State() == raft.Leader {
		return err
	}
	m, err2 := l.snap()
	if err2 != nil {
		return err2
	}
	if m == nil || m.Index != index {
		return err
	}
	*out = raft.Log{Index: index, Term: m.Term, Type: raft.LogNoop, Extensions: stand}
	return nil
}

func (l *logFile) entry(index uint64, out *raft.Log) error {
	return l.view(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketLogs).Get(place(index))
		if b == nil {
			return raft.ErrLogNotFound
		}
		if len(b) < entryHead {
			return fmt.Errorf("cluster: entry %d of the replicated log is damaged", index)
		}
		ext := int(binary.BigEndian.Uint32(b[17:]))
		if len(b) < entryHead+ext {
			return fmt.Errorf("cluster: entry %d of the replicated log is damaged", index)
		}
		*out = raft.Log{Index: index, Term: binary.BigEndian.Uint64(b), Type: raft.LogType(b[8]),
			AppendedAt: time.Unix(0, int64(binary.BigEndian.Uint64(b[9:]))),
			Extensions: append([]byte(nil), b[entryHead:entryHead+ext]...), Data: append([]byte(nil), b[entryHead+ext:]...)}
		return nil
	})
}

func (l *logFile) StoreLog(e *raft.Log) error { return l.StoreLogs([]*raft.Log{e}) }

func (l *logFile) StoreLogs(list []*raft.Log) error {
	defer func() {
		if slices.ContainsFunc(list, func(e *raft.Log) bool { return e.Type == raft.LogConfiguration }) {
			l.forget()
		}
	}()
	return l.update(func(tx *bolt.Tx) error {
		logs := tx.Bucket(bucketLogs)
		for _, e := range list {
			if bytes.Equal(e.Extensions, stand) {
				// Whoever sent it lost the lead while it looked it up.
				return fmt.Errorf("cluster: entry %d came without what is in it", e.Index)
			}
			b := make([]byte, 0, entryHead+len(e.Extensions)+len(e.Data))
			b = binary.BigEndian.AppendUint64(b, e.Term)
			b = append(b, byte(e.Type))
			b = binary.BigEndian.AppendUint64(b, uint64(e.AppendedAt.UnixNano()))
			b = binary.BigEndian.AppendUint32(b, uint32(len(e.Extensions)))
			b = append(append(b, e.Extensions...), e.Data...)
			if err := logs.Put(place(e.Index), b); err != nil {
				return err
			}
		}
		return nil
	})
}

func (l *logFile) DeleteRange(from, to uint64) error {
	defer l.forget()
	return l.update(func(tx *bolt.Tx) error { return drop(tx.Bucket(bucketLogs), from, to) })
}

func drop(logs *bolt.Bucket, from, to uint64) error {
	var old [][]byte
	c := logs.Cursor()
	for k, _ := c.Seek(place(from)); len(k) == 8 && binary.BigEndian.Uint64(k) <= to; k, _ = c.Next() {
		old = append(old, append([]byte(nil), k...))
	}
	for _, k := range old {
		if err := logs.Delete(k); err != nil {
			return err
		}
	}
	return nil
}

// The library tells a value that is not there by this text.
var errNotFound = errors.New("not found")

// Set and the others down to GetUint64 are raft.StableStore.
func (l *logFile) Set(key, val []byte) error {
	return l.update(func(tx *bolt.Tx) error { return tx.Bucket(bucketStable).Put(key, val) })
}

func (l *logFile) Get(key []byte) (val []byte, err error) {
	err = l.view(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketStable).Get(key)
		if b == nil {
			return errNotFound
		}
		val = append([]byte{}, b...)
		return nil
	})
	return val, err
}

func (l *logFile) SetUint64(key []byte, n uint64) error { return l.Set(key, place(n)) }

func (l *logFile) GetUint64(key []byte) (uint64, error) {
	b, err := l.Get(key)
	if err != nil {
		return 0, err
	}
	if len(b) != 8 {
		return 0, fmt.Errorf("cluster: the stored %s is damaged", key)
	}
	return binary.BigEndian.Uint64(b), nil
}

// snapMeta says up to which place the store and the audit log of this key
// node have everything, so that the entries before it can go. It is all
// there is of a snapshot: what the library calls that is here the store and
// the log themselves.
type snapMeta struct {
	Version  raft.SnapshotVersion `json:"version"`
	Index    uint64               `json:"index"`
	Term     uint64               `json:"term"`
	Members  raft.Configuration   `json:"members"`
	MembersI uint64               `json:"members_index"`
	// Received is the name of a file with the store and the log of another
	// member, which are to take the place of those here. That is done
	// before anything else.
	Received string `json:"received,omitempty"`
}

func (l *logFile) snap() (m *snapMeta, err error) {
	err = l.view(func(tx *bolt.Tx) error { return readMeta(tx, keySnap, &m) })
	return m, err
}

// errOlder is the answer to a store and a log of another member that go less
// far than those here.
var errOlder = errors.New("cluster: what another member sent is older than what is here")

// setSnap never goes back: the entries before what is stored may be gone.
func (l *logFile) setSnap(m snapMeta) error {
	defer l.forget()
	return l.update(func(tx *bolt.Tx) error {
		var was *snapMeta
		if err := readMeta(tx, keySnap, &was); err != nil {
			return err
		}
		if was != nil && was.Index > m.Index {
			if m.Received != "" {
				return errOlder
			}
			return nil
		}
		return writeMeta(tx, keySnap, m)
	})
}

// installed says that what was received has taken its place. Whatever was
// deleted before it was sent may still be in the entries of before, and
// nobody will say so again: they go, and the file is to be written anew.
func (l *logFile) installed(m snapMeta) error {
	defer l.forget()
	m.Received = ""
	return l.update(func(tx *bolt.Tx) error {
		if err := drop(tx.Bucket(bucketLogs), 0, m.Index); err != nil {
			return err
		}
		meta := tx.Bucket(bucketMeta)
		if due := place(m.Index); string(meta.Get(keyScrub)) < string(due) {
			if err := meta.Put(keyScrub, due); err != nil {
				return err
			}
		}
		return writeMeta(tx, keySnap, m)
	})
}

func readMeta[T any](tx *bolt.Tx, key []byte, v **T) error {
	b := tx.Bucket(bucketMeta).Get(key)
	if b == nil {
		return nil
	}
	*v = new(T)
	if err := json.Unmarshal(b, *v); err != nil {
		return fmt.Errorf("cluster: the stored %s is damaged: %w", key, err)
	}
	return nil
}

func writeMeta(tx *bolt.Tx, key []byte, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return tx.Bucket(bucketMeta).Put(key, b)
}

// scrub writes the file anew without what was deleted from it, and zeros
// over the old one. See storage.Store.Scrub.
func (l *logFile) scrub() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	path := l.path + ".new"
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cluster: %w", err)
	}
	next, err := bolt.Open(path, 0o600, &logOptions)
	if err != nil {
		return fmt.Errorf("cluster: writing the replicated log anew: %w", err)
	}
	undo := func(err error) error {
		return fmt.Errorf("cluster: writing the replicated log anew: %w", errors.Join(err, next.Close(), os.Remove(path)))
	}
	if err := bolt.Compact(next, l.db, 0); err != nil {
		return undo(err)
	}
	if err := next.Sync(); err != nil {
		return undo(err)
	}
	old, err := os.OpenFile(l.path, os.O_WRONLY, 0)
	if err != nil {
		return undo(err)
	}
	defer old.Close()
	if err := os.Rename(path, l.path); err != nil {
		return undo(err)
	}
	was := l.db
	l.db = next
	was.Close()
	if err := syncDir(filepath.Dir(l.path)); err != nil {
		// Which of the two files is there after a power failure is open, and
		// with the old one this member would forget what it voted for.
		err = fmt.Errorf("%w (%v)", storage.ErrInDoubt, err)
		if !l.failed.Swap(true) && l.fail != nil {
			l.fail(err)
		}
		return err
	}
	return zero(old)
}

func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("cluster: %w", err)
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("cluster: %w", err)
	}
	return nil
}

// discard writes zeros over a file and removes it, if it is there.
func discard(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cluster: %w", err)
	}
	defer f.Close()
	if err := zero(f); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("cluster: %w", err)
	}
	return nil
}

func zero(f *os.File) error {
	size, err := f.Seek(0, io.SeekEnd)
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err == nil {
		_, err = io.CopyN(f, zeros{}, size)
	}
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		return fmt.Errorf("cluster: writing zeros over the old file: %w", err)
	}
	return nil
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { clear(b); return len(b), nil }

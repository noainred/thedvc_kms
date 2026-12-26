package cluster

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/hashicorp/raft"
	bolt "go.etcd.io/bbolt"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// An entry of the replicated log: what it is, the term its maker led in,
// and a line of the audit log or a change of the store.
//
// The term is there because the maker may have lost the lead and won it
// again between working out the entry and giving it to the library. What it
// worked out is then no longer what comes next. Such an entry is void, and
// since all members see the same two numbers, on all of them.
const (
	kindAudit  = 1
	kindChange = 2
	kindScrub  = 3 // a change that takes out what must not remain

	headEntry = 1 + 8
)

func encode(kind byte, term uint64, body []byte) []byte {
	b := make([]byte, 0, headEntry+len(body))
	b = append(b, kind)
	b = binary.BigEndian.AppendUint64(b, term)
	return append(b, body...)
}

// ErrNotLeader reports that this key node does not have the lead.
var ErrNotLeader = errors.New("cluster: this key node is not the leader")

// errVoid is the answer to an entry that came too late.
var errVoid = errors.New("cluster: this key node lost the lead before the entry was made")

// follower takes the store and the audit log along the replicated log. The
// library calls Apply, Snapshot and Restore, one at a time.
type follower struct {
	store *storage.Store
	audit *audit.Log
	log   *logFile
	dir   string
	// sys is told that what others keep in memory was changed by the leader.
	sys func()
	// other is told where a log was put that is not the beginning of the
	// leader's.
	other func(path string)
	// stop is told, once, why this key node cannot follow any more.
	stop func(error)

	mu     sync.Mutex
	own    *proposal // a change of this node that is not decided yet
	made   *proposal // one that is decided, and is being made here
	halted error
	place  uint64 // of the last entry taken
}

// proposal is a change this node has a transaction open for.
type proposal struct {
	data  []byte
	place uint64
	done  chan struct{}
	void  chan struct{} // closed when it is known that it will not be made
}

// settled waits until the last change of this node is in its store. After
// it, everything up to the last entry is on the disk.
func (f *follower) settled() error {
	f.mu.Lock()
	p, err := f.made, f.halted
	f.mu.Unlock()
	if p != nil {
		<-p.done
		f.mu.Lock()
		err = f.halted
		f.mu.Unlock()
	}
	return err
}

func (f *follower) halt(err error) error {
	f.mu.Lock()
	first := f.halted == nil
	if first {
		f.halted = err
	}
	f.mu.Unlock()
	if first {
		f.stop(err)
	}
	return err
}

// Apply takes one entry. What it returns is for whoever proposed it.
func (f *follower) Apply(e *raft.Log) any {
	if err := f.settled(); err != nil {
		return err
	}
	err := f.take(e)
	if err == nil || errors.Is(err, errVoid) {
		f.mu.Lock()
		f.place = e.Index
		f.mu.Unlock()
	}
	return err
}

func (f *follower) take(e *raft.Log) error {
	if len(e.Data) < headEntry {
		return f.halt(fmt.Errorf("cluster: entry %d is not one this version knows", e.Index))
	}
	kind, term, body := e.Data[0], binary.BigEndian.Uint64(e.Data[1:]), e.Data[headEntry:]
	if term != e.Term {
		return errVoid
	}
	switch kind {
	case kindAudit:
		if err := f.audit.Follow(body); err != nil {
			return f.halt(fmt.Errorf("cluster: entry %d: %w", e.Index, err))
		}
		return nil
	case kindScrub, kindChange:
		if kind == kindScrub {
			err := f.log.update(func(tx *bolt.Tx) error { return tx.Bucket(bucketMeta).Put(keyScrub, place(e.Index)) })
			if err != nil {
				return f.halt(fmt.Errorf("cluster: entry %d: %w", e.Index, err))
			}
		}
		f.mu.Lock()
		if p := f.own; p != nil && bytes.Equal(p.data, e.Data) {
			// The transaction it comes from makes it.
			p.place = e.Index
			f.own, f.made = nil, p
			f.mu.Unlock()
			return nil
		} else if p != nil {
			// One change is made at a time, so this one is of another term,
			// and the own one is void when it comes. It must not keep the
			// store from this one until then: it would never come.
			f.own = nil
			close(p.void)
		}
		f.mu.Unlock()
		sys, err := f.store.Follow(e.Index, body)
		if err != nil {
			return f.halt(fmt.Errorf("cluster: entry %d: %w", e.Index, err))
		}
		if sys {
			f.sys()
		}
		return nil
	}
	return f.halt(fmt.Errorf("cluster: entry %d is of kind %d, which this version does not know; a newer version is at work", e.Index, kind))
}

// StoreConfiguration makes the library count the entries about members as
// taken. It keeps them itself.
func (f *follower) StoreConfiguration(index uint64, _ raft.Configuration) {
	if f.settled() == nil {
		f.mu.Lock()
		f.place = index
		f.mu.Unlock()
	}
}

// Snapshot says that everything up to here is on the disk.
func (f *follower) Snapshot() (raft.FSMSnapshot, error) {
	if err := f.settled(); err != nil {
		return nil, err
	}
	return nothing{}, nil
}

// nothing is what has to be written for a snapshot: the store and the audit
// log are there already.
type nothing struct{}

func (nothing) Persist(raft.SnapshotSink) error { return nil }

func (nothing) Release() {}

// Restore puts what was received from another member in the place of the
// store and the audit log.
func (f *follower) Restore(from io.ReadCloser) error {
	from.Close() // it is read from its file, twice
	if err := f.settled(); err != nil {
		return err
	}
	if err := f.install(); err != nil {
		return f.halt(err)
	}
	f.sys()
	return nil
}

// change is storage.Replicator's Propose. The store has a transaction open.
func (f *follower) change(apply func([]byte) raft.ApplyFuture, term uint64, body []byte, scrub bool) (uint64, error) {
	kind := byte(kindChange)
	if scrub {
		kind = kindScrub
	}
	p := &proposal{data: encode(kind, term, body), done: make(chan struct{}), void: make(chan struct{})}
	f.mu.Lock()
	f.own = p
	f.mu.Unlock()
	answer := make(chan error, 1)
	go func() { answer <- outcome(apply(p.data)) }()
	var err error
	select {
	case err = <-answer:
	case <-p.void:
		err = errVoid
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if p.place != 0 {
		// It is decided, whatever else is said, and the others make it.
		return p.place, nil
	}
	if f.own == p {
		f.own = nil
	}
	if err == nil {
		err = fmt.Errorf("%w (it was not taken here)", storage.ErrUnsettled)
	}
	return 0, err
}

// changed is storage.Replicator's Settled.
func (f *follower) changed(kept bool) {
	f.mu.Lock()
	p := f.made
	f.made = nil
	if !kept && f.halted == nil {
		// Most of the others have it and this one has not. The store has
		// said so itself, and the program is about to be started again.
		f.halted = storage.ErrInDoubt
	}
	f.mu.Unlock()
	if p != nil {
		close(p.done)
	}
}

// outcome waits for an entry and returns nil once it is made, here and at
// most of the others. Any error but ErrUnsettled says that it is not made
// and will not be.
func outcome(f raft.ApplyFuture) error {
	if err := f.Error(); err != nil {
		return undecided(err)
	}
	err, _ := f.Response().(error)
	if err == nil || errors.Is(err, errVoid) {
		return err
	}
	// Most of them have it, and this one could not take it.
	return fmt.Errorf("%w (%v)", storage.ErrUnsettled, err)
}

// undecided says what an error of the library means for the entry. Only
// where it is certain that the entry was given to nobody is it not made.
func undecided(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, raft.ErrNotLeader), errors.Is(err, raft.ErrEnqueueTimeout), errors.Is(err, raft.ErrLeadershipTransferInProgress):
		return fmt.Errorf("%w (%v)", ErrNotLeader, err)
	default:
		return fmt.Errorf("%w (%v)", storage.ErrUnsettled, err)
	}
}

// settle makes sure nothing is left over from before.
func (f *follower) settle() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.own, f.made = nil, nil
}

package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"time"
)

// The log can be one of several that hold the same (see package cluster).
// One key node, the leader, makes the entries. An entry is in the log of
// the leader only once most of the others have it on their disks, so there
// is nothing the leader did that they do not know of. All of them hold one
// and the same chain.

// Replicator gives an entry to the other logs.
type Replicator interface {
	// Term returns the term this log makes entries in, or zero if another
	// one makes them.
	Term() uint64
	// Propose returns once most of the logs have the line, and this one has
	// taken it by Follow. term is what Term returned before the line was
	// made: if another one has made entries since then, the line does not
	// follow the last one any more and must not get through. ev is what the
	// line was made of.
	Propose(term uint64, line []byte, ev Event) error
	// Forward has the leader make an entry of what happened here.
	Forward(ev Event) (Entry, error)
	// Later has it made as soon as there is a leader. It does not wait.
	Later(ev Event)
}

// ErrDiverged reports a log that is not what the leader holds.
var ErrDiverged = errors.New("audit: this log is not the same as the leader's")

// SetReplicator makes this log one of several, or with nil one by itself.
func (l *Log) SetReplicator(r Replicator) {
	l.turn.Lock()
	defer l.turn.Unlock()
	l.repl = r
}

// Later records what has happened already and could not be recorded, once
// that is possible again. It returns false if this log is by itself: then
// there is no other time than now.
func (l *Log) Later(ev Event) bool {
	l.turn.Lock()
	repl := l.repl
	l.turn.Unlock()
	if repl == nil {
		return false
	}
	ev.Detail = maps.Clone(ev.Detail)
	if ev.Detail == nil {
		ev.Detail = map[string]string{}
	}
	ev.Detail["happened"] = l.now().UTC().Format(time.RFC3339)
	repl.Later(ev)
	return true
}

// Follow takes a line the leader made. One that is here already is passed
// over.
func (l *Log) Follow(line []byte) error {
	var e Entry
	if err := json.Unmarshal(line, &e); err != nil {
		return fmt.Errorf("%w: not an entry: %v", ErrCorrupt, err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case e.Seq < l.chain.seq:
		// If it is another one than the one here, the next one does not fit.
		return nil
	case e.Seq == l.chain.seq:
		if e.Hash != l.chain.head {
			return fmt.Errorf("%w: entry %d is another one here", ErrDiverged, e.Seq)
		}
		return nil
	}
	next := l.chain
	if _, err := next.check(&e); err != nil {
		return fmt.Errorf("%w: %v", ErrDiverged, err)
	}
	return l.write(append(bytes.Clone(line), '\n'), next)
}

// Replace puts another log in the place of this one: the one this key node
// missed too much of. from is read to the end. What is here has to be the
// beginning of it. If it is not, it is kept next to the log under the name
// that is returned, because somebody will want to know what happened.
func (l *Log) Replace(from io.Reader) (kept string, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	path := l.f.Name()
	next, err := os.OpenFile(path+".new", os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND, 0o600)
	if err != nil {
		return "", fmt.Errorf("audit: %w", err)
	}
	done := false
	defer func() {
		if !done {
			next.Close()
			os.Remove(next.Name())
		}
	}()
	size, err := io.Copy(next, from)
	if err == nil {
		err = next.Sync()
	}
	if err != nil {
		return "", fmt.Errorf("audit: %w", err)
	}
	// The whole chain is checked again, and whether it goes on from here.
	var c chain
	fits := l.chain.seq == 0
	good, fragment, err := scan(bufio.NewReader(io.NewSectionReader(next, 0, size)), func(e *Entry) error {
		if _, err := c.check(e); err != nil {
			return err
		}
		fits = fits || e.Seq == l.chain.seq && e.Hash == l.chain.head
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("audit: the log that was received: %w", err)
	}
	if len(fragment) > 0 || good != size {
		return "", fmt.Errorf("%w: the log that was received ends in the middle of a line", ErrCorrupt)
	}
	if !fits {
		kept = fmt.Sprintf("%s.other-%d", path, time.Now().UnixNano())
		if err := os.Link(path, kept); err != nil {
			return "", fmt.Errorf("audit: keeping the log that was here: %w", err)
		}
	}
	if err := os.Rename(next.Name(), path); err != nil {
		return "", fmt.Errorf("audit: %w", err)
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		err = d.Sync()
		d.Close()
		if err != nil {
			return "", fmt.Errorf("audit: %w", err)
		}
	}
	// next knows itself by its old name; Snapshot and Tail open by name.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return "", fmt.Errorf("audit: %w", err)
	}
	done = true
	next.Close()
	l.f.Close()
	l.f, l.size, l.chain = f, size, c
	if l.notify != nil {
		l.notify()
	}
	return kept, nil
}

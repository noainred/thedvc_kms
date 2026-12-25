// Package audit is the key node's audit log: an append-only file of JSON
// lines in which every entry carries the hash of the one before it.
//
// While the key node is unsealed, each entry is also signed. An entry
// written while it is sealed has no signature of its own, but the next
// signed entry covers it through the chain.
//
// What this does and does not give: changing or removing an entry in the
// middle breaks the chain or a later signature. Cutting entries off the end
// cannot be seen from the file alone, and neither can rewriting a tail that
// was never signed; for those, compare the last sequence number and hash
// with a copy kept elsewhere.
package audit

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Outcomes of an audited action.
const (
	OutcomeOK     = "ok"
	OutcomeError  = "error"
	OutcomeDenied = "denied"
)

// Event is what a caller reports. The log adds the sequence number, the
// time and the chain fields.
type Event struct {
	Actor   string
	Source  string
	Action  string
	Target  string
	Outcome string
	Detail  map[string]string
	// Happened says that it has happened already, whatever becomes of the
	// record. It is not in the entry. A log that is one of several has to
	// know: see package cluster.
	Happened bool `json:",omitempty"`
	// Again says that whoever asks for the record has it made again if it
	// is not certain, so that nothing has to be done about that here.
	Again bool `json:"-"`
}

// Entry is one line of the log.
type Entry struct {
	Seq     uint64            `json:"seq"`
	Time    string            `json:"time"`
	Actor   string            `json:"actor"`
	Source  string            `json:"source,omitempty"`
	Action  string            `json:"action"`
	Target  string            `json:"target,omitempty"`
	Outcome string            `json:"outcome"`
	Detail  map[string]string `json:"detail,omitempty"`
	Prev    string            `json:"prev"`
	Hash    string            `json:"hash"`
	KeyVer  int               `json:"key_ver,omitempty"`
	Sig     string            `json:"sig,omitempty"`
}

// Of reports whether the entry is the record of the event.
func (e *Entry) Of(ev Event) bool {
	return e.Actor == clean(ev.Actor) && e.Source == clean(ev.Source) && e.Action == clean(ev.Action) && e.Target == clean(ev.Target) &&
		e.Outcome == clean(ev.Outcome) && maps.Equal(e.Detail, cleanDetail(ev.Detail))
}

// digest is the hash the chain and the signature cover: everything in the
// entry except the hash itself and the signature.
func (e *Entry) digest() ([]byte, error) {
	body := struct {
		Seq     uint64            `json:"seq"`
		Time    string            `json:"time"`
		Actor   string            `json:"actor"`
		Source  string            `json:"source,omitempty"`
		Action  string            `json:"action"`
		Target  string            `json:"target,omitempty"`
		Outcome string            `json:"outcome"`
		Detail  map[string]string `json:"detail,omitempty"`
		Prev    string            `json:"prev"`
	}{e.Seq, e.Time, e.Actor, e.Source, e.Action, e.Target, e.Outcome, e.Detail, e.Prev}
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	return sum[:], nil
}

// Signer signs an entry digest and says which version of the signing key
// it used.
type Signer func(digest []byte) (keyVersion int, signature []byte)

// ErrCorrupt reports a log whose chain does not hold.
var ErrCorrupt = errors.New("audit: log is corrupt")

// Log is an open audit log.
type Log struct {
	// turn is held by whoever makes an entry, from the moment it is known
	// what it follows until it is there. mu is for the fields and the file.
	turn sync.Mutex
	repl Replicator // when this is one of several; see replica.go

	mu     sync.Mutex
	f      *os.File
	size   int64
	chain  chain
	signer Signer
	now    func() time.Time
	notify func()
}

// chain checks entries in order and remembers the last one.
type chain struct {
	seq  uint64
	head string
}

func (c *chain) check(e *Entry) ([]byte, error) {
	if e.Seq != c.seq+1 {
		return nil, fmt.Errorf("%w: entry %d follows entry %d", ErrCorrupt, e.Seq, c.seq)
	}
	if e.Prev != c.head {
		return nil, fmt.Errorf("%w: entry %d does not link to the entry before it", ErrCorrupt, e.Seq)
	}
	d, err := e.digest()
	if err != nil {
		return nil, err
	}
	if hex.EncodeToString(d) != e.Hash {
		return nil, fmt.Errorf("%w: entry %d was changed after it was written", ErrCorrupt, e.Seq)
	}
	c.seq, c.head = e.Seq, e.Hash
	return d, nil
}

// scan reads complete lines from r and calls fn for each entry. It returns
// the number of bytes that hold complete lines and the bytes of a last line
// that has no line ending, if there is one.
func scan(r io.Reader, fn func(*Entry) error) (good int64, fragment []byte, err error) {
	br := bufio.NewReaderSize(r, 64*1024)
	for {
		line, rerr := br.ReadBytes('\n')
		if rerr == io.EOF {
			return good, line, nil
		}
		if rerr != nil {
			return good, nil, rerr
		}
		var e Entry
		if jerr := json.Unmarshal(line, &e); jerr != nil {
			return good, nil, fmt.Errorf("%w: a line is not a log entry: %v", ErrCorrupt, jerr)
		}
		if ferr := fn(&e); ferr != nil {
			return good, nil, ferr
		}
		good += int64(len(line))
	}
}

// Open opens the log at path, creating it if needed, and checks its chain.
// A log whose chain does not hold is not opened.
//
// A last line without a line ending is what a crash in the middle of a
// write leaves behind. Open moves such a fragment to a file next to the log
// and records that it did.
func Open(path string) (*Log, error) {
	l, torn, err := OpenShared(path)
	if err != nil || torn == "" {
		return l, err
	}
	if _, err := l.Append(Recovered(torn)); err != nil {
		l.f.Close()
		return nil, err
	}
	return l, nil
}

// Recovered is the record of an incomplete last line that was moved.
func Recovered(torn string) Event {
	return Event{Actor: "system", Action: "audit.recovered", Outcome: OutcomeOK, Detail: map[string]string{"incomplete_line_saved_as": torn}}
}

// OpenShared is Open for a log that is one of several. An entry cannot be
// made here then, so it returns where an incomplete last line was moved to.
// The whole line comes again from the others.
func OpenShared(path string) (l *Log, torn string, err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, "", fmt.Errorf("audit: opening %s: %w", path, err)
	}
	l = &Log{f: f, now: time.Now}
	good, fragment, err := scan(f, func(e *Entry) error {
		_, cerr := l.chain.check(e)
		return cerr
	})
	if err != nil {
		f.Close()
		return nil, "", fmt.Errorf("audit: reading %s: %w", path, err)
	}
	l.size = good
	if len(fragment) > 0 {
		torn = fmt.Sprintf("%s.torn-%d", path, time.Now().UnixNano())
		if err := os.WriteFile(torn, fragment, 0o600); err != nil {
			f.Close()
			return nil, "", fmt.Errorf("audit: saving the incomplete last line: %w", err)
		}
		if err := f.Truncate(good); err != nil {
			f.Close()
			return nil, "", fmt.Errorf("audit: removing the incomplete last line: %w", err)
		}
	}
	return l, torn, nil
}

// Close closes the log file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}

// SetSigner sets or, with nil, removes the signer for new entries.
func (l *Log) SetSigner(s Signer) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.signer = s
}

// SetClock replaces the clock. For tests.
func (l *Log) SetClock(now func() time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.now = now
}

// SetNotify sets what is called after every entry. It must not wait for
// anything, and must not use the log.
func (l *Log) SetNotify(f func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.notify = f
}

// Head returns the sequence number and hash of the last entry.
func (l *Log) Head() (seq uint64, hash string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.chain.seq, l.chain.head
}

// What a caller sends ends up in the log: names of keys, mail addresses,
// reasons. The log decides itself how much of it, and in what form, so
// that no caller of Append has to be trusted to have checked.
const (
	maxField  = 2048 // bytes of one field or detail
	maxDetail = 40   // details of one entry
)

// clean returns s as it can be stored and read back unchanged: valid
// UTF-8, and no longer than maxField. What is left out is said.
//
// Text that is not UTF-8 changes when JSON is written and read, and then
// the hash of the entry no longer matches: one such entry would make the
// whole log unreadable.
func clean(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= maxField {
		return s
	}
	cut := maxField
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return fmt.Sprintf("%s… (%d bytes in all)", s[:cut], len(s))
}

func cleanDetail(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	keys := slices.Sorted(maps.Keys(in))
	out := make(map[string]string, len(in))
	for i, k := range keys {
		if i == maxDetail {
			out["left_out"] = strconv.Itoa(len(keys) - i)
			break
		}
		out[clean(k)] = clean(in[k])
	}
	return out
}

// Append writes one entry and returns it once it is on disk: on this one,
// and if the log is one of several, on those of most of them.
func (l *Log) Append(ev Event) (Entry, error) {
	l.turn.Lock()
	repl := l.repl
	// Before the entry is made: see Propose.
	term := uint64(0)
	if repl != nil {
		term = repl.Term()
	}
	if repl != nil && term == 0 {
		// The leader makes it. Nothing here is waited for.
		l.turn.Unlock()
		return repl.Forward(ev)
	}
	defer l.turn.Unlock()
	e, line, next, err := l.compose(ev)
	if err != nil {
		return Entry{}, err
	}
	if repl != nil {
		if err := repl.Propose(term, line, ev); err != nil {
			return Entry{}, fmt.Errorf("audit: %w", err)
		}
		return e, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.write(append(line, '\n'), next); err != nil {
		return Entry{}, err
	}
	return e, nil
}

// compose makes the entry that follows the last one. The caller holds turn.
func (l *Log) compose(ev Event) (e Entry, line []byte, next chain, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e = Entry{
		Seq:     l.chain.seq + 1,
		Time:    l.now().UTC().Format(time.RFC3339Nano),
		Actor:   clean(ev.Actor),
		Source:  clean(ev.Source),
		Action:  clean(ev.Action),
		Target:  clean(ev.Target),
		Outcome: clean(ev.Outcome),
		Detail:  cleanDetail(ev.Detail),
		Prev:    l.chain.head,
	}
	d, err := e.digest()
	if err != nil {
		return e, nil, next, fmt.Errorf("audit: %w", err)
	}
	e.Hash = hex.EncodeToString(d)
	if l.signer != nil {
		ver, sig := l.signer(d)
		e.KeyVer, e.Sig = ver, base64.StdEncoding.EncodeToString(sig)
	}
	if line, err = json.Marshal(&e); err != nil {
		return e, nil, next, fmt.Errorf("audit: %w", err)
	}
	// An entry that does not read back as it was written would shut the
	// log for good. It is not written.
	var back Entry
	if err := json.Unmarshal(line, &back); err != nil {
		return e, nil, next, fmt.Errorf("audit: the entry does not read back: %w", err)
	}
	next = l.chain
	if _, err := next.check(&back); err != nil {
		return e, nil, next, fmt.Errorf("audit: the entry does not read back: %w", err)
	}
	return e, line, next, nil
}

// write puts a line that was checked at the end of the file. The caller
// holds mu.
func (l *Log) write(line []byte, next chain) error {
	if _, err := l.f.Write(line); err != nil {
		// Do not leave half a line behind for the next entry to run into.
		l.f.Truncate(l.size)
		return fmt.Errorf("audit: writing: %w", err)
	}
	if err := l.f.Sync(); err != nil {
		l.f.Truncate(l.size)
		return fmt.Errorf("audit: writing: %w", err)
	}
	l.size += int64(len(line))
	l.chain = next
	if l.notify != nil {
		l.notify()
	}
	return nil
}

// Snapshot is the log as it was at one moment. It can be read while the
// log goes on.
type Snapshot struct {
	Seq  uint64 // the last entry
	Hash string // and its hash
	Size int64
	f    *os.File
}

// Snapshot takes one. Entries are only ever added, so it is the first Size
// bytes of the file.
func (l *Log) Snapshot() (*Snapshot, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.Open(l.f.Name())
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	return &Snapshot{Seq: l.chain.seq, Hash: l.chain.head, Size: l.size, f: f}, nil
}

// Reader reads the entries.
func (s *Snapshot) Reader() io.Reader { return io.NewSectionReader(s.f, 0, s.Size) }

// Close lets go of the snapshot.
func (s *Snapshot) Close() error { return s.f.Close() }

// Tail reads the lines of the log as they are, from a certain entry on, and
// goes on as the log does.
type Tail struct {
	l   *Log
	f   *os.File
	off int64
	seq uint64 // of the last line read
	sum string // its hash
}

// Tail returns one that begins after the given entry.
func (l *Log) Tail(after uint64) (*Tail, error) {
	l.mu.Lock()
	name, last := l.f.Name(), l.chain.seq
	l.mu.Unlock()
	if after > last {
		return nil, fmt.Errorf("audit: there is no entry %d; the last one is %d", after, last)
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	t := &Tail{l: l, f: f}
	// The entries are numbered from one, a line each.
	br := bufio.NewReaderSize(f, 1<<20)
	var from int64
	for begin := true; t.seq < after; {
		if begin {
			from = t.off
		}
		line, err := br.ReadSlice('\n')
		t.off += int64(len(line))
		begin = err == nil
		switch {
		case err == bufio.ErrBufferFull:
			continue
		case err != nil:
			f.Close()
			return nil, fmt.Errorf("audit: looking for entry %d: %w", after, err)
		}
		t.seq++
	}
	if after > 0 {
		line := make([]byte, t.off-from)
		if _, err := f.ReadAt(line, from); err != nil {
			f.Close()
			return nil, fmt.Errorf("audit: reading entry %d: %w", after, err)
		}
		if err := t.mark(line); err != nil {
			f.Close()
			return nil, err
		}
	}
	return t, nil
}

// mark remembers the hash of the line that was read last.
func (t *Tail) mark(line []byte) error {
	var e Entry
	if err := json.Unmarshal(line, &e); err != nil || e.Seq != t.seq {
		return fmt.Errorf("%w: line %d is not entry %d", ErrCorrupt, t.seq, t.seq)
	}
	t.sum = e.Hash
	return nil
}

// Hash is that of the last entry read, or of the one the tail began after.
// It stands for all entries up to there.
func (t *Tail) Hash() string { return t.sum }

// Next returns the next lines, without their line ending: as many as there
// are and fit, but one at least if there is one. The first has the number
// that is returned with them.
func (t *Tail) Next(size int) (first uint64, lines [][]byte, err error) {
	t.l.mu.Lock()
	end := t.l.size
	t.l.mu.Unlock()
	br := bufio.NewReader(io.NewSectionReader(t.f, t.off, end-t.off))
	first = t.seq + 1
	defer func() {
		if n := len(lines); n > 0 && err == nil {
			err = t.mark(lines[n-1])
		}
	}()
	for {
		line, err := br.ReadBytes('\n')
		if err == io.EOF && len(line) == 0 {
			return first, lines, nil
		}
		if err != nil {
			return first, nil, fmt.Errorf("audit: reading entry %d: %w", t.seq+1, err)
		}
		if size -= len(line); size < 0 && len(lines) > 0 {
			return first, lines, nil
		}
		t.off += int64(len(line))
		t.seq++
		lines = append(lines, bytes.TrimSuffix(line, []byte{'\n'}))
	}
}

// Close lets go of the file.
func (t *Tail) Close() error { return t.f.Close() }

// ErrNotAfter reports a log that does not go on from a certain entry.
var ErrNotAfter = errors.New("audit: the log does not go on from that entry")

// After checks the chain of a log read from r and calls fn for every entry
// after the one with the number and hash. It is how a log that outlived a
// key node is told from another log. An incomplete last line, which a
// crash leaves behind, is passed over.
func After(r io.Reader, seq uint64, hash string, fn func(*Entry) error) error {
	var c chain
	found := seq == 0
	_, _, err := scan(r, func(e *Entry) error {
		if _, err := c.check(e); err != nil {
			return err
		}
		if e.Seq == seq {
			if e.Hash != hash {
				return ErrNotAfter
			}
			found = true
			return nil
		}
		if e.Seq > seq {
			return fn(e)
		}
		return nil
	})
	if err == nil && !found {
		return ErrNotAfter
	}
	return err
}

// Report is the result of Verify.
type Report struct {
	Entries       uint64 // entries read
	Signed        uint64 // entries that carry a signature
	LastSeq       uint64 // sequence number of the last entry
	LastHash      string // hash of the last entry
	LastSignedSeq uint64 // last entry that carries a signature
}

// UnsignedTail is the number of entries after the last signed one. Nothing
// but the chain protects them.
func (r Report) UnsignedTail() uint64 { return r.LastSeq - r.LastSignedSeq }

// Verify checks the chain of a log read from r. If keys is not nil it also
// checks every signature against the public key of the version the entry
// names; a signature made with a version that is not in keys is an error.
func Verify(r io.Reader, keys map[int]ed25519.PublicKey) (Report, error) {
	var rep Report
	var c chain
	_, fragment, err := scan(r, func(e *Entry) error {
		d, cerr := c.check(e)
		if cerr != nil {
			return cerr
		}
		rep.Entries++
		rep.LastSeq, rep.LastHash = e.Seq, e.Hash
		if e.Sig == "" {
			return nil
		}
		rep.Signed++
		rep.LastSignedSeq = e.Seq
		if keys == nil {
			return nil
		}
		key, ok := keys[e.KeyVer]
		if !ok {
			return fmt.Errorf("audit: entry %d is signed with key version %d, which was not given", e.Seq, e.KeyVer)
		}
		sig, derr := base64.StdEncoding.DecodeString(e.Sig)
		if derr != nil || !ed25519.Verify(key, d, sig) {
			return fmt.Errorf("%w: the signature of entry %d does not match", ErrCorrupt, e.Seq)
		}
		return nil
	})
	if err != nil {
		return rep, err
	}
	if len(bytes.TrimSpace(fragment)) > 0 {
		return rep, fmt.Errorf("%w: the last line is incomplete", ErrCorrupt)
	}
	return rep, nil
}

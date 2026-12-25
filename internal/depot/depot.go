// Package depot is what a recovery server keeps: what a key node sends it,
// as it comes, on its own disk.
//
//	streams/ID/stream.json    how the stream begins
//	streams/ID/000001.start   how far it was when this part began
//	streams/ID/000001.frames  what came since, each frame with its time and
//	                          a checksum
//	streams/ID/000001.copy    a whole copy of the key node, made after this
//	                          part began
//	streams/ID/000001.json    and when it was complete
//	current                   the ID of the stream that goes on
//
// Nothing is ever changed or taken back from outside: the key node adds,
// and what is old goes by the clock of this server alone. Somebody who has
// taken over the key node cannot destroy what it sent before.
//
// All of it is encrypted, and the server has no key for it.
//
// Not reviewed by an independent party yet.
package depot

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/noainred/thedvc_kms/internal/stream"
)

// Assumed values.
const (
	DefaultKeep    = 30 * 24 * time.Hour
	DefaultMinFree = 1 << 30

	alwaysKept = 2              // whole copies, however old
	graceFor   = 24 * time.Hour // between being due to go and going
)

var (
	// ErrStream reports something for a stream that is not the one that
	// goes on.
	ErrStream = errors.New("this is not the stream that goes on here")
	// ErrNext reports frames that do not follow what is here.
	ErrNext = errors.New("the frames do not follow the last one here")
	// ErrFull reports a disk with too little room.
	ErrFull = errors.New("there is too little room on the disk of the recovery server")
	// ErrCopy reports a whole copy that is not complete or not the one
	// that was begun.
	ErrCopy = errors.New("the copy is not the one that was begun, or not whole")
	// ErrBad reports what cannot be read.
	ErrBad = errors.New("this cannot be read")
)

// Config is what Open needs.
type Config struct {
	Dir     string
	Keep    time.Duration // how far back a restore can go; 0 keeps all
	MinFree int64         // bytes that stay free on the disk
	Logf    func(format string, args ...any)
	Now     func() time.Time            // nil means time.Now
	Free    func(string) (int64, error) // nil asks the file system
}

// Depot is the open directory.
type Depot struct {
	cfg Config

	mu   sync.Mutex
	cur  *current
	last time.Time // when the key node was heard of
	doom map[string]time.Time
}

// current is the stream that goes on.
type current struct {
	stream.Opening
	dir           string
	part          int
	f             *os.File
	size          int64
	change, audit stream.Head
	copy          *stream.Copy
	last          time.Time // when the last frame came
	coming        *coming
	empty         bool // nothing came since this part began
}

// drop throws away a whole copy of which not all has come.
func (c *current) drop() {
	if c.coming != nil {
		c.coming.f.Close()
		os.Remove(c.coming.f.Name())
		c.coming = nil
	}
}

// coming is a whole copy that is being sent.
type coming struct {
	id   string
	part int
	f    *os.File
	size int64
	sum  hash.Hash
}

type start struct {
	Began  time.Time   `json:"began"`
	Change stream.Head `json:"change"`
	Audit  stream.Head `json:"audit"`
}

const (
	dirStreams  = "streams"
	fileCurrent = "current"
	fileOpening = "stream.json"
	recordHead  = 8 + 4
	recordTail  = sha256.Size
)

func partName(n int, ext string) string { return fmt.Sprintf("%06d.%s", n, ext) }

// Open opens the directory, making it if need be.
func Open(cfg Config) (*Depot, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.Free == nil {
		cfg.Free = freeOn
	}
	if err := os.MkdirAll(filepath.Join(cfg.Dir, dirStreams), 0o700); err != nil {
		return nil, fmt.Errorf("depot: %w", err)
	}
	d := &Depot{cfg: cfg, doom: map[string]time.Time{}}
	raw, err := os.ReadFile(filepath.Join(cfg.Dir, fileCurrent))
	if errors.Is(err, os.ErrNotExist) {
		return d, nil
	} else if err != nil {
		return nil, fmt.Errorf("depot: %w", err)
	}
	id := strings.TrimSpace(string(raw))
	c, err := d.resume(id)
	if err != nil {
		// What is there stays as it is, for a restore. The key node is told
		// that no stream goes on here, and begins another one.
		cfg.Logf("the stream %s cannot go on: %v; the key node will begin another one", id, err)
		return d, nil
	}
	d.cur = c
	return d, nil
}

// Close lets go of the files.
func (d *Depot) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.shut()
}

func (d *Depot) shut() error {
	if d.cur == nil {
		return nil
	}
	d.cur.drop()
	err := d.cur.f.Close()
	d.cur = nil
	return err
}

func (d *Depot) resume(id string) (*current, error) {
	if !stream.ValidID(id) {
		return nil, errors.New("not the name of a stream")
	}
	c := &current{dir: filepath.Join(d.cfg.Dir, dirStreams, id)}
	if err := readJSON(filepath.Join(c.dir, fileOpening), &c.Opening); err != nil {
		return nil, err
	}
	if err := c.Opening.Check(); err != nil || c.ID != id {
		return nil, errors.New("how it begins cannot be read")
	}
	parts, err := partsOf(c.dir)
	if err != nil {
		return nil, err
	}
	if len(parts) == 0 {
		return nil, errors.New("it has no parts")
	}
	c.part = parts[len(parts)-1]
	var s start
	if err := readJSON(filepath.Join(c.dir, partName(c.part, "start")), &s); err != nil {
		return nil, err
	}
	c.change, c.audit, c.empty, c.last = s.Change, s.Audit, true, s.Began
	f, err := os.OpenFile(filepath.Join(c.dir, partName(c.part, "frames")), os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	c.size, err = records(f, func(at time.Time, fr stream.Frame) error {
		h, err := c.head(fr.Kind)
		if err != nil {
			return err
		}
		if !follows(*h, fr) {
			return ErrNext
		}
		*h, c.empty, c.last = fr.Head, false, at
		return nil
	})
	if errors.Is(err, errTorn) {
		// The end of a write that a crash cut off. Nobody was told that it
		// is here.
		d.cfg.Logf("the last record of %s was cut off and is taken away", f.Name())
		err = errors.Join(f.Truncate(c.size), f.Sync())
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	if _, err := f.Seek(c.size, io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	c.f = f
	for _, n := range slices.Backward(parts) {
		os.Remove(filepath.Join(c.dir, partName(n, "copy.part"))) // of before a restart
		var v stream.Copy
		if err := readJSON(filepath.Join(c.dir, partName(n, "json")), &v); err == nil {
			c.copy = &v
			break
		}
	}
	return c, nil
}

func (c *current) head(kind byte) (*stream.Head, error) {
	switch kind {
	case stream.Change:
		return &c.change, nil
	case stream.Audit:
		return &c.audit, nil
	}
	return nil, ErrBad
}

func follows(h stream.Head, f stream.Frame) bool { return f.Number == h.Number+1 && f.Prev == h.Mark }

var partRE = regexp.MustCompile(`^([0-9]{6,9})\.start$`)

func partsOf(dir string) ([]int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var parts []int
	for _, e := range entries {
		if m := partRE.FindStringSubmatch(e.Name()); m != nil {
			n, _ := strconv.Atoi(m[1])
			parts = append(parts, n)
		}
	}
	slices.Sort(parts)
	return parts, nil
}

var (
	errTorn    = errors.New("the last record is cut off")
	errDamaged = errors.New("a record is damaged")
)

// records reads a file of frames and returns how long the part of it is
// that holds whole records.
func records(r io.Reader, fn func(time.Time, stream.Frame) error) (good int64, err error) {
	br := bufio.NewReaderSize(r, 1<<20)
	for {
		head, err := br.Peek(recordHead)
		if len(head) == 0 && err == io.EOF {
			return good, nil
		}
		if err == io.EOF {
			return good, errTorn
		} else if err != nil {
			return good, err
		}
		size := int64(binary.BigEndian.Uint32(head[8:]))
		if size > stream.MaxFrame {
			return good, errDamaged
		}
		whole, err := io.ReadAll(io.LimitReader(br, recordHead+size+recordTail))
		if err != nil {
			return good, err
		}
		if int64(len(whole)) < recordHead+size+recordTail {
			return good, errTorn
		}
		body := whole[:len(whole)-recordTail]
		if sum := sha256.Sum256(body); !bytes.Equal(sum[:], whole[len(body):]) {
			// At the very end it may be a write of which the last pages are
			// missing although the file is as long as it was to be.
			if _, err := br.Peek(1); err == io.EOF {
				return good, errTorn
			}
			return good, errDamaged
		}
		f, err := stream.Read(bytes.NewReader(body[8:]))
		if err != nil {
			return good, err
		}
		if err := fn(time.Unix(0, int64(binary.BigEndian.Uint64(body))).UTC(), f); err != nil {
			return good, err
		}
		good += int64(len(whole))
	}
}

func record(b []byte, at time.Time, f *stream.Frame) []byte {
	from := len(b)
	b = f.Append(binary.BigEndian.AppendUint64(b, uint64(at.UnixNano())))
	sum := sha256.Sum256(b[from:])
	return append(b, sum[:]...)
}

func readJSON(path string, v any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return nil
}

// writeFile writes a file so that it is there whole or not at all.
func writeFile(path string, raw []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		os.Remove(tmp)
		return err
	}
	return errors.Join(os.Rename(tmp, path), syncDir(filepath.Dir(path)))
}

func writeJSON(path string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeFile(path, raw)
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// State says how far the depot is. seen is set when it is the key node that
// asks.
func (d *Depot) State(seen bool) stream.State {
	d.mu.Lock()
	defer d.mu.Unlock()
	if seen {
		d.last = d.cfg.Now()
	}
	return d.state()
}

// Heard is when the key node was last heard of since the start.
func (d *Depot) Heard() time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.last
}

func (d *Depot) state() stream.State {
	var s stream.State
	s.Free, _ = d.cfg.Free(d.cfg.Dir)
	if c := d.cur; c != nil {
		s.Stream, s.Change, s.Audit, s.Copy, s.Last = c.ID, c.change, c.audit, c.copy, c.last
	}
	return s
}

func (d *Depot) room(more int64) error {
	free, err := d.cfg.Free(d.cfg.Dir)
	if err != nil {
		return fmt.Errorf("depot: %w", err)
	}
	if free-more < d.cfg.MinFree {
		return fmt.Errorf("%w: %d MiB are free, and %d MiB are to stay free", ErrFull, free>>20, d.cfg.MinFree>>20)
	}
	return nil
}

// Begin begins a stream. The one before stays, and nothing is added to it
// any more.
func (d *Depot) Begin(b stream.Begin) (stream.State, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := ""
	if d.cur != nil {
		now = d.cur.ID
	}
	if b.After != now {
		return d.state(), ErrStream
	}
	if err := b.Opening.Check(); err != nil {
		return d.state(), fmt.Errorf("%w: %v", ErrBad, err)
	}
	if err := d.room(0); err != nil {
		return d.state(), err
	}
	dir := filepath.Join(d.cfg.Dir, dirStreams, b.Opening.ID)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return d.state(), fmt.Errorf("depot: %w", err)
	}
	c := &current{Opening: b.Opening, dir: dir, change: stream.Head{Number: b.Opening.Change}, audit: stream.Head{Number: b.Opening.Audit}}
	err := writeFile(filepath.Join(dir, fileOpening), b.Opening.JSON())
	if err == nil {
		err = c.next(d.cfg.Now().UTC())
	}
	if err == nil {
		err = errors.Join(syncDir(filepath.Dir(dir)), writeFile(filepath.Join(d.cfg.Dir, fileCurrent), []byte(c.ID+"\n")))
	}
	if err != nil {
		if c.f != nil {
			c.f.Close()
		}
		return d.state(), fmt.Errorf("depot: %w", err)
	}
	d.shut()
	d.cur = c
	d.cfg.Logf("a stream begins: %s, of the key node in region %q, for the key shares of the set %s", c.ID, c.Region, c.Set)
	return d.state(), nil
}

// next begins another part.
func (c *current) next(now time.Time) error {
	n := c.part + 1
	f, err := os.OpenFile(filepath.Join(c.dir, partName(n, "frames")), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	// With this file the part is there, so it comes last.
	if err := errors.Join(f.Sync(), writeJSON(filepath.Join(c.dir, partName(n, "start")), start{now, c.change, c.audit})); err != nil {
		f.Close()
		os.Remove(f.Name())
		return err
	}
	if c.f != nil {
		c.f.Close()
	}
	c.f, c.part, c.size, c.empty, c.last = f, n, 0, true, now
	return nil
}

func (d *Depot) of(id string) (*current, error) {
	if d.cur == nil || d.cur.ID != id {
		return nil, ErrStream
	}
	return d.cur, nil
}

// Add adds frames: all that r holds, or none of them. They are on the disk
// when it returns.
func (d *Depot) Add(id string, r io.Reader) (stream.State, error) {
	var frames []stream.Frame
	for {
		f, err := stream.Read(r)
		if err == io.EOF {
			break
		}
		if err != nil {
			return d.State(true), fmt.Errorf("%w: %v", ErrBad, err)
		}
		frames = append(frames, f)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.cfg.Now()
	d.last = now
	c, err := d.of(id)
	if err != nil {
		return d.state(), err
	}
	change, log := c.change, c.audit
	var b []byte
	for i := range frames {
		f, h := &frames[i], &change
		if f.Kind == stream.Audit {
			h = &log
		}
		if !follows(*h, *f) {
			return d.state(), ErrNext
		}
		*h = f.Head
		b = record(b, now, f)
	}
	if len(b) == 0 {
		return d.state(), nil
	}
	if err := d.room(int64(len(b))); err != nil {
		return d.state(), err
	}
	_, err = c.f.Write(b)
	if err == nil {
		err = c.f.Sync()
	}
	if err != nil {
		// Half of it must not stay in the way of what comes next. If that
		// cannot be had, this stream does not go on.
		_, serr := c.f.Seek(c.size, io.SeekStart)
		if terr := errors.Join(c.f.Truncate(c.size), c.f.Sync(), serr); terr != nil {
			d.cfg.Logf("the stream %s cannot go on: %v", c.ID, terr)
			d.shut()
		}
		return d.state(), fmt.Errorf("depot: %w", err)
	}
	c.size += int64(len(b))
	c.change, c.audit, c.last, c.empty = change, log, now, false
	return d.state(), nil
}

// BeginCopy gets ready for a whole copy. What comes from here on is in the
// same part as the copy, so that it is enough for a restore whatever the
// copy has of it already.
func (d *Depot) BeginCopy(id string) (stream.CopyBegun, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	c, err := d.of(id)
	if err != nil {
		return stream.CopyBegun{}, err
	}
	if err := d.room(0); err != nil {
		return stream.CopyBegun{}, err
	}
	c.drop()
	if _, err := os.Stat(filepath.Join(c.dir, partName(c.part, "json"))); !c.empty || err == nil {
		if err := c.next(d.cfg.Now().UTC()); err != nil {
			return stream.CopyBegun{}, fmt.Errorf("depot: %w", err)
		}
	}
	f, err := os.OpenFile(filepath.Join(c.dir, partName(c.part, "copy.part")), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return stream.CopyBegun{}, fmt.Errorf("depot: %w", err)
	}
	c.coming = &coming{id: stream.NewID(), part: c.part, f: f, sum: sha256.New()}
	return stream.CopyBegun{Copy: c.coming.id}, nil
}

// AddCopy adds a piece of a whole copy.
func (d *Depot) AddCopy(id, copy string, offset int64, r io.Reader) error {
	piece, err := io.ReadAll(io.LimitReader(r, stream.Piece+1))
	if err != nil || len(piece) > stream.Piece {
		return ErrBad
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.last = d.cfg.Now()
	c, err := d.of(id)
	if err != nil {
		return err
	}
	in := c.coming
	if in == nil || in.id != copy || in.size != offset {
		return ErrCopy
	}
	if err := d.room(int64(len(piece))); err != nil {
		return err
	}
	if _, err := in.f.WriteAt(piece, in.size); err != nil {
		return fmt.Errorf("depot: %w", err)
	}
	in.sum.Write(piece)
	in.size += int64(len(piece))
	return nil
}

// EndCopy says that all of a whole copy was sent. It counts from then on.
func (d *Depot) EndCopy(id string, want stream.Copy) (stream.State, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	c, err := d.of(id)
	if err != nil {
		return d.state(), err
	}
	in := c.coming
	if in == nil || in.id != want.ID || in.size != want.Size || want.Size == 0 || hex.EncodeToString(in.sum.Sum(nil)) != want.Sum {
		return d.state(), ErrCopy
	}
	c.coming = nil
	part := in.f.Name()
	got := stream.Copy{ID: in.id, Size: in.size, Sum: want.Sum, Received: d.cfg.Now().UTC()}
	path := func(ext string) string { return filepath.Join(c.dir, partName(in.part, ext)) }
	err = errors.Join(in.f.Sync(), in.f.Close())
	if err == nil {
		err = os.Rename(part, path("copy"))
	}
	if err == nil {
		err = writeJSON(path("json"), got) // and syncs the directory
	}
	if err != nil {
		os.Remove(part)
		return d.state(), fmt.Errorf("depot: %w", err)
	}
	c.copy = &got
	d.cfg.Logf("a whole copy is here: %s, %d bytes", path("copy"), got.Size)
	return d.state(), nil
}

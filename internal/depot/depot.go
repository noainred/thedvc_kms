// Package depot is what a recovery server keeps: what a key node sends it,
// as it comes, on its own disk.
//
//	streams/ID/stream.json    how the stream begins
//	streams/ID/000001.start   how far it was when this part began
//	streams/ID/000001.frames  what came since: the frames that came at one
//	                          time are one unit, with that time and a checksum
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
	dirNew      = "new" // a stream that is being begun, in dirStreams

	unitHead = 8 + 8 // unitMark, and the length of the time and the frames
	unitTail = sha256.Size
	maxUnit  = 8 + stream.MaxFrame + 64
)

// unitMark is what a unit begins with. It is there to be looked for.
var unitMark = []byte("\xd7dvc\x1aUn\x01")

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
	c.size, err = units(f, func(at time.Time, fr stream.Frame) error {
		h, other := c.heads(fr.Kind)
		if !fr.Follows(*h, *other) {
			return ErrNext
		}
		*h, c.empty, c.last = fr.Head, false, at
		return nil
	})
	if errors.Is(err, errTorn) {
		// The end of a write that a crash cut off. Nobody was told that it
		// is here. Were it something else, the key node, which knows what it
		// was told, would notice.
		d.cfg.Logf("the last write to %s did not get to the disk whole and is taken away", f.Name())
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

// heads returns the last frame of a kind, and that of the other kind.
func (c *current) heads(kind byte) (h, other *stream.Head) {
	if kind == stream.Audit {
		return &c.audit, &c.change
	}
	return &c.change, &c.audit
}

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
	errTorn = errors.New("the last write is not whole")
	// ErrDamaged reports a file that is not what it was.
	ErrDamaged = errors.New("this is damaged")
	errUnit    = errors.New("not a whole unit")
)

// units goes through a file of frames and returns how long the part of it
// is that holds whole units.
//
// A unit is what came at one time and was then on the disk before the key
// node was told so, and before the next was written. So if there is a whole
// one after one that is not, the disk lost something that was there. If
// there is none, it is the last write, which a crash cut off: a disk may
// have some pages of it and not others, in any order.
func units(f *os.File, fn func(time.Time, stream.Frame) error) (good int64, err error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	end := fi.Size() // a server may be adding to it
	br := bufio.NewReaderSize(io.NewSectionReader(f, 0, end), 1<<20)
	for good < end {
		body, err := readUnit(br)
		if errors.Is(err, errUnit) {
			later, err := unitAfter(f, good, end)
			if err != nil {
				return good, err
			}
			if later {
				return good, fmt.Errorf("%w at byte %d", ErrDamaged, good)
			}
			return good, errTorn
		}
		if err != nil {
			return good, err
		}
		at := time.Unix(0, int64(binary.BigEndian.Uint64(body))).UTC()
		for r := bytes.NewReader(body[8:]); ; {
			fr, err := stream.Read(r)
			if err == io.EOF {
				break
			}
			if err != nil {
				return good, err
			}
			if err := fn(at, fr); err != nil {
				return good, err
			}
		}
		good += int64(unitHead + len(body) + unitTail)
	}
	return good, nil
}

// readUnit returns the time and the frames in the unit that r is at.
func readUnit(r io.Reader) ([]byte, error) {
	whole := make([]byte, unitHead)
	if _, err := io.ReadFull(r, whole); err == io.EOF || err == io.ErrUnexpectedEOF {
		return nil, errUnit
	} else if err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint64(whole[8:])
	if !bytes.HasPrefix(whole, unitMark) || size < 8 || size > maxUnit {
		return nil, errUnit
	}
	// How long it says it is is not believed before that much is there.
	rest, err := io.ReadAll(io.LimitReader(r, int64(size)+unitTail))
	if err != nil {
		return nil, err
	}
	if len(rest) < int(size)+unitTail {
		return nil, errUnit
	}
	h := sha256.New()
	h.Write(whole)
	h.Write(rest[:size])
	if !bytes.Equal(h.Sum(nil), rest[size:]) {
		return nil, errUnit
	}
	return rest[:size], nil
}

// unitAfter reports whether a whole unit is anywhere after from.
func unitAfter(f *os.File, from, end int64) (bool, error) {
	buf := make([]byte, 1<<20)
	for at := from + 1; at < end; at += int64(len(buf) - len(unitMark) + 1) {
		n, err := f.ReadAt(buf[:min(int64(len(buf)), end-at)], at)
		if err != nil && err != io.EOF {
			return false, err
		}
		for i := 0; ; i++ {
			j := bytes.Index(buf[i:n], unitMark)
			if j < 0 {
				break
			}
			i += j
			if _, err := readUnit(io.NewSectionReader(f, at+int64(i), end-at-int64(i))); err == nil {
				return true, nil
			} else if !errors.Is(err, errUnit) {
				return false, err
			}
		}
	}
	return false, nil
}

// unit is how frames are kept.
func unit(at time.Time, frames []stream.Frame) []byte {
	b := append(bytes.Clone(unitMark), make([]byte, 8)...)
	b = binary.BigEndian.AppendUint64(b, uint64(at.UnixNano()))
	for i := range frames {
		b = frames[i].Append(b)
	}
	binary.BigEndian.PutUint64(b[8:], uint64(len(b)-unitHead))
	sum := sha256.Sum256(b)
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
	if err := d.prepare(b.Opening); err != nil {
		return d.state(), fmt.Errorf("depot: %w", err)
	}
	c, err := d.resume(b.Opening.ID)
	if err != nil {
		return d.state(), fmt.Errorf("depot: %w", err)
	}
	if err := writeFile(filepath.Join(d.cfg.Dir, fileCurrent), []byte(c.ID+"\n")); err != nil {
		c.f.Close()
		return d.state(), fmt.Errorf("depot: %w", err)
	}
	d.shut()
	d.cur = c
	d.cfg.Logf("a stream begins: %s, of the key node in region %q, for the key shares of the set %s", c.ID, c.Region, c.Set)
	return d.state(), nil
}

// prepare makes the directory of a stream. It is there whole or not at all.
//
// It may be there already, from a try that was cut off before it counted:
// the key node asks for the same stream until it gets an answer. That one
// is taken, if nothing is in it. A key node that somebody else has taken
// over must not get to begin a stream of before anew.
func (d *Depot) prepare(o stream.Opening) error {
	home := filepath.Join(d.cfg.Dir, dirStreams)
	dir := filepath.Join(home, o.ID)
	switch raw, err := os.ReadFile(filepath.Join(dir, fileOpening)); {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	default:
		parts, err := partsOf(dir)
		if err != nil {
			return err
		}
		fi, err := os.Stat(filepath.Join(dir, partName(1, "frames")))
		if _, cerr := os.Stat(filepath.Join(dir, partName(1, "json"))); err != nil || fi.Size() != 0 || !errors.Is(cerr, os.ErrNotExist) || len(parts) != 1 || !bytes.Equal(raw, o.JSON()) {
			return fmt.Errorf("%w: it was here before", ErrStream)
		}
		return nil
	}
	tmp := filepath.Join(home, dirNew)
	if err := errors.Join(os.RemoveAll(tmp), os.Mkdir(tmp, 0o700)); err != nil {
		return err
	}
	c := &current{Opening: o, dir: tmp, change: stream.Head{Number: o.Change}, audit: stream.Head{Number: o.Audit}}
	err := writeFile(filepath.Join(tmp, fileOpening), o.JSON())
	if err == nil {
		err = c.next(d.cfg.Now().UTC())
	}
	if err == nil {
		err = errors.Join(c.f.Close(), syncDir(tmp))
	}
	if err == nil {
		err = os.Rename(tmp, dir)
	}
	if err != nil {
		return errors.Join(err, os.RemoveAll(tmp))
	}
	return syncDir(home)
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
	if len(frames) == 0 {
		return d.state(), nil
	}
	next := current{change: c.change, audit: c.audit}
	for i := range frames {
		h, other := next.heads(frames[i].Kind)
		if !frames[i].Follows(*h, *other) {
			return d.state(), ErrNext
		}
		*h = frames[i].Head
	}
	b := unit(now, frames)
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
	c.change, c.audit, c.last, c.empty = next.change, next.audit, now, false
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

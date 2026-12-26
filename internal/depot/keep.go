package depot

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/stream"
)

// Held is a whole copy that is here, and with what came after it a stretch
// of time that can be gone back to.
type Held struct {
	stream.Copy
	Stream string
	Set    string // the key shares that open it
	Part   int
	Until  time.Time // when the last frame after it came
	Goes   bool      // the stream is the one that goes on
}

// Unreadable is a stream of which something cannot be read. It is in
// nobody's way but its own.
type Unreadable struct {
	Stream string
	Err    error
}

func (u Unreadable) Error() string { return fmt.Sprintf("stream %s: %v", u.Stream, u.Err) }
func (u Unreadable) Unwrap() error { return u.Err }

// Copies lists the whole copies in dir, oldest first, and what of it cannot
// be read. It only reads, and can be used while a server adds to the
// directory.
func Copies(dir string) ([]Held, []Unreadable, error) {
	now, err := goesOn(dir)
	if err != nil {
		return nil, nil, err
	}
	streams, err := streamsOf(dir)
	if err != nil {
		return nil, nil, err
	}
	var all []Held
	var bad []Unreadable
	for _, id := range streams {
		at := filepath.Join(dir, dirStreams, id)
		var o stream.Opening
		err := readJSON(filepath.Join(at, fileOpening), &o)
		if errors.Is(err, os.ErrNotExist) {
			continue // it is being cleared away
		}
		var parts []int
		if err == nil {
			parts, err = partsOf(at)
		}
		if err != nil {
			bad = append(bad, Unreadable{id, err})
			continue
		}
		until := time.Time{}
		for _, n := range slices.Backward(parts) {
			// The file was last written to when the last frame in it came.
			if fi, err := os.Stat(filepath.Join(at, partName(n, "frames"))); err == nil && fi.Size() > 0 && until.IsZero() {
				until = fi.ModTime()
			}
			h := Held{Stream: id, Set: o.Set, Part: n, Goes: now == id}
			if err := readJSON(filepath.Join(at, partName(n, "json")), &h.Copy); errors.Is(err, os.ErrNotExist) {
				continue
			} else if err != nil {
				bad = append(bad, Unreadable{id, err})
				continue
			}
			h.Until = h.Received
			if until.After(h.Until) {
				h.Until = until
			}
			all = append(all, h)
		}
	}
	slices.SortStableFunc(all, func(a, b Held) int {
		return cmp.Or(a.Received.Compare(b.Received), cmp.Compare(a.Part, b.Part))
	})
	return all, bad, nil
}

// goesOn returns the ID of the stream that goes on, or nothing.
func goesOn(dir string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, fileCurrent))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

func streamsOf(dir string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(dir, dirStreams))
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, e := range entries {
		if e.IsDir() && stream.ValidID(e.Name()) {
			ids = append(ids, e.Name())
		}
	}
	return ids, nil
}

// Sweep removes what is older than has to be kept. To go back to any
// moment of the time that is kept takes the last whole copy of before it,
// so that one stays with all that came after it, and never fewer than two
// copies stay.
//
// Nothing goes the moment it is due: a day passes, by a clock that nobody
// can set. Whoever puts the clock of this server ahead does not get it to
// throw everything away at once.
func (d *Depot) Sweep() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	due, err := d.due()
	if err != nil {
		return fmt.Errorf("depot: %w", err)
	}
	now := d.cfg.Now()
	still := map[string]time.Time{}
	for _, name := range due {
		since, ok := d.doom[name]
		if !ok {
			since = now
		}
		if now.Sub(since) < graceFor {
			still[name] = since
			continue
		}
		if err := d.clear(name); err != nil {
			still[name] = since
			d.doom = still
			return fmt.Errorf("depot: %w", err)
		}
		d.cfg.Logf("removed what is older than is kept: %s", name)
	}
	d.doom = still
	return nil
}

// due names what is old enough to go: ID for a whole stream, ID/PART for a
// part of one.
func (d *Depot) due() ([]string, error) {
	if d.cfg.Keep == 0 {
		return nil, nil
	}
	all, bad, err := Copies(d.cfg.Dir)
	if err != nil {
		return nil, err
	}
	// The one to go back to the beginning of the time that is kept with.
	from := d.cfg.Now().Add(-d.cfg.Keep)
	base := -1
	for i := range all {
		if !all[i].Received.After(from) && i <= len(all)-alwaysKept {
			base = i
		}
	}
	if base < 0 {
		return nil, nil
	}
	b := all[base]
	stays := map[string]int{b.Stream: b.Part} // from which part on
	for _, h := range all[base:] {
		if _, ok := stays[h.Stream]; !ok {
			stays[h.Stream] = 0
		}
	}
	// What cannot be read stays, for somebody to look at.
	for _, u := range bad {
		d.cfg.Logf("warning: %v; nothing of this stream is cleared away", u)
		stays[u.Stream] = 0
	}
	streams, err := streamsOf(d.cfg.Dir)
	if err != nil {
		return nil, err
	}
	var due []string
	for _, id := range streams {
		dir := filepath.Join(d.cfg.Dir, dirStreams, id)
		if first, ok := stays[id]; ok {
			parts, err := partsOf(dir)
			if err != nil {
				return nil, err
			}
			for _, n := range parts {
				if n < first {
					due = append(due, filepath.Join(id, partName(n, "start")))
				}
			}
			continue
		}
		// No copy of it is needed. It may be one that has none yet, though.
		if d.cur != nil && d.cur.ID == id {
			continue
		}
		var o start
		if parts, err := partsOf(dir); err != nil {
			return nil, err
		} else if len(parts) > 0 {
			if err := readJSON(filepath.Join(dir, partName(parts[0], "start")), &o); err == nil && o.Began.After(from) {
				continue
			}
		}
		due = append(due, id)
	}
	return due, nil
}

// clear removes what due named.
func (d *Depot) clear(name string) error {
	path := filepath.Join(d.cfg.Dir, dirStreams, name)
	if stream.ValidID(name) {
		// Without this it is no stream any more, whatever is left of it.
		if err := os.Remove(filepath.Join(path, fileOpening)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return os.RemoveAll(path)
	}
	// The file that says that the part is there goes last.
	base := path[:len(path)-len("start")]
	for _, ext := range []string{"json", "copy", "copy.part", "frames", "start"} {
		if err := os.Remove(base + ext); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Exported says what was given out.
type Exported struct {
	Held
	Changes, Entries uint64
	Last             time.Time // when the last of them came
	Damage           error     // what it stops before, if Pick.ToDamage was needed
	Newer            string    // a stream that began later and has no whole copy to begin with
}

// Pick says what to give out.
type Pick struct {
	Stream string    // empty means any
	Until  time.Time // what was there then; the zero time means now
	// ToDamage gives out what came before something that is damaged. Without
	// it nothing is given out then, so that nobody takes it for everything.
	ToDamage bool
}

// ErrNone reports that there is nothing to give out.
var ErrNone = errors.New("no whole copy is here that this could begin with")

// Export writes what a key node is restored from: the last whole copy that
// was here at the given time, and what came after it until then.
func Export(w io.Writer, dir string, p Pick) (Exported, error) {
	var x Exported
	all, bad, err := Copies(dir)
	if err != nil {
		return x, err
	}
	found := false
	for _, h := range all {
		if (p.Stream == "" || h.Stream == p.Stream) && (p.Until.IsZero() || !h.Received.After(p.Until)) {
			x.Held, found = h, true
		}
	}
	if !found {
		for _, u := range bad {
			if p.Stream == "" || u.Stream == p.Stream {
				return x, fmt.Errorf("%w; %v", ErrNone, u)
			}
		}
		return x, ErrNone
	}
	if p.Stream == "" && p.Until.IsZero() && !x.Goes {
		if x.Newer, err = goesOn(dir); err != nil {
			return x, err
		}
	}
	at := filepath.Join(dir, dirStreams, x.Stream)
	var o stream.Opening
	if err := readJSON(filepath.Join(at, fileOpening), &o); err != nil {
		return x, err
	}
	whole, err := os.Open(filepath.Join(at, partName(x.Part, "copy")))
	if err != nil {
		return x, err
	}
	defer whole.Close()
	fi, err := whole.Stat()
	if err != nil {
		return x, err
	}
	if fi.Size() != x.Size {
		return x, fmt.Errorf("%w: %s is not as long as it was", ErrDamaged, whole.Name())
	}
	// Twice over the frames: how long they are has to be said before they
	// come.
	count := 0
	var size int64
	err = frames(at, x.Part, p.Until, func(t time.Time, f stream.Frame) error {
		count++
		size += f.Size()
		x.Last = t
		if f.Kind == stream.Change {
			x.Changes++
		} else {
			x.Entries++
		}
		return nil
	})
	if errors.Is(err, ErrDamaged) {
		if !p.ToDamage {
			return x, broken{err, x.Last}
		}
		x.Damage, err = err, nil
	}
	if err != nil {
		return x, err
	}
	pr, pw := io.Pipe()
	defer pr.Close()
	go func() {
		left := count
		err := frames(at, x.Part, p.Until, func(_ time.Time, f stream.Frame) error {
			if left == 0 {
				return io.EOF
			}
			left--
			_, err := pw.Write(f.Append(nil))
			return err
		})
		if err == nil || p.ToDamage && errors.Is(err, ErrDamaged) {
			err = io.EOF // too few of them are noticed at the other end
		}
		pw.CloseWithError(err)
	}()
	return x, stream.WriteBundle(w, o, x.Size, whole, size, pr, time.Now())
}

// broken says how far it is good.
type broken struct {
	error
	last time.Time
}

func (b broken) Unwrap() error { return b.error }

func (b broken) Error() string {
	if b.last.IsZero() {
		return b.error.Error() + "; nothing after the whole copy is good"
	}
	return fmt.Sprintf("%v; what came until %s is good", b.error, b.last.Local().Format("2006-01-02 15:04:05"))
}

// frames goes through what is in a stream from a part on, and makes sure
// that each frame follows the one before it.
func frames(dir string, part int, until time.Time, fn func(time.Time, stream.Frame) error) error {
	parts, err := partsOf(dir)
	if err != nil {
		return err
	}
	stop := errors.New("later")
	at, begun := current{}, false
	for i, n := range parts {
		if n < part {
			continue
		}
		var s start
		if err := readJSON(filepath.Join(dir, partName(n, "start")), &s); err != nil {
			return fmt.Errorf("%w: %v", ErrDamaged, err)
		}
		if begun && (s.Change != at.change || s.Audit != at.audit) {
			return fmt.Errorf("%w: part %d does not follow the one before it", ErrDamaged, n)
		}
		at.change, at.audit, begun = s.Change, s.Audit, true
		f, err := os.Open(filepath.Join(dir, partName(n, "frames")))
		if err != nil {
			return err
		}
		_, err = units(f, func(t time.Time, fr stream.Frame) error {
			if !until.IsZero() && t.After(until) {
				return stop
			}
			h, other := at.heads(fr.Kind)
			if !fr.Follows(*h, *other) {
				return fmt.Errorf("%w: %w", ErrDamaged, ErrNext)
			}
			*h = fr.Head
			return fn(t, fr)
		})
		f.Close()
		switch {
		case err == stop:
			return nil
		case errors.Is(err, errTorn) && i == len(parts)-1:
			// Being written this moment, or cut off in a crash: it does not
			// count.
		case errors.Is(err, errTorn):
			// Another part began after it, and before that what a crash cut
			// off is taken away.
			return fmt.Errorf("%s: %w: its end is missing", f.Name(), ErrDamaged)
		case err != nil:
			return fmt.Errorf("%s: %w", f.Name(), err)
		}
	}
	return nil
}

// Check reads everything in dir and says what is wrong with it.
func Check(dir string) ([]Held, error) {
	all, bad, err := Copies(dir)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, u := range bad {
		errs = append(errs, u)
	}
	for _, h := range all {
		path := filepath.Join(dir, dirStreams, h.Stream, partName(h.Part, "copy"))
		if err := sum(path, h.Copy); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, err))
		}
	}
	streams, err := streamsOf(dir)
	if err != nil {
		return all, err
	}
	for _, id := range streams {
		if err := frames(filepath.Join(dir, dirStreams, id), 0, time.Time{}, func(time.Time, stream.Frame) error { return nil }); err != nil {
			errs = append(errs, err)
		}
	}
	return all, errors.Join(errs...)
}

// sum checks a whole copy against what is written down about it.
func sum(path string, want stream.Copy) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	if n != want.Size || hex.EncodeToString(h.Sum(nil)) != want.Sum {
		return errors.New("the copy is not what it was when it came")
	}
	return nil
}

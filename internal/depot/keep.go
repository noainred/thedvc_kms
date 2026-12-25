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

// Copies lists the whole copies in dir, oldest first. It only reads, and
// can be used while a server adds to the directory.
func Copies(dir string) ([]Held, error) {
	now, err := os.ReadFile(filepath.Join(dir, fileCurrent))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	streams, err := streamsOf(dir)
	if err != nil {
		return nil, err
	}
	var all []Held
	for _, id := range streams {
		at := filepath.Join(dir, dirStreams, id)
		var o stream.Opening
		if err := readJSON(filepath.Join(at, fileOpening), &o); errors.Is(err, os.ErrNotExist) {
			continue // it is being begun, or cleared away
		} else if err != nil {
			return nil, fmt.Errorf("stream %s: %w", id, err)
		}
		parts, err := partsOf(at)
		if err != nil {
			return nil, err
		}
		until := time.Time{}
		for _, n := range slices.Backward(parts) {
			// The file was last written to when the last frame in it came.
			if fi, err := os.Stat(filepath.Join(at, partName(n, "frames"))); err == nil && fi.Size() > 0 && until.IsZero() {
				until = fi.ModTime()
			}
			h := Held{Stream: id, Set: o.Set, Part: n, Goes: string(now) == id+"\n"}
			if err := readJSON(filepath.Join(at, partName(n, "json")), &h.Copy); errors.Is(err, os.ErrNotExist) {
				continue
			} else if err != nil {
				return nil, fmt.Errorf("stream %s: %w", id, err)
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
	return all, nil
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
	all, err := Copies(d.cfg.Dir)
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
}

// ErrNone reports that there is nothing to give out.
var ErrNone = errors.New("no whole copy is here that this could begin with")

// Export writes what a key node is restored from: the last whole copy that
// was here at the given time, and what came after it until then. The zero
// time means now. id picks a stream; empty means any.
func Export(w io.Writer, dir, id string, until time.Time) (Exported, error) {
	var x Exported
	all, err := Copies(dir)
	if err != nil {
		return x, err
	}
	found := false
	for _, h := range all {
		if (id == "" || h.Stream == id) && (until.IsZero() || !h.Received.After(until)) {
			x.Held, found = h, true
		}
	}
	if !found {
		return x, ErrNone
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
		return x, fmt.Errorf("%w: %s is not as long as it was", errDamaged, whole.Name())
	}
	// Twice over the frames: how long they are has to be said before they
	// come.
	count := 0
	var size int64
	first := map[byte]bool{}
	last := map[byte]stream.Head{}
	err = frames(at, x.Part, until, func(t time.Time, f stream.Frame) error {
		if first[f.Kind] && !follows(last[f.Kind], f) {
			return ErrNext
		}
		first[f.Kind], last[f.Kind] = true, f.Head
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
	if err != nil {
		return x, err
	}
	pr, pw := io.Pipe()
	defer pr.Close()
	go func() {
		left := count
		err := frames(at, x.Part, until, func(_ time.Time, f stream.Frame) error {
			if left == 0 {
				return io.EOF
			}
			left--
			_, err := pw.Write(f.Append(nil))
			return err
		})
		if err == nil {
			err = io.EOF
		}
		pw.CloseWithError(err)
	}()
	return x, stream.WriteBundle(w, o, x.Size, whole, size, pr, time.Now())
}

// frames goes through what is in a stream from a part on.
func frames(dir string, part int, until time.Time, fn func(time.Time, stream.Frame) error) error {
	parts, err := partsOf(dir)
	if err != nil {
		return err
	}
	stop := errors.New("later")
	for i, n := range parts {
		if n < part {
			continue
		}
		f, err := os.Open(filepath.Join(dir, partName(n, "frames")))
		if err != nil {
			return err
		}
		_, err = records(f, func(at time.Time, fr stream.Frame) error {
			if !until.IsZero() && at.After(until) {
				return stop
			}
			return fn(at, fr)
		})
		f.Close()
		switch {
		case err == stop:
			return nil
		case errors.Is(err, errTorn) && i == len(parts)-1:
			// Being written this moment, or cut off in a crash: it does not
			// count.
		case err != nil:
			return fmt.Errorf("%s: %w", f.Name(), err)
		}
	}
	return nil
}

// Check reads everything in dir and says what is wrong with it.
func Check(dir string) ([]Held, error) {
	all, err := Copies(dir)
	if err != nil {
		return nil, err
	}
	var errs []error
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
		last := map[byte]stream.Head{}
		if err := frames(filepath.Join(dir, dirStreams, id), 0, time.Time{}, func(_ time.Time, f stream.Frame) error {
			if h, ok := last[f.Kind]; ok && !follows(h, f) {
				return ErrNext
			}
			last[f.Kind] = f.Head
			return nil
		}); err != nil {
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

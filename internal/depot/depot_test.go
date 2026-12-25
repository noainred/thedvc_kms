package depot

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/stream"
)

// sender is a key node, as far as the depot can tell.
type sender struct {
	t      *testing.T
	d      *Depot
	key    *stream.Key
	o      stream.Opening
	change stream.Head
	audit  stream.Head
}

type clock struct{ now time.Time }

func (c *clock) Now() time.Time       { return c.now }
func (c *clock) pass(d time.Duration) { c.now = c.now.Add(d) }
func free(string) (int64, error)      { return 1 << 40, nil }
func (s *sender) head(kind byte) *stream.Head {
	if kind == stream.Audit {
		return &s.audit
	}
	return &s.change
}

func open(t *testing.T, dir string, c *clock) *Depot {
	t.Helper()
	d, err := Open(Config{Dir: dir, Keep: 10 * 24 * time.Hour, MinFree: 1, Now: c.Now, Free: free, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func begin(t *testing.T, d *Depot, change, audit uint64) *sender {
	t.Helper()
	s := &sender{t: t, d: d, o: stream.Opening{Format: stream.Format, ID: stream.NewID(), Set: "0a0b0c0d", Threshold: 3, Key: []byte("wrapped"), Change: change, Audit: audit}}
	s.change.Number, s.audit.Number = change, audit
	var err error
	if s.key, err = stream.NewKey(bytes.Repeat([]byte{7}, stream.KeySize), s.o.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Begin(stream.Begin{Opening: s.o, After: d.State(false).Stream}); err != nil {
		t.Fatal(err)
	}
	return s
}

// frames makes frames that follow, and does not say that they arrived.
func (s *sender) frames(kind byte, texts ...string) []byte {
	s.t.Helper()
	h := *s.head(kind)
	var b []byte
	for _, text := range texts {
		f, err := s.key.Seal(kind, h, []byte(text))
		if err != nil {
			s.t.Fatal(err)
		}
		b, h = f.Append(b), f.Head
	}
	return b
}

func (s *sender) send(kind byte, texts ...string) {
	s.t.Helper()
	st, err := s.d.Add(s.o.ID, bytes.NewReader(s.frames(kind, texts...)))
	if err != nil {
		s.t.Fatal(err)
	}
	h := s.head(kind)
	for _, text := range texts {
		*h = s.key.Follow(kind, *h, []byte(text))
	}
	if st.Change != s.change || st.Audit != s.audit {
		s.t.Fatalf("the depot is at %+v", st)
	}
}

func (s *sender) copy(text string) stream.Copy {
	s.t.Helper()
	b, err := s.d.BeginCopy(s.o.ID)
	if err != nil {
		s.t.Fatal(err)
	}
	return s.fill(b.Copy, text)
}

func (s *sender) fill(id, text string) stream.Copy {
	s.t.Helper()
	half := len(text) / 2
	for _, at := range []int{0, half} {
		piece := text[at:]
		if at == 0 {
			piece = text[:half]
		}
		if err := s.d.AddCopy(s.o.ID, id, int64(at), strings.NewReader(piece)); err != nil {
			s.t.Fatal(err)
		}
	}
	c := stream.Copy{ID: id, Size: int64(len(text)), Sum: hashOf(text)}
	st, err := s.d.EndCopy(s.o.ID, c)
	if err != nil {
		s.t.Fatal(err)
	}
	if st.Copy == nil || st.Copy.ID != id {
		s.t.Fatalf("the copy does not count: %+v", st)
	}
	return *st.Copy
}

func hashOf(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// bundle reads what Export gives out.
func bundle(t *testing.T, key *stream.Key, dir, id string, until time.Time) (whole string, texts []string, x Exported) {
	t.Helper()
	var out bytes.Buffer
	x, err := Export(&out, dir, id, until)
	if err != nil {
		t.Fatal(err)
	}
	b, err := stream.OpenBundle(&out)
	if err != nil {
		t.Fatal(err)
	}
	r, err := b.Copy()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	for {
		f, err := b.Frame()
		if err == io.EOF {
			return string(raw), texts, x
		}
		if err != nil {
			t.Fatal(err)
		}
		plain, err := key.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		texts = append(texts, string(plain))
	}
}

func TestDepot(t *testing.T) {
	c := &clock{time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	dir := t.TempDir()
	d := open(t, dir, c)
	if st := d.State(true); st.Stream != "" || st.Free != 1<<40 {
		t.Errorf("empty: %+v", st)
	}
	s := begin(t, d, 41, 7)
	s.send(stream.Audit, "a8")
	s.send(stream.Change, "c42", "c43")
	if _, err := Export(io.Discard, dir, "", time.Time{}); !errors.Is(err, ErrNone) {
		t.Errorf("export without a whole copy: %v", err)
	}
	// What comes while a whole copy is on its way is in the same part.
	b, err := d.BeginCopy(s.o.ID)
	if err != nil {
		t.Fatal(err)
	}
	s.send(stream.Change, "c44")
	s.fill(b.Copy, "whole one")
	c.pass(time.Hour)
	middle := c.now
	c.pass(time.Hour)
	s.send(stream.Audit, "a9", "a10")
	s.send(stream.Change, "c45")

	whole, texts, x := bundle(t, s.key, dir, "", time.Time{})
	if whole != "whole one" || strings.Join(texts, " ") != "c44 a9 a10 c45" || x.Changes != 2 || x.Entries != 2 || !x.Last.Equal(c.now) {
		t.Errorf("%q, %q, %+v", whole, texts, x)
	}
	if _, texts, _ := bundle(t, s.key, dir, "", middle); strings.Join(texts, " ") != "c44" {
		t.Errorf("until the middle: %q", texts)
	}
	if _, err := Export(io.Discard, dir, "", c.now.Add(-3*time.Hour)); !errors.Is(err, ErrNone) {
		t.Errorf("before the first copy: %v", err)
	}

	// Started again it goes on where it was.
	d.Close()
	d = open(t, dir, c)
	s.d = d
	if st := d.State(false); st.Stream != s.o.ID || st.Change != s.change || st.Audit != s.audit || st.Copy == nil {
		t.Errorf("after a restart: %+v", st)
	}
	s.send(stream.Change, "c46")

	// Another stream. The one before stays, and takes nothing more.
	old := s
	s = begin(t, d, 46, 10)
	if _, err := d.Add(old.o.ID, bytes.NewReader(old.frames(stream.Change, "late"))); !errors.Is(err, ErrStream) {
		t.Errorf("added to a stream that ended: %v", err)
	}
	// Until it has a whole copy, one goes back to the one before.
	s.send(stream.Change, "c47")
	if _, texts, x := bundle(t, old.key, dir, "", time.Time{}); x.Stream != old.o.ID || texts[len(texts)-1] != "c46" {
		t.Errorf("%q of %s", texts, x.Stream)
	}
	s.copy("whole two")
	s.send(stream.Change, "c48")
	if whole, texts, _ := bundle(t, s.key, dir, "", time.Time{}); whole != "whole two" || strings.Join(texts, " ") != "c48" {
		t.Errorf("%q, %q", whole, texts)
	}
	if whole, _, _ := bundle(t, old.key, dir, old.o.ID, time.Time{}); whole != "whole one" {
		t.Errorf("by its name: %q", whole)
	}
	if all, err := Check(dir); err != nil || len(all) != 2 || all[0].Goes || !all[1].Goes {
		t.Errorf("%+v, %v", all, err)
	}
	if n, err := os.ReadFile(filepath.Join(dir, "streams", s.o.ID, "stream.json")); err != nil || !bytes.Contains(n, []byte(s.o.ID)) {
		t.Errorf("%v", err)
	}
}

// What is not taken, and that nothing of it stays.
func TestRefused(t *testing.T) {
	c := &clock{time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	dir := t.TempDir()
	d := open(t, dir, c)
	s := begin(t, d, 0, 0)
	s.send(stream.Change, "one")
	before := d.State(false)
	bad := func(what string, b []byte, want error) {
		t.Helper()
		if _, err := d.Add(s.o.ID, bytes.NewReader(b)); !errors.Is(err, want) {
			t.Errorf("%s: %v", what, err)
		}
		if st := d.State(false); st.Change != before.Change || st.Audit != before.Audit {
			t.Errorf("%s left something: %+v", what, st)
		}
	}
	next := s.frames(stream.Change, "two", "three")
	one := len(s.frames(stream.Change, "two"))
	bad("one left out", next[one:], ErrNext)
	bad("the same twice", append(bytes.Clone(next[:one]), next[:one]...), ErrNext)
	bad("one cut off", next[:len(next)-1], ErrBad)
	bad("noise", []byte("GET / HTTP/1.1\r\n\r\n"), ErrBad)
	other := *s
	other.change.Mark[0] ^= 1
	bad("of another history", other.frames(stream.Change, "two"), ErrNext)
	if _, err := d.Add(stream.NewID(), bytes.NewReader(next)); !errors.Is(err, ErrStream) {
		t.Errorf("another stream: %v", err)
	}

	// A stream begins only in the place of the one that is known.
	o := s.o
	o.ID = stream.NewID()
	for _, after := range []string{"", stream.NewID()} {
		if _, err := d.Begin(stream.Begin{Opening: o, After: after}); !errors.Is(err, ErrStream) {
			t.Errorf("after %q: %v", after, err)
		}
	}
	if _, err := d.Begin(stream.Begin{Opening: s.o, After: s.o.ID}); err == nil {
		t.Error("the same stream begins twice")
	}
	o.ID = "../../etc"
	if _, err := d.Begin(stream.Begin{Opening: o, After: s.o.ID}); !errors.Is(err, ErrBad) {
		t.Errorf("a name that is a path: %v", err)
	}

	// Whole copies.
	b, err := d.BeginCopy(s.o.ID)
	if err != nil {
		t.Fatal(err)
	}
	put := func(id, copy string, at int64, text string) error {
		return d.AddCopy(id, copy, at, strings.NewReader(text))
	}
	if err := errors.Join(put(s.o.ID, b.Copy, 0, "abc"), put(s.o.ID, b.Copy, 3, "def")); err != nil {
		t.Fatal(err)
	}
	for what, err := range map[string]error{
		"a gap":        put(s.o.ID, b.Copy, 7, "x"),
		"again":        put(s.o.ID, b.Copy, 3, "x"),
		"another copy": put(s.o.ID, stream.NewID(), 6, "x"),
	} {
		if !errors.Is(err, ErrCopy) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if err := put(s.o.ID, b.Copy, 6, strings.Repeat("x", stream.Piece+1)); err == nil {
		t.Error("a piece that is too long")
	}
	for what, v := range map[string]stream.Copy{
		"shorter":    {ID: b.Copy, Size: 5, Sum: hashOf("abcdef")},
		"other text": {ID: b.Copy, Size: 6, Sum: hashOf("abcdeg")},
		"other copy": {ID: stream.NewID(), Size: 6, Sum: hashOf("abcdef")},
	} {
		if _, err := d.EndCopy(s.o.ID, v); !errors.Is(err, ErrCopy) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if st := d.State(false); st.Copy != nil {
		t.Errorf("counts before it is whole: %+v", st.Copy)
	}
	if _, err := d.EndCopy(s.o.ID, stream.Copy{ID: b.Copy, Size: 6, Sum: hashOf("abcdef")}); err != nil {
		t.Errorf("the right one: %v", err)
	}
	// One that was given up leaves nothing.
	if _, err := d.BeginCopy(s.o.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.BeginCopy(s.o.ID); err != nil {
		t.Fatal(err)
	}
	d.Close()
	if left, _ := filepath.Glob(filepath.Join(dir, "streams", "*", "*.part")); len(left) != 0 {
		t.Errorf("left: %v", left)
	}
}

func TestFull(t *testing.T) {
	c := &clock{time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	room := int64(1 << 30)
	d, err := Open(Config{Dir: t.TempDir(), MinFree: 1000, Now: c.Now, Free: func(string) (int64, error) { return room, nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s := begin(t, d, 0, 0)
	b, _ := d.BeginCopy(s.o.ID)
	room = 1010
	if _, err := d.Add(s.o.ID, bytes.NewReader(s.frames(stream.Change, "one"))); !errors.Is(err, ErrFull) {
		t.Errorf("frames: %v", err)
	}
	if err := d.AddCopy(s.o.ID, b.Copy, 0, strings.NewReader("0123456789a")); !errors.Is(err, ErrFull) {
		t.Errorf("a copy: %v", err)
	}
	room = 999
	if _, err := d.BeginCopy(s.o.ID); !errors.Is(err, ErrFull) {
		t.Errorf("beginning a copy: %v", err)
	}
	o := s.o
	o.ID = stream.NewID()
	if _, err := d.Begin(stream.Begin{Opening: o, After: s.o.ID}); !errors.Is(err, ErrFull) {
		t.Errorf("beginning a stream: %v", err)
	}
	room = 1 << 30
	s.send(stream.Change, "one")
}

// A crash in the middle of a write leaves half a record. Nobody was told
// that it is there.
func TestTorn(t *testing.T) {
	c := &clock{time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	for _, cut := range []int64{1, 11, 60, 200} {
		dir := t.TempDir()
		d := open(t, dir, c)
		s := begin(t, d, 0, 0)
		s.copy("whole")
		s.send(stream.Change, "one")
		at := s.change
		s.send(stream.Change, strings.Repeat("two", 100))
		d.Close()
		file := filepath.Join(dir, "streams", s.o.ID, "000001.frames")
		fi, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(file, fi.Size()-cut); err != nil {
			t.Fatal(err)
		}
		if _, texts, _ := bundle(t, s.key, dir, "", time.Time{}); strings.Join(texts, " ") != "one" {
			t.Errorf("given out: %q", texts)
		}
		d = open(t, dir, c)
		if st := d.State(false); st.Change != at {
			t.Errorf("cut by %d: %+v", cut, st)
		}
		s.d, s.change = d, at
		s.send(stream.Change, "two again")
		if _, texts, _ := bundle(t, s.key, dir, "", time.Time{}); strings.Join(texts, " ") != "one two again" {
			t.Errorf("given out: %q", texts)
		}
	}
}

// A record in the middle that is not what it was: the stream does not go
// on, nothing of it is taken away, and nothing of it is given out.
func TestDamaged(t *testing.T) {
	c := &clock{time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	dir := t.TempDir()
	d := open(t, dir, c)
	s := begin(t, d, 0, 0)
	s.copy("whole")
	s.send(stream.Change, "one", "two", "three")
	d.Close()
	file := filepath.Join(dir, "streams", s.o.ID, "000001.frames")
	raw, _ := os.ReadFile(file)
	for _, at := range []int{0, 5, 12, 40, 100, 200} {
		b := bytes.Clone(raw)
		b[at] ^= 1
		os.WriteFile(file, b, 0o600)
		d := open(t, dir, c)
		if st := d.State(false); st.Stream != "" {
			t.Errorf("byte %d: it goes on: %+v", at, st)
		}
		d.Close()
		if now, _ := os.ReadFile(file); !bytes.Equal(now, b) {
			t.Errorf("byte %d: the file was changed", at)
		}
		if _, err := Export(io.Discard, dir, "", time.Time{}); err == nil {
			t.Errorf("byte %d: given out", at)
		}
		if _, err := Check(dir); err == nil {
			t.Errorf("byte %d: not noticed", at)
		}
	}
	os.WriteFile(file, raw, 0o600)
	os.WriteFile(filepath.Join(dir, "streams", s.o.ID, "000001.copy"), []byte("whale"), 0o600)
	if _, err := Check(dir); err == nil {
		t.Error("a changed copy is not noticed")
	}
}

func TestSweep(t *testing.T) {
	const day = 24 * time.Hour
	c := &clock{time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	dir := t.TempDir()
	d := open(t, dir, c) // keeps ten days
	sweep := func() {
		t.Helper()
		if err := d.Sweep(); err != nil {
			t.Fatal(err)
		}
	}
	have := func() string {
		t.Helper()
		all, err := Check(dir)
		if err != nil {
			t.Fatal(err)
		}
		var s []string
		for _, h := range all {
			s = append(s, h.Received.Format("2"))
		}
		return strings.Join(s, " ")
	}
	want := func(list string) {
		t.Helper()
		if s := have(); s != list {
			t.Errorf("on day %s: %s, not %s", c.now.Format("2"), s, list)
		}
	}
	s := begin(t, d, 0, 0)
	for n := 1; n <= 12; n++ {
		if n == 6 { // another stream from here on
			s = begin(t, d, 100, 100)
		}
		s.send(stream.Change, fmt.Sprint("before ", n))
		s.copy(fmt.Sprint("copy ", n))
		s.send(stream.Change, fmt.Sprint("after ", n))
		sweep()
		c.pass(day)
	}
	// It is the 13th. The one of the 3rd is the last that is ten days old:
	// those before it are not needed any more, and go a day later.
	want("1 2 3 4 5 6 7 8 9 10 11 12")
	sweep()
	c.pass(day)
	sweep()
	want("3 4 5 6 7 8 9 10 11 12")

	// Nobody sends any more. What one could go back to stays: two copies,
	// and what came after them.
	for range 30 {
		sweep()
		c.pass(day)
	}
	want("11 12")
	if streams, _ := os.ReadDir(filepath.Join(dir, "streams")); len(streams) != 1 {
		t.Errorf("%d streams", len(streams))
	}
	if whole, texts, _ := bundle(t, s.key, dir, "", time.Time{}); whole != "copy 12" || strings.Join(texts, ",") != "after 12" {
		t.Errorf("%q, %q", whole, texts)
	}
	s.send(stream.Change, "and on")

	// A stream that has no copy yet, begun just now, stays.
	old := begin(t, d, 200, 200)
	begin(t, d, 200, 200)
	for range 3 {
		sweep()
		c.pass(day)
	}
	if _, err := os.Stat(filepath.Join(dir, "streams", old.o.ID)); err != nil {
		t.Errorf("a stream of three days ago: %v", err)
	}
	for range 40 {
		sweep()
		c.pass(day)
	}
	want("11 12") // nothing newer to go back to
}

// Setting the clock ahead does not throw anything away: what is due has
// to stay due for a day of a clock that nobody sets.
func TestClockAhead(t *testing.T) {
	dir := t.TempDir()
	var ahead time.Duration
	d, err := Open(Config{Dir: dir, Keep: 24 * time.Hour, MinFree: 1, Free: free, Now: func() time.Time {
		if ahead == 0 {
			return time.Now()
		}
		// The wall clock was set, the other goes on as before.
		return set(time.Now(), ahead)
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	s := begin(t, d, 0, 0)
	for range 4 {
		s.copy("xy")
	}
	d.Sweep()
	ahead = 400 * 24 * time.Hour
	d.Sweep()
	d.Sweep()
	if all, _ := Copies(dir); len(all) != 4 {
		t.Errorf("%d copies left", len(all))
	}
}

func set(t time.Time, by time.Duration) time.Time { return t.Round(0).Add(by) }

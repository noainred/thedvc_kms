package stream

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"
)

const id = "00112233445566778899aabbccddeeff"

func newKey(t testing.TB, b byte, id string) *Key {
	t.Helper()
	k, err := NewKey(bytes.Repeat([]byte{b}, KeySize), id)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func seal(t testing.TB, k *Key, kind byte, h Head, text string) Frame {
	t.Helper()
	f, err := k.Seal(kind, h, Head{Number: 5, Mark: Mark{5}}, []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestFrames(t *testing.T) {
	k := newKey(t, 1, id)
	var b []byte
	h := Head{Number: 7}
	for i := range 3 {
		f := seal(t, k, Change, h, fmt.Sprintf("change %d", i))
		b = f.Append(b)
		h = f.Head
	}
	if bytes.Contains(b, []byte("change")) {
		t.Fatal("a frame shows what is in it")
	}
	r := bytes.NewReader(b)
	at := Head{Number: 7}
	for i := range 3 {
		f, err := Read(r)
		if err != nil {
			t.Fatal(err)
		}
		if f.Kind != Change || f.Number != uint64(8+i) || f.Prev != at.Mark {
			t.Errorf("frame %d: %+v", i, f)
		}
		plain, err := k.Open(f)
		if err != nil || string(plain) != fmt.Sprintf("change %d", i) {
			t.Errorf("frame %d: %q, %v", i, plain, err)
		}
		at = f.Head
	}
	if _, err := Read(r); err != io.EOF {
		t.Errorf("after the last: %v", err)
	}
}

// The mark does not depend on the encryption, which is different each
// time: that is how a frame whose answer was lost is known again.
func TestTheSameAgain(t *testing.T) {
	k := newKey(t, 1, id)
	a, b := seal(t, k, Audit, Head{}, "x"), seal(t, k, Audit, Head{}, "x")
	if a.Head != b.Head || bytes.Equal(a.box, b.box) {
		t.Error("the marks differ, or the encryption does not")
	}
	for name, other := range map[string]Frame{
		"another content": seal(t, k, Audit, Head{}, "y"),
		"another kind":    seal(t, k, Change, Head{}, "x"),
		"another place":   seal(t, k, Audit, Head{Number: 1}, "x"),
		"another past":    seal(t, k, Audit, Head{Mark: Mark{1}}, "x"),
		"another key":     seal(t, newKey(t, 2, id), Audit, Head{}, "x"),
		"another stream":  seal(t, newKey(t, 1, "ff112233445566778899aabbccddeeff"), Audit, Head{}, "x"),
	} {
		if other.Mark == a.Mark {
			t.Errorf("%s has the same mark", name)
		}
	}
}

func TestDamagedFrames(t *testing.T) {
	k := newKey(t, 1, id)
	good := seal(t, k, Change, Head{Number: 3, Mark: Mark{9}}, "content")
	raw := good.Append(nil)
	for i := range raw {
		b := bytes.Clone(raw)
		b[i] ^= 1
		f, err := Read(bytes.NewReader(b))
		if err != nil {
			continue
		}
		if _, err := k.Open(f); err == nil {
			t.Errorf("byte %d changed, and it still opens", i)
		}
	}
	for i := 1; i < len(raw); i++ {
		if _, err := Read(bytes.NewReader(raw[:i])); !errors.Is(err, ErrFrame) {
			t.Errorf("cut at %d: %v", i, err)
		}
	}
	for name, other := range map[string]*Key{"another key": newKey(t, 2, id), "another stream": newKey(t, 1, "ff112233445566778899aabbccddeeff")} {
		if _, err := other.Open(good); err == nil {
			t.Errorf("it opens with %s", name)
		}
	}
}

func TestBundle(t *testing.T) {
	k := newKey(t, 1, id)
	f := seal(t, k, Audit, Head{}, "line")
	frames := f.Append(nil)
	o := Opening{Format: Format, ID: id, Created: time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC), Region: "kr", Version: "1", Set: "abcd", Threshold: 3, Key: []byte("k")}
	var out bytes.Buffer
	if err := WriteBundle(&out, o, 5, bytes.NewReader([]byte("whole")), int64(len(frames)), bytes.NewReader(frames), time.Now()); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(out.Bytes(), []byte(BundleMagic)) {
		t.Error("it does not start with its first name")
	}
	b, err := OpenBundle(bytes.NewReader(out.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if b.Opening.ID != id || b.Opening.Threshold != 3 {
		t.Errorf("%+v", b.Opening)
	}
	r, err := b.Copy()
	if err != nil {
		t.Fatal(err)
	}
	if whole, err := io.ReadAll(r); err != nil || string(whole) != "whole" {
		t.Errorf("%q, %v", whole, err)
	}
	if got, err := b.Frame(); err != nil || got.Head != f.Head {
		t.Errorf("%+v, %v", got, err)
	}
	if _, err := b.Frame(); err != io.EOF {
		t.Errorf("after the last: %v", err)
	}
	for name, bad := range map[string][]byte{"nothing": nil, "text": []byte("age-encryption.org/v1\n"), "cut": out.Bytes()[:520]} {
		if _, err := OpenBundle(bytes.NewReader(bad)); err == nil {
			t.Errorf("%s is a bundle", name)
		}
	}
	o.Format = 2
	if o.Check() == nil {
		t.Error("another form is taken")
	}
}

func FuzzRead(f *testing.F) {
	k := newKey(f, 1, id)
	a := seal(f, k, Change, Head{Number: 3}, "content")
	f.Add(a.Append(nil))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		r := bytes.NewReader(b)
		for {
			g, err := Read(r)
			if err != nil {
				return
			}
			if !bytes.Contains(b, g.Append(nil)) {
				t.Fatal("a frame does not read back as it was")
			}
			// Without the key nobody makes one that opens.
			if p, err := k.Open(g); err == nil && string(p) != "content" {
				t.Fatalf("made up: %q", p)
			}
		}
	})
}

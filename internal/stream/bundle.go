package stream

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// A bundle is what a recovery server gives out to restore a key node from:
// the opening of a stream, a whole copy, and the frames since then. It is a
// tar archive of three files. Like all the recovery server has, it needs
// the key shares.

const (
	bundleOpening = "stream.json"
	bundleCopy    = "copy.backup"
	bundleFrames  = "frames"
	maxOpening    = 16 << 10
)

// ErrBundle reports a file that is not a bundle.
var ErrBundle = errors.New("stream: not from a recovery server, or damaged")

// BundleMagic is how a bundle starts: with the name of its first file.
const BundleMagic = bundleOpening + "\x00"

// WriteBundle writes one.
func WriteBundle(w io.Writer, o Opening, copySize int64, whole io.Reader, framesSize int64, frames io.Reader, at time.Time) error {
	t := tar.NewWriter(w)
	add := func(name string, size int64, r io.Reader) error {
		if err := t.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: size, ModTime: at.UTC().Truncate(time.Second), Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			return err
		}
		_, err := io.CopyN(t, r, size)
		return err
	}
	raw := o.JSON()
	if err := add(bundleOpening, int64(len(raw)), &reader{raw}); err != nil {
		return err
	}
	if err := add(bundleCopy, copySize, whole); err != nil {
		return err
	}
	if err := add(bundleFrames, framesSize, frames); err != nil {
		return err
	}
	return t.Close()
}

type reader struct{ b []byte }

func (r *reader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}

// Bundle is an open bundle. Its parts are read in this order: Copy to the
// end, then Frames.
type Bundle struct {
	Opening Opening
	t       *tar.Reader
	in      bool // the frames
}

// OpenBundle reads the opening.
func OpenBundle(r io.Reader) (*Bundle, error) {
	b := &Bundle{t: tar.NewReader(r)}
	size, err := b.next(bundleOpening)
	if err != nil {
		return nil, err
	}
	if size > maxOpening {
		return nil, ErrBundle
	}
	if err := json.NewDecoder(b.t).Decode(&b.Opening); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBundle, err)
	}
	if err := b.Opening.Check(); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *Bundle) next(name string) (int64, error) {
	h, err := b.t.Next()
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrBundle, err)
	}
	if h.Name != name || h.Typeflag != tar.TypeReg {
		return 0, fmt.Errorf("%w: %q where %q should be", ErrBundle, h.Name, name)
	}
	return h.Size, nil
}

// Copy is the whole copy.
func (b *Bundle) Copy() (io.Reader, error) {
	if _, err := b.next(bundleCopy); err != nil {
		return nil, err
	}
	return b.t, nil
}

// Frame is the next frame, or io.EOF after the last.
func (b *Bundle) Frame() (Frame, error) {
	if !b.in {
		if _, err := b.next(bundleFrames); err != nil {
			return Frame{}, err
		}
		b.in = true
	}
	return Read(b.t)
}

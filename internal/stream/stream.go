// Package stream is the form in which a key node hands what happens to it,
// as it happens, to a recovery server: every change of the store and every
// entry of the audit log, encrypted, numbered and chained.
//
// The recovery server holds no key. It can tell that a frame follows the
// one before it, and nothing about what is in it. Whoever has the key
// shares of the key node can put the store and the log together again from
// a whole copy (a backup, see package backup) and the frames after it, and
// notices a frame that was changed, left out, put in or moved. Each frame
// also says how far the other kind had come, so that a change cannot be
// given out without its entry in the log, nor an entry without its change.
// That frames are missing from the end cannot be seen from what is there;
// the time of the last one tells.
//
// This form is this project's own, out of standard parts: AES-256-GCM,
// HMAC-SHA-256 and HKDF. It has not been reviewed independently yet.
package stream

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"
)

// Kinds of frames. Each is numbered and chained on its own.
const (
	Change = 'c' // a change of the store, as package storage writes it
	Audit  = 'a' // a line of the audit log
)

// MaxFrame is the longest frame. The store keeps no more than 64 MiB of
// changes waiting, so none is longer.
const MaxFrame = 80 << 20

// Format is the version of the form.
const Format = 1

const (
	headLen  = 1 + 1 + (8 + 32) + 32 + (8 + 32)
	nonceLen = 12
	tagLen   = 16
	minFrame = headLen + nonceLen + tagLen
)

var (
	// ErrFrame reports bytes that are not a frame.
	ErrFrame = errors.New("stream: not a frame, or damaged")
	// ErrChain reports a frame that is not the one that follows.
	ErrChain = errors.New("stream: the frame does not follow the one before it")
)

// Mark stands for a frame and all of its kind before it. It is an HMAC: it
// says nothing about them to who has not the key.
type Mark [32]byte

func (m Mark) MarshalText() ([]byte, error) { return hex.AppendEncode(nil, m[:]), nil }

func (m *Mark) UnmarshalText(b []byte) error {
	if len(b) != 2*len(m) {
		return errors.New("stream: not a mark")
	}
	_, err := hex.Decode(m[:], b)
	return err
}

// Head is how far one kind of frames has come.
type Head struct {
	Number uint64 `json:"number"`
	Mark   Mark   `json:"mark"`
}

// Opening is what a stream begins with. All of it can be read by anybody;
// what vouches for it is that the key in it opens and fits the frames.
type Opening struct {
	Format    int       `json:"format"`
	ID        string    `json:"id"`
	Created   time.Time `json:"created"`
	Version   string    `json:"version"` // of the program that began it
	Region    string    `json:"region"`
	Set       string    `json:"key_set"` // which key shares open it
	Threshold int       `json:"threshold"`
	Key       []byte    `json:"key"` // of the stream, encrypted with a key derived from the root key
	// The numbers before the first frame of each kind.
	Change uint64 `json:"change"`
	Audit  uint64 `json:"audit"`
}

var (
	idRE = regexp.MustCompile(`^[0-9a-f]{32}$`)
	// What the key node says about itself ends up in the log of the recovery
	// server and on the screen of whoever looks there.
	setRE     = regexp.MustCompile(`^[0-9a-f]{1,64}$`)
	regionRE  = regexp.MustCompile(`^[a-z0-9]{1,16}$`)
	versionRE = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+~_-]{0,63}$`)
)

// ValidID reports whether s can be the ID of a stream or of a copy in it.
func ValidID(s string) bool { return idRE.MatchString(s) }

// NewID makes one.
func NewID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Check reports what is wrong with an opening.
func (o Opening) Check() error {
	switch {
	case o.Format != Format:
		return fmt.Errorf("stream: form %d is not one this program knows", o.Format)
	case !ValidID(o.ID), len(o.Key) == 0, len(o.Key) > 256, o.Threshold < 1, o.Threshold > 255,
		!setRE.MatchString(o.Set), !regionRE.MatchString(o.Region), !versionRE.MatchString(o.Version):
		return errors.New("stream: not the beginning of a stream, or damaged")
	}
	return nil
}

// Key encrypts and chains the frames of one stream.
type Key struct {
	aead  cipher.AEAD
	chain []byte
}

// KeySize is the length of the key of a stream.
const KeySize = 32

// NewKey makes the working keys out of the key of the stream. They are
// those of this stream alone.
func NewKey(key []byte, id string) (*Key, error) {
	if len(key) != KeySize || !ValidID(id) {
		return nil, errors.New("stream: not a key of a stream")
	}
	enc, err := hkdf.Key(sha256.New, key, nil, "dvc-kms/stream/encrypt/v1/"+id, KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(enc)
	chain, err := hkdf.Key(sha256.New, key, nil, "dvc-kms/stream/chain/v1/"+id, KeySize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(enc)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Key{aead, chain}, nil
}

// Wipe forgets the key, as far as that can be done.
func (k *Key) Wipe() {
	if k != nil {
		clear(k.chain)
		k.aead = nil
	}
}

// Follow returns the head after one more frame: with the number that
// follows, and the content plain.
func (k *Key) Follow(kind byte, h Head, plain []byte) Head {
	sum := sha256.Sum256(plain)
	m := hmac.New(sha256.New, k.chain)
	m.Write([]byte{Format, kind})
	m.Write(binary.BigEndian.AppendUint64(nil, h.Number+1))
	m.Write(h.Mark[:])
	m.Write(sum[:])
	next := Head{Number: h.Number + 1}
	m.Sum(next.Mark[:0])
	return next
}

// Frame is one frame. It says in the open which one it is.
type Frame struct {
	Kind  byte
	Prev  Mark
	Head       // its own number and mark
	Other Head // the last one of the other kind before it
	box   []byte
}

// Follows reports whether f is the one that comes next: h is the last frame
// of its kind, and other that of the other kind.
func (f *Frame) Follows(h, other Head) bool {
	return f.Number == h.Number+1 && f.Prev == h.Mark && f.Other == other
}

// head is the part of a frame that is not encrypted.
func (f *Frame) head() []byte {
	b := make([]byte, 0, headLen)
	b = append(b, Format, f.Kind)
	b = binary.BigEndian.AppendUint64(b, f.Number)
	b = append(b, f.Prev[:]...)
	b = append(b, f.Mark[:]...)
	b = binary.BigEndian.AppendUint64(b, f.Other.Number)
	return append(b, f.Other.Mark[:]...)
}

// Seal makes the frame after h. other is the last one of the other kind.
func (k *Key) Seal(kind byte, h, other Head, plain []byte) (Frame, error) {
	if len(plain) > MaxFrame-minFrame {
		return Frame{}, fmt.Errorf("stream: %d bytes are too many for a frame", len(plain))
	}
	f := Frame{Kind: kind, Prev: h.Mark, Head: k.Follow(kind, h, plain), Other: other}
	// Random, not the number: a key node put back from an earlier state
	// may come to the same number with something else. A stream is far too
	// short for two of them to be the same.
	nonce := make([]byte, nonceLen, nonceLen+len(plain)+tagLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return Frame{}, err
	}
	f.box = k.aead.Seal(nonce, nonce, plain, f.head())
	return f, nil
}

// Open returns what is in a frame.
func (k *Key) Open(f Frame) ([]byte, error) {
	plain, err := k.aead.Open(nil, f.box[:nonceLen], f.box[nonceLen:], f.head())
	if err != nil {
		return nil, ErrFrame
	}
	if k.Follow(f.Kind, Head{f.Number - 1, f.Prev}, plain) != f.Head {
		return nil, ErrChain
	}
	return plain, nil
}

// Size is how long the frame is as it is sent.
func (f *Frame) Size() int64 { return int64(4 + headLen + len(f.box)) }

// Append appends the frame to b as it is sent: its length and itself.
func (f *Frame) Append(b []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(headLen+len(f.box)))
	b = append(b, f.head()...)
	return append(b, f.box...)
}

// Read reads the next frame, or returns io.EOF where there is none.
func Read(r io.Reader) (Frame, error) {
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err == io.EOF {
		return Frame{}, io.EOF
	} else if err != nil {
		return Frame{}, fmt.Errorf("%w: %v", ErrFrame, err)
	}
	size := binary.BigEndian.Uint32(n[:])
	if size < minFrame || size > MaxFrame {
		return Frame{}, ErrFrame
	}
	// What was announced is not believed before it is there.
	b, err := io.ReadAll(io.LimitReader(r, int64(size)))
	if err != nil {
		return Frame{}, err
	}
	if len(b) != int(size) {
		return Frame{}, fmt.Errorf("%w: it ends in the middle", ErrFrame)
	}
	return parse(b)
}

func parse(b []byte) (Frame, error) {
	if len(b) < minFrame || b[0] != Format || (b[1] != Change && b[1] != Audit) {
		return Frame{}, ErrFrame
	}
	f := Frame{Kind: b[1]}
	f.Number = binary.BigEndian.Uint64(b[2:])
	copy(f.Prev[:], b[10:])
	copy(f.Mark[:], b[42:])
	f.Other.Number = binary.BigEndian.Uint64(b[74:])
	copy(f.Other.Mark[:], b[82:])
	f.box = b[headLen:]
	if f.Number == 0 {
		return Frame{}, ErrFrame
	}
	return f, nil
}

// Copy is a whole copy of the key node in a stream: a backup.
type Copy struct {
	ID       string    `json:"id"`
	Size     int64     `json:"size"`
	Sum      string    `json:"sha256"`
	Received time.Time `json:"received"` // the end of it, by the clock of the recovery server
}

// State is what a recovery server says about itself.
type State struct {
	Stream string    `json:"stream,omitempty"` // the one that goes on; empty before the first
	Change Head      `json:"change"`
	Audit  Head      `json:"audit"`
	Copy   *Copy     `json:"copy,omitempty"` // the last whole one
	Last   time.Time `json:"last,omitzero"`  // when something came
	Free   int64     `json:"free"`           // bytes on its disk
}

// JSON is o as it is stored and sent.
func (o Opening) JSON() []byte {
	b, _ := json.Marshal(o) // nothing in it can fail
	return b
}

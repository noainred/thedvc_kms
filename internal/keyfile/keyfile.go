// Package keyfile keeps one private key in a file that a password opens:
// the key of whoever signs releases, and that of an offline root CA. The
// password goes through Argon2id, the key is encrypted with AES-256-GCM,
// and everything else in the file is bound to it, so that no field can be
// swapped without the key failing to open.
package keyfile

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	// MinPassword is the shortest password a file is made with, counted in
	// characters.
	MinPassword = 12
	maxPassword = 1024

	kdfName = "argon2id"
	// RFC 9106, section 4, second recommended option.
	kdfTime      = 3
	kdfMemoryKiB = 64 * 1024
	kdfThreads   = 4
	saltSize     = 16
	nonceSize    = 12
	tagSize      = 16
	maxFile      = 4 << 10
)

var (
	// ErrPassword: the key did not open. Either the password is wrong or
	// the file was changed; the two cannot be told apart.
	ErrPassword = errors.New("wrong password, or the key file was changed")
	// ErrFile: not a key file this program can read.
	ErrFile = errors.New("key file not acceptable")
	// ErrWeak: too short to protect a key.
	ErrWeak = fmt.Errorf("the password needs at least %d characters", MinPassword)
)

// File is a private key at rest. Only Sealed is secret, and it is
// encrypted.
type File struct {
	Format    string `json:"format"` // what the key is for
	KeyID     string `json:"key_id"`
	PublicKey []byte `json:"public_key"`
	KDF       string `json:"kdf"`
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
	Salt      []byte `json:"salt"`
	Nonce     []byte `json:"nonce"`
	Sealed    []byte `json:"sealed"`
}

func (k *File) aad() []byte {
	return fmt.Appendf(nil, "%s\n%s\n%x\n%s t=%d m=%d p=%d\n%x", k.Format, k.KeyID, k.PublicKey, k.KDF, k.Time, k.MemoryKiB, k.Threads, k.Salt)
}

func (k *File) aead(password []byte) (cipher.AEAD, error) {
	kek := argon2.IDKey(password, k.Salt, k.Time, k.MemoryKiB, k.Threads, 32)
	defer clear(kek)
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// CheckPassword says whether a password may protect a new file.
func CheckPassword(password []byte) error {
	if !utf8.Valid(password) || len(password) > maxPassword || utf8.RuneCount(password) < MinPassword {
		return ErrWeak
	}
	return nil
}

// Seal returns secret as the content of a file. format, id and public are
// not secret and can be read without the password.
func Seal(rng io.Reader, format, id string, public, secret, password []byte) ([]byte, error) {
	if err := CheckPassword(password); err != nil {
		return nil, err
	}
	k := File{Format: format, KeyID: id, PublicKey: public,
		KDF: kdfName, Time: kdfTime, MemoryKiB: kdfMemoryKiB, Threads: kdfThreads, Salt: make([]byte, saltSize), Nonce: make([]byte, nonceSize)}
	// The salt is new, so the derived key is new: the nonce is used once.
	for _, b := range [][]byte{k.Salt, k.Nonce} {
		if _, err := io.ReadFull(rng, b); err != nil {
			return nil, fmt.Errorf("reading randomness: %w", err)
		}
	}
	gcm, err := k.aead(password)
	if err != nil {
		return nil, err
	}
	k.Sealed = gcm.Seal(nil, k.Nonce, secret, k.aad())
	out, err := json.MarshalIndent(&k, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// Read takes the content of a file apart. public and secret are how long
// those two have to be. Nothing in the result is to be trusted until Open
// has opened it.
func Read(raw []byte, format string, public, secret int) (*File, error) {
	if len(raw) > maxFile {
		return nil, fmt.Errorf("%w: too large", ErrFile)
	}
	var k File
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&k); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFile, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: data after the JSON value", ErrFile)
	}
	switch {
	case k.Format != format:
		return nil, fmt.Errorf("%w: its format is %q, not %q", ErrFile, clip(k.Format), format)
	case k.KDF != kdfName:
		return nil, fmt.Errorf("%w: key derivation %q", ErrFile, clip(k.KDF))
	// Exactly the parameters Seal writes. Weaker ones are not a file of
	// ours, and larger ones would only waste memory and time.
	case k.Time != kdfTime || k.MemoryKiB != kdfMemoryKiB || k.Threads != kdfThreads:
		return nil, fmt.Errorf("%w: key derivation parameters t=%d m=%d p=%d", ErrFile, k.Time, k.MemoryKiB, k.Threads)
	case len(k.Salt) != saltSize || len(k.Nonce) != nonceSize || len(k.PublicKey) != public:
		return nil, fmt.Errorf("%w: a field has the wrong length", ErrFile)
	case len(k.Sealed) != secret+tagSize:
		return nil, fmt.Errorf("%w: the sealed key has the wrong length", ErrFile)
	}
	return &k, nil
}

// Open decrypts the private key. The caller wipes it when done with it.
func (k *File) Open(password []byte) ([]byte, error) {
	if len(password) == 0 || len(password) > maxPassword {
		return nil, ErrPassword
	}
	gcm, err := k.aead(password)
	if err != nil {
		return nil, err
	}
	secret, err := gcm.Open(nil, k.Nonce, k.Sealed, k.aad())
	if err != nil {
		return nil, ErrPassword
	}
	return secret, nil
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

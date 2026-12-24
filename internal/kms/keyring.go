package kms

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// Key types.
const (
	TypeAES     = "aes256-gcm" // encrypts and decrypts
	TypeEd25519 = "ed25519"    // signs and verifies
)

// States of a key version.
const (
	StateActive          = "active"           // usable
	StateDisabled        = "disabled"         // kept, but not usable until enabled again
	StatePendingDeletion = "pending-deletion" // not usable, destroyed after DeleteAfter
	StateDestroyed       = "destroyed"        // the secret part is gone for good
)

const keySize = 32

// keyring holds every purpose key. It exists in memory only while the key
// node is unsealed; on disk it is encrypted with the root key.
type keyring struct {
	Keys map[string]*keyEntry `json:"keys"`
}

type keyEntry struct {
	Name     string        `json:"name"`
	Type     string        `json:"type"`
	Created  time.Time     `json:"created"`
	Versions []*keyVersion `json:"versions"` // Versions[i] is version i+1
}

type keyVersion struct {
	Version     int        `json:"version"`
	Created     time.Time  `json:"created"`
	State       string     `json:"state"`
	DeleteAfter *time.Time `json:"delete_after,omitempty"`
	// Material is the AES key, or the seed of the Ed25519 private key.
	// It is empty once the version is destroyed.
	Material []byte `json:"material,omitempty"`
	// Public is the Ed25519 public key. It outlives the private part so
	// that old signatures can still be checked.
	Public []byte `json:"public,omitempty"`
}

func (k *keyEntry) latest() *keyVersion { return k.Versions[len(k.Versions)-1] }

func (k *keyEntry) version(v int) *keyVersion {
	if v < 1 || v > len(k.Versions) {
		return nil
	}
	return k.Versions[v-1]
}

func newKeyVersion(typ string, version int, now time.Time) (*keyVersion, error) {
	v := &keyVersion{Version: version, Created: now, State: StateActive}
	switch typ {
	case TypeAES:
		m, err := randBytes(keySize)
		if err != nil {
			return nil, err
		}
		v.Material = m
	case TypeEd25519:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		v.Material = append([]byte{}, priv.Seed()...)
		v.Public = append([]byte{}, pub...)
		wipe(priv)
	default:
		return nil, invalid("unknown key type %q", typ)
	}
	return v, nil
}

func (r *keyring) add(name, typ string, now time.Time) error {
	if _, ok := r.Keys[name]; ok {
		return fmt.Errorf("%w: key %q", ErrExists, name)
	}
	v, err := newKeyVersion(typ, 1, now)
	if err != nil {
		return err
	}
	r.Keys[name] = &keyEntry{Name: name, Type: typ, Created: now, Versions: []*keyVersion{v}}
	return nil
}

func (r *keyring) clone() *keyring {
	out := &keyring{Keys: make(map[string]*keyEntry, len(r.Keys))}
	for name, k := range r.Keys {
		nk := &keyEntry{Name: k.Name, Type: k.Type, Created: k.Created}
		for _, v := range k.Versions {
			nv := *v
			nv.Material = append([]byte(nil), v.Material...)
			nv.Public = append([]byte(nil), v.Public...)
			if v.DeleteAfter != nil {
				t := *v.DeleteAfter
				nv.DeleteAfter = &t
			}
			nk.Versions = append(nk.Versions, &nv)
		}
		out.Keys[name] = nk
	}
	return out
}

func (r *keyring) wipe() {
	if r == nil {
		return
	}
	for _, k := range r.Keys {
		for _, v := range k.Versions {
			wipe(v.Material)
		}
	}
}

var keyringAAD = []byte("dvc-kms/keyring/v1")

// sealKeyring encrypts the keyring with the root key.
func sealKeyring(root []byte, r *keyring) ([]byte, error) {
	plain, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	defer wipe(plain)
	gcm, err := newGCM(root)
	if err != nil {
		return nil, err
	}
	nonce, err := randBytes(gcm.NonceSize())
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, keyringAAD), nil
}

// openKeyring decrypts the keyring. An error means the root key is wrong
// or the stored keyring was changed.
func openKeyring(root, blob []byte) (*keyring, error) {
	gcm, err := newGCM(root)
	if err != nil {
		return nil, err
	}
	if len(blob) < gcm.NonceSize() {
		return nil, errors.New("kms: stored keyring is too short")
	}
	plain, err := gcm.Open(nil, blob[:gcm.NonceSize()], blob[gcm.NonceSize():], keyringAAD)
	if err != nil {
		return nil, err
	}
	defer wipe(plain)
	var r keyring
	if err := json.Unmarshal(plain, &r); err != nil {
		return nil, err
	}
	if r.Keys == nil {
		r.Keys = map[string]*keyEntry{}
	}
	return &r, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func randBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, fmt.Errorf("kms: reading randomness: %w", err)
	}
	return b, nil
}

// wipe overwrites b. It is best effort: Go may have copied the bytes
// elsewhere, so the process's memory is also locked and kept out of core
// dumps where the system allows it.
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

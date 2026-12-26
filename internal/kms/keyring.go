package kms

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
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
	TypeP256    = "ecdsa-p256" // signs certificates; the node CA's alone
)

// States of a key. A key is disabled, scheduled for deletion and destroyed
// as a whole, with all its versions.
const (
	StateActive          = "active"           // usable
	StateDisabled        = "disabled"         // kept, but not usable until enabled again
	StatePendingDeletion = "pending-deletion" // not usable, destroyed after DeleteAfter
	StateDestroyed       = "destroyed"        // the secret parts are gone for good
)

// States of a key version, as reported. They follow from the version's
// place in the key and are not stored.
const (
	VersionCurrent     = "current"      // the latest version: new encryptions and signatures use it
	VersionDecryptOnly = "decrypt-only" // an older AES version: decrypts what it encrypted, nothing new
	VersionVerifyOnly  = "verify-only"  // an older Ed25519 version: its signatures still verify
	VersionRetired     = "retired"      // the secret part is gone for good
)

const keySize = 32

// keyring holds every purpose key. It exists in memory only while the key
// node is unsealed; on disk it is encrypted with the root key.
type keyring struct {
	Keys map[string]*keyEntry `json:"keys"`
}

type keyEntry struct {
	Name    string    `json:"name"`
	Type    string    `json:"type"`
	Created time.Time `json:"created"`
	State   string    `json:"state"`
	// DeleteAfter is set while State is StatePendingDeletion.
	DeleteAfter *time.Time    `json:"delete_after,omitempty"`
	Versions    []*keyVersion `json:"versions"` // Versions[i] is version i+1
}

type keyVersion struct {
	Version int       `json:"version"`
	Created time.Time `json:"created"`
	// Retired is when the secret part was destroyed.
	Retired *time.Time `json:"retired,omitempty"`
	// Material is the AES key, the seed of the Ed25519 private key, or
	// the scalar of the P-256 one.
	// It is empty once the version is retired.
	Material []byte `json:"material,omitempty"`
	// Public is the public key: the bytes of an Ed25519 key, the PKIX form
	// of a P-256 one. It outlives the private part so that old signatures
	// can still be checked.
	Public []byte `json:"public,omitempty"`
}

func (k *keyEntry) latest() *keyVersion { return k.Versions[len(k.Versions)-1] }

// retire destroys the secret part of a version. The public part of a
// signing key stays, so that old signatures can still be checked.
func (v *keyVersion) retire(now time.Time) {
	wipe(v.Material)
	v.Material = nil
	if v.Retired == nil {
		v.Retired = &now
	}
}

func (v *keyVersion) retired() bool { return len(v.Material) == 0 }

// losesTo reports whether next lacks the secret part of a key this keyring
// has. It is then to be gone from the disk as well.
func (r *keyring) losesTo(next *keyring) bool {
	for name, k := range r.Keys {
		n := next.Keys[name]
		for _, v := range k.Versions {
			if v.retired() {
				continue
			}
			kept := false
			if n != nil {
				for _, w := range n.Versions {
					kept = kept || w.Version == v.Version && !w.retired()
				}
			}
			if !kept {
				return true
			}
		}
	}
	return false
}

func (k *keyEntry) version(v int) *keyVersion {
	if v < 1 || v > len(k.Versions) {
		return nil
	}
	return k.Versions[v-1]
}

func newKeyVersion(typ string, version int, now time.Time) (*keyVersion, error) {
	v := &keyVersion{Version: version, Created: now}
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
	case TypeP256:
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		if v.Material, err = priv.Bytes(); err != nil {
			return nil, err
		}
		if v.Public, err = x509.MarshalPKIXPublicKey(&priv.PublicKey); err != nil {
			return nil, err
		}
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
	r.Keys[name] = &keyEntry{Name: name, Type: typ, Created: now, State: StateActive, Versions: []*keyVersion{v}}
	return nil
}

func (r *keyring) clone() *keyring {
	out := &keyring{Keys: make(map[string]*keyEntry, len(r.Keys))}
	for name, k := range r.Keys {
		nk := &keyEntry{Name: k.Name, Type: k.Type, Created: k.Created, State: k.State}
		if k.DeleteAfter != nil {
			t := *k.DeleteAfter
			nk.DeleteAfter = &t
		}
		for _, v := range k.Versions {
			nv := *v
			nv.Material = append([]byte(nil), v.Material...)
			nv.Public = append([]byte(nil), v.Public...)
			if v.Retired != nil {
				t := *v.Retired
				nv.Retired = &t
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

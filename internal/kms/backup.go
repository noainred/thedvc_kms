package kms

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/noainred/thedvc_kms/internal/shamir"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// BackupKey encrypts the keys of backups. It is derived from the root key,
// so whoever can put the key shares together can open a backup, and
// nobody else. The root key itself encrypts the keyring and nothing more.
type BackupKey struct {
	key       []byte
	set       string
	threshold int
}

const (
	backupKeyInfo = "dvc-kms/backup-key/v1"
	keySetInfo    = "dvc-kms/key-set/v1"
)

var (
	backupAAD = []byte("dvc-kms/backup-file-key/v1")
	streamAAD = []byte("dvc-kms/stream-key/v1")
)

// keySet names the root key, and with it the key shares that rebuild it.
// It tells the shares of before a change of the root key from those of
// after it, and says nothing about the key.
func keySet(root []byte) (string, error) {
	id, err := hkdf.Key(sha256.New, root, nil, keySetInfo, 4)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(id), nil
}

func newBackupKey(root []byte, threshold int) (*BackupKey, error) {
	set, err := keySet(root)
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Key(sha256.New, root, nil, backupKeyInfo, keySize)
	if err != nil {
		return nil, err
	}
	return &BackupKey{key: key, set: set, threshold: threshold}, nil
}

// BackupKey returns the key for the backups of this key node.
func (c *Core) BackupKey() (*BackupKey, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.seal == nil {
		return nil, ErrNotInitialized
	}
	if c.root == nil {
		return nil, ErrSealed
	}
	return newBackupKey(c.root, c.seal.Threshold)
}

// BackupKeyFrom rebuilds the key of a backup from key shares. Whether they
// are the right ones shows when it is used.
func BackupKeyFrom(shares [][]byte) (*BackupKey, error) {
	for _, s := range shares {
		if len(s) != keySize+1 || s[0] == 0 {
			return nil, invalid("not a key share")
		}
	}
	root, err := shamir.Combine(shares)
	if err != nil {
		return nil, ErrUnsealFailed
	}
	defer wipe(root)
	return newBackupKey(root, len(shares))
}

// Set names the key shares that open what this key encrypts.
func (k *BackupKey) Set() string { return k.set }

// Threshold is how many of them it takes.
func (k *BackupKey) Threshold() int { return k.threshold }

// Wipe forgets the key.
func (k *BackupKey) Wipe() { wipe(k.key) }

// Wrap encrypts the key of one backup.
func (k *BackupKey) Wrap(fileKey []byte) ([]byte, error) { return k.wrap(fileKey, backupAAD) }

// Unwrap decrypts the key of one backup.
func (k *BackupKey) Unwrap(blob []byte) ([]byte, error) { return k.unwrap(blob, backupAAD) }

// WrapStream encrypts the key of what goes to the recovery server.
func (k *BackupKey) WrapStream(key []byte) ([]byte, error) { return k.wrap(key, streamAAD) }

// UnwrapStream decrypts it.
func (k *BackupKey) UnwrapStream(blob []byte) ([]byte, error) { return k.unwrap(blob, streamAAD) }

func (k *BackupKey) wrap(key, aad []byte) ([]byte, error) {
	gcm, err := newGCM(k.key)
	if err != nil {
		return nil, err
	}
	nonce, err := randBytes(gcm.NonceSize())
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, key, aad), nil
}

func (k *BackupKey) unwrap(blob, aad []byte) ([]byte, error) {
	gcm, err := newGCM(k.key)
	if err != nil {
		return nil, err
	}
	if len(blob) < gcm.NonceSize() {
		return nil, ErrDecrypt
	}
	key, err := gcm.Open(nil, blob[:gcm.NonceSize()], blob[gcm.NonceSize():], aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return key, nil
}

// KeyringMark changes whenever a key is made, rotated, stopped or removed,
// or the root key is changed. It is how a backup from before that is told
// from one that has it.
func KeyringMark(tx *storage.Tx) string { return Keyring(tx).Mark() }

// StoredKeyring is the keyring as it is in the store: encrypted.
type StoredKeyring []byte

// Keyring reads it.
func Keyring(tx *storage.Tx) StoredKeyring { return tx.Get(storage.BucketSys, storeKeyKeyring) }

// Mark is what KeyringMark returns for it.
func (k StoredKeyring) Mark() string {
	sum := sha256.Sum256(k)
	return hex.EncodeToString(sum[:])
}

// ErrRekeyed means that the root key was changed in the meantime.
var ErrRekeyed = errors.New("kms: the root key was changed in the meantime")

// Fits checks that the key shares which open what the key encrypts open
// the keyring as well. A backup made while the root key was being changed
// could have an outside for the shares of before and an inside for those
// of after, and be opened by nobody.
func (c *Core) Fits(k *BackupKey, ring StoredKeyring) error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.root == nil {
		return ErrSealed
	}
	set, err := keySet(c.root)
	if err != nil {
		return err
	}
	if set != k.set {
		return ErrRekeyed
	}
	r, err := openKeyring(c.root, ring)
	if err != nil {
		return fmt.Errorf("kms: the keyring of a backup does not open: %w", err)
	}
	r.wipe()
	return nil
}

// Report puts what was done with the store as a whole, a backup or a
// restore, on record. An operation whose record cannot be written has
// failed, and its result has to be thrown away.
func (c *Core) Report(a Actor, action, target string, detail map[string]string, result error) error {
	return c.finish(a, action, target, detail, result)
}

// KeySet names the key shares that open this key node, or is empty while
// it is sealed.
func (c *Core) KeySet() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.root == nil {
		return ""
	}
	set, err := keySet(c.root)
	if err != nil {
		return ""
	}
	return set
}

// Initialized reports whether the store is that of a key node that was
// initialized.
func Initialized(s *storage.Store) (bool, error) {
	yes := false
	err := s.View(func(tx *storage.Tx) error {
		yes = tx.Get(storage.BucketSys, storeKeySeal) != nil
		return nil
	})
	return yes, err
}

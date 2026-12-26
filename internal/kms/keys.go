package kms

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var keyNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// DeletionGraceDays is how long a key waits between being scheduled for
// deletion and being destroyed, so that a mistake can be undone. It is an
// assumed value.
const DeletionGraceDays = 30

// KeyInfo describes a purpose key without its secret parts.
type KeyInfo struct {
	Name    string    `json:"name"`
	Type    string    `json:"type"`
	Created time.Time `json:"created"`
	State   string    `json:"state"`
	// DeleteAfter is when a key scheduled for deletion will be destroyed.
	DeleteAfter *time.Time `json:"delete_after,omitempty"`
	// System marks the keys the key node itself needs. They cannot be
	// deleted.
	System   bool          `json:"system"`
	Latest   int           `json:"latest"`
	Versions []VersionInfo `json:"versions"`
}

// VersionInfo describes one version of a purpose key.
type VersionInfo struct {
	Version int        `json:"version"`
	Created time.Time  `json:"created"`
	State   string     `json:"state"`
	Retired *time.Time `json:"retired,omitempty"`
	// Wrapped is how many stored vault values are still encrypted with
	// this version. It is given only for the key whose values the key
	// node holds; for other keys the key node cannot know.
	Wrapped   *int   `json:"wrapped,omitempty"`
	PublicKey []byte `json:"public_key,omitempty"` // Ed25519 keys only
}

func versionState(k *keyEntry, v *keyVersion) string {
	switch {
	case v.retired():
		return VersionRetired
	case v == k.latest():
		return VersionCurrent
	case k.Type == TypeEd25519 || k.Type == TypeP256:
		return VersionVerifyOnly
	default:
		return VersionDecryptOnly
	}
}

// info describes a key. The caller holds a lock.
func (c *Core) info(k *keyEntry) (KeyInfo, error) {
	out := KeyInfo{
		Name: k.Name, Type: k.Type, Created: k.Created, State: k.State,
		System: c.isSystemKey(k.Name), Latest: k.latest().Version,
	}
	if k.DeleteAfter != nil {
		t := *k.DeleteAfter
		out.DeleteAfter = &t
	}
	var usage map[int]int
	if c.holdsValuesOf(k.Name) {
		u, _, err := c.vaultUsage(k.Name)
		if err != nil {
			return KeyInfo{}, err
		}
		usage = u
	}
	for _, v := range k.Versions {
		vi := VersionInfo{Version: v.Version, Created: v.Created, State: versionState(k, v), PublicKey: append([]byte(nil), v.Public...)}
		if v.Retired != nil {
			t := *v.Retired
			vi.Retired = &t
		}
		if usage != nil {
			n := usage[v.Version]
			vi.Wrapped = &n
		}
		out.Versions = append(out.Versions, vi)
	}
	return out, nil
}

// ringLocked returns the keyring, or why there is none. The caller holds
// a lock.
func (c *Core) ringLocked() (*keyring, error) {
	if c.seal == nil {
		return nil, ErrNotInitialized
	}
	if c.ring == nil {
		return nil, ErrSealed
	}
	return c.ring, nil
}

func lookup(r *keyring, name string) (*keyEntry, error) {
	k, ok := r.Keys[name]
	if !ok {
		return nil, fmt.Errorf("%w: key %q", ErrNotFound, name)
	}
	return k, nil
}

// ListKeys returns every purpose key, by name.
func (c *Core) ListKeys() ([]KeyInfo, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	r, err := c.ringLocked()
	if err != nil {
		return nil, err
	}
	out := make([]KeyInfo, 0, len(r.Keys))
	for _, k := range r.Keys {
		ki, err := c.info(k)
		if err != nil {
			return nil, err
		}
		out = append(out, ki)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Key returns one purpose key.
func (c *Core) Key(name string) (KeyInfo, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	r, err := c.ringLocked()
	if err != nil {
		return KeyInfo{}, err
	}
	k, err := lookup(r, name)
	if err != nil {
		return KeyInfo{}, err
	}
	return c.info(k)
}

// changeKey runs one change on a key, records it, and returns the key as
// it is afterwards. The caller holds the write lock.
func (c *Core) changeKey(a Actor, action, name string, detail map[string]string, fn func(*keyEntry) error) (KeyInfo, error) {
	if detail == nil {
		detail = map[string]string{}
	}
	err := c.mutateRing(a, action, name, detail, func(r *keyring) error {
		k, err := lookup(r, name)
		if err != nil {
			return err
		}
		return fn(k)
	})
	if err != nil {
		return KeyInfo{}, err
	}
	return c.info(c.ring.Keys[name])
}

func notActive(k *keyEntry) error {
	return fmt.Errorf("%w: key %q is %s", ErrKeyState, k.Name, k.State)
}

// CreateKey makes a new purpose key with one version.
func (c *Core) CreateKey(a Actor, name, typ string) (KeyInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().UTC()
	err := c.mutateRing(a, "key.create", name, map[string]string{"type": typ}, func(r *keyring) error {
		if !keyNameRE.MatchString(name) {
			return invalid("key names are 1 to 63 lower-case letters, digits or hyphens")
		}
		if typ == TypeP256 {
			return invalid("keys of the type %q are the key node's own", typ)
		}
		return r.add(name, typ, now)
	})
	if err != nil {
		return KeyInfo{}, err
	}
	return c.info(c.ring.Keys[name])
}

// RotateKey adds a new version to a key. New encryptions and signatures use
// it; older versions keep decrypting and verifying.
func (c *Core) RotateKey(a Actor, name string) (KeyInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().UTC()
	detail := map[string]string{}
	return c.changeKey(a, "key.rotate", name, detail, func(k *keyEntry) error {
		if k.State != StateActive {
			return notActive(k)
		}
		v, err := newKeyVersion(k.Type, len(k.Versions)+1, now)
		if err != nil {
			return err
		}
		k.Versions = append(k.Versions, v)
		detail["version"] = strconv.Itoa(v.Version)
		return nil
	})
}

// DisableKey stops every use of a key at once: nothing is encrypted,
// decrypted or signed with it until it is enabled again. Nothing is lost.
func (c *Core) DisableKey(a Actor, name string) (KeyInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.changeKey(a, "key.disable", name, nil, func(k *keyEntry) error {
		if k.State != StateActive {
			return notActive(k)
		}
		k.State = StateDisabled
		return nil
	})
}

// EnableKey makes a disabled key usable again, as it was.
func (c *Core) EnableKey(a Actor, name string) (KeyInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.changeKey(a, "key.enable", name, nil, func(k *keyEntry) error {
		if k.State != StateDisabled {
			return invalid("key %q is %s, not disabled", name, k.State)
		}
		k.State = StateActive
		return nil
	})
}

// ScheduleKeyDeletion marks a disabled key to be destroyed, with all its
// versions, after DeletionGraceDays. Until then it stays unusable and
// CancelKeyDeletion brings it back. It is refused for the keys the key
// node itself needs, and while a stored vault value is still encrypted
// with the key.
func (c *Core) ScheduleKeyDeletion(a Actor, name string) (KeyInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	after := c.now().UTC().Add(DeletionGraceDays * 24 * time.Hour)
	detail := map[string]string{"delete_after": after.Format(time.RFC3339)}
	return c.changeKey(a, "key.schedule-deletion", name, detail, func(k *keyEntry) error {
		if c.isSystemKey(name) {
			return invalid("key %q is needed by the key node itself and cannot be deleted", name)
		}
		if k.State != StateDisabled {
			return invalid("key %q is %s; disable it before scheduling its deletion", name, k.State)
		}
		byVersion, unreadable, err := c.vaultUsage(name)
		if err != nil {
			return err
		}
		n := unreadable
		for _, m := range byVersion {
			n += m
		}
		if n > 0 {
			return fmt.Errorf("%w: %d vault value(s) are still encrypted with key %q", ErrInUse, n, name)
		}
		k.State = StatePendingDeletion
		k.DeleteAfter = &after
		return nil
	})
}

// CancelKeyDeletion takes a key off the deletion schedule. It comes back
// disabled.
func (c *Core) CancelKeyDeletion(a Actor, name string) (KeyInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.changeKey(a, "key.cancel-deletion", name, nil, func(k *keyEntry) error {
		if k.State != StatePendingDeletion {
			return invalid("key %q is %s, not scheduled for deletion", name, k.State)
		}
		k.State = StateDisabled
		k.DeleteAfter = nil
		return nil
	})
}

// RetireVersion destroys the secret part of an older version of a key.
// This cannot be undone. An AES version is retired only when the key node
// can see that no stored value is still encrypted with it; a signing
// version keeps its public part, so its signatures still verify.
func (c *Core) RetireVersion(a Actor, name string, version int) (KeyInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().UTC()
	detail := map[string]string{"version": strconv.Itoa(version)}
	return c.changeKey(a, "key.version.retire", name, detail, func(k *keyEntry) error {
		if k.State == StateDestroyed {
			return notActive(k)
		}
		v := k.version(version)
		if v == nil {
			return fmt.Errorf("%w: version %d of key %q", ErrNotFound, version, name)
		}
		if v == k.latest() {
			return invalid("version %d is the current version of %q; rotate the key first", version, name)
		}
		if name == NodeCAKey {
			// The latest version is not the one in use until it has a
			// certificate. See RetireNodeCA.
			return invalid("older versions of %q are retired when the certificate of the next one is installed", name)
		}
		if v.retired() {
			return invalid("version %d of %q is already retired", version, name)
		}
		if k.Type == TypeAES {
			if !c.holdsValuesOf(name) {
				return invalid("the key node does not hold the values encrypted with %q, so it cannot tell whether version %d is still needed", name, version)
			}
			n, err := c.secretsUsing(name, version)
			if err != nil {
				return err
			}
			if n > 0 {
				return fmt.Errorf("%w: %d vault value(s) are still encrypted with version %d of %q; re-wrap them first", ErrInUse, n, version, name)
			}
		}
		v.retire(now)
		return nil
	})
}

// PurgeDue destroys every key whose scheduled deletion time has passed,
// with all its versions, and returns how many keys it destroyed. This
// cannot be undone.
func (c *Core) PurgeDue(a Actor) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, err := c.ringLocked()
	if err != nil {
		return 0, err
	}
	now := c.now().UTC()
	var due []string
	for _, k := range r.Keys {
		if k.State == StatePendingDeletion && k.DeleteAfter != nil && !k.DeleteAfter.After(now) {
			due = append(due, k.Name)
		}
	}
	sort.Strings(due)
	done := 0
	for _, name := range due {
		_, err := c.changeKey(a, "key.destroy", name, nil, func(k *keyEntry) error {
			for _, v := range k.Versions {
				v.retire(now)
			}
			k.State = StateDestroyed
			k.DeleteAfter = nil
			return nil
		})
		if err != nil {
			return done, err
		}
		done++
	}
	return done, nil
}

// useKey returns an active key of the wanted type, for use with a context.
func (c *Core) useKey(name, typ string, ctx map[string]string) (*keyEntry, error) {
	k, err := c.findKey(name, typ, ctx)
	if err != nil {
		return nil, err
	}
	if k.State != StateActive {
		return nil, notActive(k)
	}
	return k, nil
}

// findKey returns a key of the wanted type, whatever its state.
func (c *Core) findKey(name, typ string, ctx map[string]string) (*keyEntry, error) {
	r, err := c.ringLocked()
	if err != nil {
		return nil, err
	}
	if err := validateContext(ctx); err != nil {
		return nil, err
	}
	k, err := lookup(r, name)
	if err != nil {
		return nil, err
	}
	if k.Type != typ {
		return nil, invalid("key %q is of type %s", name, k.Type)
	}
	return k, nil
}

func useDetail(version int, ctx map[string]string) map[string]string {
	d := map[string]string{}
	if version > 0 {
		d["version"] = strconv.Itoa(version)
	}
	for k, v := range ctx {
		d["ctx."+k] = v
	}
	return d
}

func (c *Core) encryptLocked(name string, plaintext []byte, ctx map[string]string) (string, int, error) {
	k, err := c.useKey(name, TypeAES, ctx)
	if err != nil {
		return "", 0, err
	}
	if len(plaintext) > MaxPlaintext {
		return "", 0, invalid("values to encrypt can be at most %d bytes", MaxPlaintext)
	}
	v := k.latest()
	e, err := sealEnvelope(v.Material, name, v.Version, plaintext, ctx)
	if err != nil {
		return "", 0, err
	}
	return e.String(), v.Version, nil
}

// usable returns the version an envelope or signature names, if it can
// still be used.
func usable(k *keyEntry, version int) (*keyVersion, error) {
	v := k.version(version)
	if v == nil {
		return nil, ErrDecrypt
	}
	if v.retired() {
		return nil, fmt.Errorf("%w: version %d of key %q was retired", ErrDecrypt, version, k.Name)
	}
	return v, nil
}

func (c *Core) decryptLocked(name, ciphertext string, ctx map[string]string) ([]byte, int, error) {
	k, err := c.useKey(name, TypeAES, ctx)
	if err != nil {
		return nil, 0, err
	}
	e, err := parseEnvelope(ciphertext)
	if err != nil {
		return nil, 0, err
	}
	v, err := usable(k, e.version)
	if err != nil {
		return nil, e.version, err
	}
	plaintext, err := e.open(v.Material, name, ctx)
	return plaintext, e.version, err
}

func (c *Core) rewrapLocked(name, ciphertext string, ctx map[string]string) (string, int, error) {
	k, err := c.useKey(name, TypeAES, ctx)
	if err != nil {
		return "", 0, err
	}
	e, err := parseEnvelope(ciphertext)
	if err != nil {
		return "", 0, err
	}
	old, err := usable(k, e.version)
	if err != nil {
		return "", 0, err
	}
	latest := k.latest()
	out, err := e.rewrap(old.Material, latest.Material, name, latest.Version, ctx)
	if err != nil {
		return "", 0, err
	}
	return out.String(), latest.Version, nil
}

// Encrypt encrypts plaintext with the latest version of a key. The same
// context must be given again to decrypt.
func (c *Core) Encrypt(a Actor, name string, plaintext []byte, ctx map[string]string) (string, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out, version, err := c.encryptLocked(name, plaintext, ctx)
	if err := c.finish(a, "key.encrypt", name, useDetail(version, ctx), err); err != nil {
		return "", err
	}
	return out, nil
}

// Decrypt decrypts what Encrypt returned, given the same key name and
// context.
func (c *Core) Decrypt(a Actor, name, ciphertext string, ctx map[string]string) ([]byte, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	plaintext, version, err := c.decryptLocked(name, ciphertext, ctx)
	if err := c.finish(a, "key.decrypt", name, useDetail(version, ctx), err); err != nil {
		wipe(plaintext)
		return nil, err
	}
	return plaintext, nil
}

// Rewrap moves a ciphertext to the latest version of its key without
// showing the plaintext to the caller.
func (c *Core) Rewrap(a Actor, name, ciphertext string, ctx map[string]string) (string, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out, version, err := c.rewrapLocked(name, ciphertext, ctx)
	if err := c.finish(a, "key.rewrap", name, useDetail(version, ctx), err); err != nil {
		return "", err
	}
	return out, nil
}

// Sign signs a message with the latest version of an Ed25519 key.
func (c *Core) Sign(a Actor, name string, message []byte) (string, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var out string
	version := 0
	k, err := c.useKey(name, TypeEd25519, nil)
	if err == nil {
		v := k.latest()
		version = v.Version
		priv := ed25519.NewKeyFromSeed(v.Material)
		buf := binary.BigEndian.AppendUint32(nil, uint32(version))
		buf = append(buf, ed25519.Sign(priv, message)...)
		wipe(priv)
		out = signaturePrefix + base64.RawURLEncoding.EncodeToString(buf)
	}
	if err := c.finish(a, "key.sign", name, useDetail(version, nil), err); err != nil {
		return "", err
	}
	return out, nil
}

// Verify reports whether a signature made by Sign fits the message. A key
// that is disabled or scheduled for deletion does not verify. A retired
// version and a destroyed key still do, because only the private parts
// are gone.
func (c *Core) Verify(name string, message []byte, signature string) (bool, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	k, err := c.findKey(name, TypeEd25519, nil)
	if err != nil {
		return false, err
	}
	if k.State != StateActive && k.State != StateDestroyed {
		return false, notActive(k)
	}
	rest, ok := strings.CutPrefix(signature, signaturePrefix)
	if !ok {
		return false, nil
	}
	buf, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil || len(buf) != 4+ed25519.SignatureSize {
		return false, nil
	}
	v := k.version(int(binary.BigEndian.Uint32(buf)))
	if v == nil || len(v.Public) != ed25519.PublicKeySize {
		return false, nil
	}
	return ed25519.Verify(v.Public, message, buf[4:]), nil
}

// PublicKeys returns the public key of every version of an Ed25519 key,
// for checking signatures without the key node (the audit log, above all).
func (c *Core) PublicKeys(name string) (map[int][]byte, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	k, err := c.findKey(name, TypeEd25519, nil)
	if err != nil {
		return nil, err
	}
	out := make(map[int][]byte, len(k.Versions))
	for _, v := range k.Versions {
		out[v.Version] = append([]byte(nil), v.Public...)
	}
	return out, nil
}

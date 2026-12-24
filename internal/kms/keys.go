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

// Deletion of a key version is scheduled, not immediate, so that a mistake
// can be undone. These bounds are assumed values.
const (
	MinDeletionDays     = 7
	MaxDeletionDays     = 90
	DefaultDeletionDays = 30
)

// KeyInfo describes a purpose key without its secret parts.
type KeyInfo struct {
	Name     string        `json:"name"`
	Type     string        `json:"type"`
	Created  time.Time     `json:"created"`
	Latest   int           `json:"latest"`
	Versions []VersionInfo `json:"versions"`
}

// VersionInfo describes one version of a purpose key.
type VersionInfo struct {
	Version     int        `json:"version"`
	Created     time.Time  `json:"created"`
	State       string     `json:"state"`
	DeleteAfter *time.Time `json:"delete_after,omitempty"`
	PublicKey   []byte     `json:"public_key,omitempty"` // Ed25519 keys only
}

func info(k *keyEntry) KeyInfo {
	out := KeyInfo{Name: k.Name, Type: k.Type, Created: k.Created, Latest: k.latest().Version}
	for _, v := range k.Versions {
		vi := VersionInfo{Version: v.Version, Created: v.Created, State: v.State, PublicKey: append([]byte(nil), v.Public...)}
		if v.DeleteAfter != nil {
			t := *v.DeleteAfter
			vi.DeleteAfter = &t
		}
		out.Versions = append(out.Versions, vi)
	}
	return out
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
		out = append(out, info(k))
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
	return info(k), nil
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
		return r.add(name, typ, now)
	})
	if err != nil {
		return KeyInfo{}, err
	}
	return info(c.ring.Keys[name]), nil
}

// RotateKey adds a new version to a key. New encryptions and signatures use
// it; older versions keep decrypting and verifying.
func (c *Core) RotateKey(a Actor, name string) (KeyInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().UTC()
	detail := map[string]string{}
	err := c.mutateRing(a, "key.rotate", name, detail, func(r *keyring) error {
		k, err := lookup(r, name)
		if err != nil {
			return err
		}
		v, err := newKeyVersion(k.Type, len(k.Versions)+1, now)
		if err != nil {
			return err
		}
		k.Versions = append(k.Versions, v)
		detail["version"] = strconv.Itoa(v.Version)
		return nil
	})
	if err != nil {
		return KeyInfo{}, err
	}
	return info(c.ring.Keys[name]), nil
}

// changeVersion runs one state change on an older version of a key. The
// latest version cannot be changed: rotate first.
func (c *Core) changeVersion(a Actor, action, name string, version int, detail map[string]string, fn func(*keyVersion) error) (KeyInfo, error) {
	if detail == nil {
		detail = map[string]string{}
	}
	detail["version"] = strconv.Itoa(version)
	err := c.mutateRing(a, action, name, detail, func(r *keyring) error {
		k, err := lookup(r, name)
		if err != nil {
			return err
		}
		v := k.version(version)
		if v == nil {
			return fmt.Errorf("%w: version %d of key %q", ErrNotFound, version, name)
		}
		if v == k.latest() {
			return invalid("version %d is the latest version of %q; rotate the key first", version, name)
		}
		return fn(v)
	})
	if err != nil {
		return KeyInfo{}, err
	}
	return info(c.ring.Keys[name]), nil
}

// DisableVersion stops a version from decrypting or verifying until it is
// enabled again.
func (c *Core) DisableVersion(a Actor, name string, version int) (KeyInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.changeVersion(a, "key.version.disable", name, version, nil, func(v *keyVersion) error {
		if v.State != StateActive {
			return invalid("version %d is %s", v.Version, v.State)
		}
		v.State = StateDisabled
		return nil
	})
}

// EnableVersion makes a disabled version usable again.
func (c *Core) EnableVersion(a Actor, name string, version int) (KeyInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.changeVersion(a, "key.version.enable", name, version, nil, func(v *keyVersion) error {
		if v.State != StateDisabled {
			return invalid("version %d is %s", v.Version, v.State)
		}
		v.State = StateActive
		return nil
	})
}

// ScheduleDeletion marks a version to be destroyed after the given number
// of days (0 means DefaultDeletionDays). Until then it is unusable but can
// be recovered with CancelDeletion. A version that vault secrets are still
// wrapped with is refused: re-wrap them first.
func (c *Core) ScheduleDeletion(a Actor, name string, version, days int) (KeyInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if days == 0 {
		days = DefaultDeletionDays
	}
	if days < MinDeletionDays || days > MaxDeletionDays {
		return KeyInfo{}, invalid("deletion can be scheduled %d to %d days ahead", MinDeletionDays, MaxDeletionDays)
	}
	after := c.now().UTC().Add(time.Duration(days) * 24 * time.Hour)
	detail := map[string]string{"delete_after": after.Format(time.RFC3339)}
	return c.changeVersion(a, "key.version.schedule-deletion", name, version, detail, func(v *keyVersion) error {
		if v.State != StateActive && v.State != StateDisabled {
			return invalid("version %d is %s", v.Version, v.State)
		}
		n, err := c.secretsUsing(name, version)
		if err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("%w: %d vault secret(s) are wrapped with version %d of %q; re-wrap them first", ErrInUse, n, version, name)
		}
		v.State = StatePendingDeletion
		v.DeleteAfter = &after
		return nil
	})
}

// CancelDeletion takes a version off the deletion schedule. It comes back
// disabled.
func (c *Core) CancelDeletion(a Actor, name string, version int) (KeyInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.changeVersion(a, "key.version.cancel-deletion", name, version, nil, func(v *keyVersion) error {
		if v.State != StatePendingDeletion {
			return invalid("version %d is %s", v.Version, v.State)
		}
		v.State = StateDisabled
		v.DeleteAfter = nil
		return nil
	})
}

// PurgeDue destroys the secret part of every version whose scheduled
// deletion time has passed, and returns how many it destroyed. This cannot
// be undone.
func (c *Core) PurgeDue(a Actor) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, err := c.ringLocked()
	if err != nil {
		return 0, err
	}
	now := c.now().UTC()
	type due struct {
		name    string
		version int
	}
	var list []due
	for _, k := range r.Keys {
		for _, v := range k.Versions {
			if v.State == StatePendingDeletion && v.DeleteAfter != nil && !v.DeleteAfter.After(now) {
				list = append(list, due{k.Name, v.Version})
			}
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].name != list[j].name {
			return list[i].name < list[j].name
		}
		return list[i].version < list[j].version
	})
	done := 0
	for _, d := range list {
		_, err := c.changeVersion(a, "key.version.destroy", d.name, d.version, nil, func(v *keyVersion) error {
			wipe(v.Material)
			v.Material = nil
			v.State = StateDestroyed
			v.DeleteAfter = nil
			return nil
		})
		if err != nil {
			return done, err
		}
		done++
	}
	return done, nil
}

// useKey returns a key of the wanted type, for use with a context.
func (c *Core) useKey(name, typ string, ctx map[string]string) (*keyEntry, error) {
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
	if v.State != StateActive {
		return nil, fmt.Errorf("%w: version %d of key %q is %s", ErrDecrypt, version, k.Name, v.State)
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

// Verify reports whether a signature made by Sign fits the message. A
// disabled or pending-deletion version does not verify; a destroyed one
// still does, because only its private part is gone.
func (c *Core) Verify(name string, message []byte, signature string) (bool, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	k, err := c.useKey(name, TypeEd25519, nil)
	if err != nil {
		return false, err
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
	if v.State != StateActive && v.State != StateDestroyed {
		return false, nil
	}
	return ed25519.Verify(v.Public, message, buf[4:]), nil
}

// PublicKeys returns the public key of every version of an Ed25519 key,
// for checking signatures without the key node (the audit log, above all).
func (c *Core) PublicKeys(name string) (map[int][]byte, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	k, err := c.useKey(name, TypeEd25519, nil)
	if err != nil {
		return nil, err
	}
	out := make(map[int][]byte, len(k.Versions))
	for _, v := range k.Versions {
		out[v.Version] = append([]byte(nil), v.Public...)
	}
	return out, nil
}

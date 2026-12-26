package kms

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"time"

	"github.com/noainred/thedvc_kms/internal/storage"
)

// The vault holds the passwords and SSH keys of device accounts. Each
// secret is encrypted with the vault key of its region and bound to its
// region, device and account, so a stored ciphertext is useless if it is
// copied onto another device's or account's entry.

// Kinds of vault secrets.
const (
	KindPassword = "password"
	KindSSHKey   = "ssh-key"
)

// KeepSecretVersions is how many versions of a secret are kept. Older
// ones are dropped when a new one is stored. The previous versions are
// there for the case where a password change on the device fails halfway.
// An assumed value.
const KeepSecretVersions = 5

var secretNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

type secretRecord struct {
	Device   string          `json:"device"`
	Account  string          `json:"account"`
	Region   string          `json:"region"`
	Kind     string          `json:"kind"`
	Created  time.Time       `json:"created"`
	Versions []secretVersion `json:"versions"` // oldest first
}

type secretVersion struct {
	Version int       `json:"version"`
	Created time.Time `json:"created"`
	By      string    `json:"by"`
	Cipher  string    `json:"cipher"`
}

// SecretInfo describes a vault secret without its value.
type SecretInfo struct {
	Device   string    `json:"device"`
	Account  string    `json:"account"`
	Region   string    `json:"region"`
	Kind     string    `json:"kind"`
	Version  int       `json:"version"`  // latest version
	Versions []int     `json:"versions"` // versions that can still be read
	Created  time.Time `json:"created"`
	Updated  time.Time `json:"updated"`
}

func (r *secretRecord) info() SecretInfo {
	last := r.Versions[len(r.Versions)-1]
	out := SecretInfo{
		Device: r.Device, Account: r.Account, Region: r.Region, Kind: r.Kind,
		Version: last.Version, Created: r.Created, Updated: last.Created,
	}
	for _, v := range r.Versions {
		out.Versions = append(out.Versions, v.Version)
	}
	return out
}

func secretID(device, account string) string { return device + "/" + account }

func secretContext(region, device, account string) map[string]string {
	return map[string]string{"region": region, "device": device, "account": account}
}

func checkSecretName(device, account string) error {
	if !secretNameRE.MatchString(device) || !secretNameRE.MatchString(account) {
		return invalid("device and account names are 1 to 128 letters, digits, dots, underscores or hyphens")
	}
	return nil
}

func loadSecret(tx *storage.Tx, device, account string) (*secretRecord, error) {
	raw := tx.Get(storage.BucketVault, secretID(device, account))
	if raw == nil {
		return nil, fmt.Errorf("%w: secret %s", ErrNotFound, secretID(device, account))
	}
	var rec secretRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("kms: stored secret %s is unreadable: %w", secretID(device, account), err)
	}
	if len(rec.Versions) == 0 {
		return nil, fmt.Errorf("kms: stored secret %s has no versions", secretID(device, account))
	}
	return &rec, nil
}

// PutSecret stores a new version of a device account's secret.
func (c *Core) PutSecret(a Actor, device, account, kind string, value []byte) (SecretInfo, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	target := secretID(device, account)
	fail := func(err error) (SecretInfo, error) {
		return SecretInfo{}, c.finish(a, "vault.put", target, nil, err)
	}
	if _, err := c.ringLocked(); err != nil {
		return SecretInfo{}, err
	}
	if err := checkSecretName(device, account); err != nil {
		return fail(err)
	}
	if kind != KindPassword && kind != KindSSHKey {
		return fail(invalid("kind must be %q or %q", KindPassword, KindSSHKey))
	}
	if len(value) == 0 {
		return fail(invalid("the secret is empty"))
	}
	cipher, _, err := c.encryptLocked(VaultKey(c.region), value, secretContext(c.region, device, account))
	if err != nil {
		return fail(err)
	}
	now := c.now().UTC()
	var out SecretInfo
	recorded := false
	err = c.store.Update(func(tx *storage.Tx) error {
		rec, err := loadSecret(tx, device, account)
		switch {
		case err == nil:
			if rec.Region != c.region {
				return invalid("secret %s belongs to region %q", target, rec.Region)
			}
		case isNotFound(err):
			rec = &secretRecord{Device: device, Account: account, Region: c.region, Created: now}
		default:
			return err
		}
		next := 1
		if n := len(rec.Versions); n > 0 {
			next = rec.Versions[n-1].Version + 1
		}
		rec.Kind = kind
		rec.Versions = append(rec.Versions, secretVersion{Version: next, Created: now, By: a.Name, Cipher: cipher})
		if n := len(rec.Versions); n > KeepSecretVersions {
			rec.Versions = rec.Versions[n-KeepSecretVersions:]
			if err := tx.Scrub(); err != nil {
				return err
			}
		}
		raw, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		if err := tx.Put(storage.BucketVault, target, raw); err != nil {
			return err
		}
		out = rec.info()
		if err := c.record(a, "vault.put", target, map[string]string{"version": strconv.Itoa(next), "kind": kind}); err != nil {
			return err
		}
		recorded = true
		return nil
	})
	if err != nil {
		if recorded {
			c.finish(a, storage.Undone("vault.put", err), target, nil, err)
			return SecretInfo{}, err
		}
		return fail(err)
	}
	return out, nil
}

// GetSecret returns the value of a secret: the latest version, or the one
// asked for if version is not 0. The reason is written to the audit log;
// a gate node gives the session it needs the secret for.
func (c *Core) GetSecret(a Actor, device, account string, version int, reason string) ([]byte, SecretInfo, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	target := secretID(device, account)
	detail := map[string]string{}
	if reason != "" {
		detail["reason"] = clip(reason)
	}
	fail := func(err error) ([]byte, SecretInfo, error) {
		return nil, SecretInfo{}, c.finish(a, "vault.get", target, detail, err)
	}
	if _, err := c.ringLocked(); err != nil {
		return nil, SecretInfo{}, err
	}
	if err := checkSecretName(device, account); err != nil {
		return fail(err)
	}
	var rec *secretRecord
	err := c.store.View(func(tx *storage.Tx) error {
		var err error
		rec, err = loadSecret(tx, device, account)
		return err
	})
	if err != nil {
		return fail(err)
	}
	sv := rec.Versions[len(rec.Versions)-1]
	if version != 0 {
		found := false
		for _, v := range rec.Versions {
			if v.Version == version {
				sv, found = v, true
			}
		}
		if !found {
			return fail(fmt.Errorf("%w: version %d of secret %s", ErrNotFound, version, target))
		}
	}
	detail["version"] = strconv.Itoa(sv.Version)
	value, _, err := c.decryptLocked(VaultKey(rec.Region), sv.Cipher, secretContext(rec.Region, rec.Device, rec.Account))
	if err != nil {
		return fail(err)
	}
	if err := c.finish(a, "vault.get", target, detail, nil); err != nil {
		wipe(value)
		return nil, SecretInfo{}, err
	}
	return value, rec.info(), nil
}

// ListSecrets describes every secret in the vault, without values.
func (c *Core) ListSecrets() ([]SecretInfo, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.seal == nil {
		return nil, ErrNotInitialized
	}
	out := []SecretInfo{}
	err := c.store.View(func(tx *storage.Tx) error {
		return tx.ForEach(storage.BucketVault, func(_ string, raw []byte) error {
			var rec secretRecord
			if err := json.Unmarshal(raw, &rec); err != nil || len(rec.Versions) == 0 {
				return fmt.Errorf("kms: a stored secret is unreadable")
			}
			out = append(out, rec.info())
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		return secretID(out[i].Device, out[i].Account) < secretID(out[j].Device, out[j].Account)
	})
	return out, nil
}

// DeleteSecret removes a secret and all its versions.
func (c *Core) DeleteSecret(a Actor, device, account string) error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	target := secretID(device, account)
	if _, err := c.ringLocked(); err != nil {
		return err
	}
	if err := checkSecretName(device, account); err != nil {
		return c.finish(a, "vault.delete", target, nil, err)
	}
	recorded := false
	err := c.store.Update(func(tx *storage.Tx) error {
		if _, err := loadSecret(tx, device, account); err != nil {
			return err
		}
		if err := tx.Delete(storage.BucketVault, target); err != nil {
			return err
		}
		if err := c.record(a, "vault.delete", target, nil); err != nil {
			return err
		}
		recorded = true
		return nil
	})
	if err != nil {
		if recorded {
			c.finish(a, storage.Undone("vault.delete", err), target, nil, err)
			return err
		}
		return c.finish(a, "vault.delete", target, nil, err)
	}
	return nil
}

// RewrapResult counts what RewrapSecrets did.
type RewrapResult struct {
	Rewrapped int `json:"rewrapped"` // secret versions moved to the latest key version
	Current   int `json:"current"`   // already on the latest key version
	Failed    int `json:"failed"`    // could not be read, for example because their key version is disabled
}

// RewrapSecrets moves every stored secret version to the latest version of
// its vault key. Run it after rotating a vault key and before scheduling
// the old version for deletion.
func (c *Core) RewrapSecrets(a Actor) (RewrapResult, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var res RewrapResult
	r, err := c.ringLocked()
	if err != nil {
		return res, err
	}
	recorded := false
	err = c.store.Update(func(tx *storage.Tx) error {
		res = RewrapResult{}
		changed := map[string][]byte{}
		err := tx.ForEach(storage.BucketVault, func(id string, raw []byte) error {
			var rec secretRecord
			if err := json.Unmarshal(raw, &rec); err != nil {
				return fmt.Errorf("kms: stored secret %s is unreadable", id)
			}
			k, ok := r.Keys[VaultKey(rec.Region)]
			if !ok {
				res.Failed += len(rec.Versions)
				return nil
			}
			dirty := false
			for i := range rec.Versions {
				e, err := parseEnvelope(rec.Versions[i].Cipher)
				if err != nil {
					res.Failed++
					continue
				}
				if e.version == k.latest().Version {
					res.Current++
					continue
				}
				out, _, err := c.rewrapLocked(k.Name, rec.Versions[i].Cipher, secretContext(rec.Region, rec.Device, rec.Account))
				if err != nil {
					res.Failed++
					continue
				}
				rec.Versions[i].Cipher = out
				res.Rewrapped++
				dirty = true
			}
			if dirty {
				raw, err := json.Marshal(&rec)
				if err != nil {
					return err
				}
				changed[id] = raw
			}
			return nil
		})
		if err != nil {
			return err
		}
		for id, raw := range changed {
			if err := tx.Put(storage.BucketVault, id, raw); err != nil {
				return err
			}
		}
		if err := c.record(a, "vault.rewrap", "", map[string]string{
			"rewrapped": strconv.Itoa(res.Rewrapped), "current": strconv.Itoa(res.Current), "failed": strconv.Itoa(res.Failed),
		}); err != nil {
			return err
		}
		recorded = true
		return nil
	})
	if err != nil {
		if recorded {
			c.finish(a, storage.Undone("vault.rewrap", err), "", nil, err)
		}
		return RewrapResult{}, err
	}
	return res, nil
}

// vaultUsage counts the stored secret versions encrypted with each version
// of a purpose key. What cannot be read is returned apart, so that callers
// can count it as in use: better to refuse a deletion than to strand a
// secret.
func (c *Core) vaultUsage(keyName string) (byVersion map[int]int, unreadable int, err error) {
	byVersion = map[int]int{}
	err = c.store.View(func(tx *storage.Tx) error {
		return tx.ForEach(storage.BucketVault, func(id string, raw []byte) error {
			var rec secretRecord
			if err := json.Unmarshal(raw, &rec); err != nil {
				return fmt.Errorf("kms: stored secret %s is unreadable", id)
			}
			if VaultKey(rec.Region) != keyName {
				return nil
			}
			for _, v := range rec.Versions {
				e, err := parseEnvelope(v.Cipher)
				if err != nil {
					unreadable++
					continue
				}
				byVersion[e.version]++
			}
			return nil
		})
	})
	return byVersion, unreadable, err
}

// secretsUsing counts the stored secret versions encrypted with one
// version of a purpose key, counting what cannot be read as in use.
func (c *Core) secretsUsing(keyName string, version int) (int, error) {
	byVersion, unreadable, err := c.vaultUsage(keyName)
	if err != nil {
		return 0, err
	}
	return byVersion[version] + unreadable, nil
}

package kms

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/shamir"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// A key node can be one of several with the same store (package cluster).
// The one that leads works. The others keep what they need to take over in
// memory: the keyring, if they are unsealed, each with its own key shares.
// When the leader changed it, they read it again.

// Follow says that another key node leads from now on. This one makes no
// keys by itself, and new key shares that were on their way here are void.
func (c *Core) Follow() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.follows = true
	c.dropHandover()
}

// Lead says that this key node leads from now on. Everything the leader
// before it did has to be in the store.
func (c *Core) Lead() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.refresh(); err != nil {
		return err
	}
	c.follows = false
	if c.root == nil {
		return nil
	}
	return c.missingKeys()
}

// Refresh reads again what is kept of the store in memory.
func (c *Core) Refresh() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.refresh()
}

func (c *Core) refresh() error {
	var sealed *sealConfig
	var blob []byte
	err := c.store.View(func(tx *storage.Tx) error {
		if raw := tx.Get(storage.BucketSys, storeKeySeal); raw != nil {
			sealed = &sealConfig{}
			if err := json.Unmarshal(raw, sealed); err != nil {
				return fmt.Errorf("kms: stored seal configuration is unreadable: %w", err)
			}
		}
		blob = bytes.Clone(tx.Get(storage.BucketSys, storeKeyKeyring))
		return nil
	})
	if err != nil {
		// What is in memory may be anything by now.
		if c.root != nil {
			err = errors.Join(err, c.sealBecause("the store could not be read"))
		}
		return err
	}
	if c.seal == nil || sealed == nil || !c.seal.Since.Equal(sealed.Since) {
		c.clearPending() // key shares of another root key
	}
	c.seal = sealed
	if c.root == nil {
		return nil
	}
	ring, err := openKeyring(c.root, blob)
	if err != nil || sealed == nil {
		return c.sealBecause("the root key was changed at another key node; it takes the new key shares to open this one")
	}
	c.ring.wipe()
	c.ring = ring
	c.installSigner()
	return nil
}

// Holds checks that the shares open what is in the store, and returns
// their numbers. Nothing changes, nothing is given back, and nothing is
// recorded: it is for the moment in which no key node of a cluster leads
// and none can record. Whoever calls it records what comes of it.
func (c *Core) Holds(shares [][]byte) (numbers string, err error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.seal == nil {
		return "", ErrNotInitialized
	}
	var list []string
	seen := map[byte]bool{}
	for i, s := range shares {
		if !c.seal.isShare(s) {
			return "", invalid("number %d of what was entered is %s", i+1, notAShare)
		}
		if seen[s[0]] {
			return "", invalid("the same key share was given twice")
		}
		seen[s[0]] = true
		list = append(list, strconv.Itoa(int(s[0])))
	}
	if len(shares) < c.seal.Threshold {
		return "", invalid("%d key shares are needed", c.seal.Threshold)
	}
	root, err := shamir.Combine(shares)
	if err != nil {
		return "", ErrUnsealFailed
	}
	defer wipe(root)
	var blob []byte
	if err := c.store.View(func(tx *storage.Tx) error {
		blob = bytes.Clone(tx.Get(storage.BucketSys, storeKeyKeyring))
		return nil
	}); err != nil {
		return "", err
	}
	ring, err := openKeyring(root, blob)
	if err != nil {
		return "", ErrUnsealFailed
	}
	ring.wipe()
	return strings.Join(list, ","), nil
}

// sealBecause seals the key node. The keys are gone before the record is
// made, which can take a while.
func (c *Core) sealBecause(why string) error {
	c.sealLocked()
	c.logf("the key node sealed itself: %s", why)
	if _, err := c.log.Append(audit.Event{Actor: System.Name, Action: "sys.seal", Outcome: audit.OutcomeOK, Detail: map[string]string{"reason": why}}); err != nil {
		return fmt.Errorf("%w: %v", ErrAudit, err)
	}
	return nil
}

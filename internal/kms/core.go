// Package kms is the core of the key node: the root key and its shares,
// the purpose keys, envelope encryption, signing, and the vault of device
// account secrets.
//
// Key hierarchy:
//
//	key shares (any Threshold of Shares)  ->  root key, in memory only
//	root key      ->  encrypts the keyring (all purpose keys) on disk
//	purpose key   ->  wraps one data key per value
//	data key      ->  encrypts the value
//
// The node starts sealed: it holds the encrypted keyring but not the root
// key, and can do nothing with keys until enough shares are entered.
//
// Every operation that uses or changes a key writes to the audit log. If
// the log cannot be written, the operation fails: a state change is undone
// and a decrypted value is not returned.
package kms

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/shamir"
	"github.com/noainred/thedvc_kms/internal/storage"
)

var (
	ErrNotInitialized     = errors.New("kms: not initialized")
	ErrAlreadyInitialized = errors.New("kms: already initialized")
	ErrSealed             = errors.New("kms: sealed")
	ErrUnsealFailed       = errors.New("kms: the shares do not rebuild the root key")
	ErrNotFound           = errors.New("kms: not found")
	ErrExists             = errors.New("kms: already exists")
	ErrInvalid            = errors.New("kms: invalid request")
	ErrDecrypt            = errors.New("kms: decryption failed")
	ErrInUse              = errors.New("kms: still in use")
	ErrKeyState           = errors.New("kms: key is not active")
	ErrAudit              = errors.New("kms: audit log unavailable")
	// ErrSealUnrecorded reports a key node that was sealed without a record.
	ErrSealUnrecorded = errors.New("kms: the key node is sealed, but that is not on record yet")
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

func isNotFound(err error) bool { return errors.Is(err, ErrNotFound) }

// Names of the purpose keys made at initialization.
const (
	AuditKey       = "audit-sign"  // signs the audit log
	OTPSeedKey     = "otp-seed"    // encrypts what proves who a user is: OTP seeds, password hashes
	MailCredKey    = "mail-cred"   // encrypts the key node's own login at the mail server
	NodeCAKey      = "node-ca"     // signs the certificates of the nodes
	RecoveryKey    = "recovery"    // encrypts the key node's own login at the recovery server
	vaultKeyPrefix = "vault-cred-" // + region: encrypts device account secrets
)

// Internal reports whether only the key node itself uses the key. No
// caller of the key API encrypts, decrypts or signs with such a key,
// whatever its client entry says.
func Internal(name string) bool {
	return name == OTPSeedKey || name == MailCredKey || name == NodeCAKey || name == RecoveryKey
}

// systemKeys are the keys the key node needs, in the order they are made.
func (c *Core) systemKeys() []struct{ name, typ string } {
	return []struct{ name, typ string }{
		{AuditKey, TypeEd25519},
		{VaultKey(c.region), TypeAES},
		{OTPSeedKey, TypeAES},
		{MailCredKey, TypeAES},
		{NodeCAKey, TypeP256},
		{RecoveryKey, TypeAES},
	}
}

const (
	storeKeySeal    = "seal"
	storeKeyKeyring = "keyring"
)

var regionRE = regexp.MustCompile(`^[a-z0-9]{1,16}$`)

// Actor is who asked for an operation, for the audit log.
type Actor struct {
	Name   string // client certificate name, or "local-admin", or "system"
	Source string // network address, when there is one
	// From is the address of the person the request is made for, as the
	// node that passes it on saw it. Empty when there is no such person.
	From string
}

// System is the actor for what the key node does on its own.
var System = Actor{Name: "system"}

// Config is what New needs.
type Config struct {
	Store  *storage.Store
	Audit  *audit.Log
	Region string           // this key node's region, such as "kr"
	Now    func() time.Time // nil means time.Now
	Logf   func(format string, args ...any)
}

// Core is the key node's core. Its methods are safe for concurrent use.
type Core struct {
	mu     sync.RWMutex
	store  *storage.Store
	log    *audit.Log
	region string
	now    func() time.Time
	logf   func(string, ...any)

	seal    *sealConfig        // nil until initialized
	root    []byte             // nil while sealed
	ring    *keyring           // nil while sealed
	signKey ed25519.PrivateKey // audit signing key in use, nil while sealed
	pending map[byte][]byte    // shares entered so far, by x coordinate

	handover *handover // new key shares on their way to their holders
	follows  bool      // another key node leads
}

type sealConfig struct {
	Format    int       `json:"format"`
	Shares    int       `json:"shares"`
	Threshold int       `json:"threshold"`
	Created   time.Time `json:"created"`

	// Since is when the root key came into use, if it is not the first.
	Since   time.Time   `json:"since,omitzero"`
	Checks  []string    `json:"checks,omitempty"`  // of the shares, see shareCheck
	Holders []string    `json:"holders,omitempty"` // who keeps them
	Past    []RootEvent `json:"past,omitempty"`
}

// New opens the core on a store. It is sealed until Unseal succeeds.
func New(cfg Config) (*Core, error) {
	if cfg.Store == nil || cfg.Audit == nil {
		return nil, errors.New("kms: a store and an audit log are required")
	}
	if !regionRE.MatchString(cfg.Region) {
		return nil, invalid("region must be 1 to 16 lower-case letters or digits")
	}
	c := &Core{store: cfg.Store, log: cfg.Audit, region: cfg.Region, now: cfg.Now, pending: map[byte][]byte{}}
	if c.now == nil {
		c.now = time.Now
	}
	if c.logf = cfg.Logf; c.logf == nil {
		c.logf = func(string, ...any) {}
	}
	err := c.store.View(func(tx *storage.Tx) error {
		raw := tx.Get(storage.BucketSys, storeKeySeal)
		if raw == nil {
			return nil
		}
		var sc sealConfig
		if err := json.Unmarshal(raw, &sc); err != nil {
			return fmt.Errorf("kms: stored seal configuration is unreadable: %w", err)
		}
		c.seal = &sc
		return nil
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

// Region returns the key node's region.
func (c *Core) Region() string { return c.region }

// VaultKey returns the name of the purpose key that encrypts the vault of
// a region.
func VaultKey(region string) string { return vaultKeyPrefix + region }

// isSystemKey reports whether the key node itself needs the key: the keys
// made at initialization. They can be rotated and disabled, never deleted.
func (c *Core) isSystemKey(name string) bool {
	for _, k := range c.systemKeys() {
		if k.name == name {
			return true
		}
	}
	return false
}

// holdsValuesOf reports whether the values encrypted with a key are stored
// in the key node, so that it can count them. That is the vault key; what
// callers encrypt with other keys they keep themselves.
func (c *Core) holdsValuesOf(name string) bool { return name == VaultKey(c.region) }

// Status describes the seal state.
type Status struct {
	Initialized bool   `json:"initialized"`
	Sealed      bool   `json:"sealed"`
	Shares      int    `json:"shares"`
	Threshold   int    `json:"threshold"`
	Progress    int    `json:"progress"` // shares entered toward unsealing
	Region      string `json:"region"`
}

// Status returns the seal state.
func (c *Core) Status() Status {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.statusLocked()
}

func (c *Core) statusLocked() Status {
	s := Status{Sealed: c.root == nil, Region: c.region}
	if c.seal != nil {
		s.Initialized = true
		s.Shares, s.Threshold = c.seal.Shares, c.seal.Threshold
		s.Progress = len(c.pending)
	}
	return s
}

// Init creates the root key and the first purpose keys and returns all the
// key shares at once. They are not stored and cannot be shown again. The
// node stays sealed afterwards.
//
// Whoever gets the answer has seen every share. It is for a key node made
// by a program, in a test. People use BeginInit, which shows each share to
// its holder.
func (c *Core) Init(a Actor, shares, threshold int) ([][]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seal != nil {
		return nil, c.finish(a, "sys.init", "", nil, ErrAlreadyInitialized)
	}
	now := c.now().UTC()
	sc := sealConfig{Format: 1, Shares: shares, Threshold: threshold, Created: now, Since: now}
	root, parts, err := newRoot(&sc)
	if err != nil {
		return nil, err
	}
	defer wipe(root)
	ring, err := c.firstRing(now)
	if err != nil {
		return nil, err
	}
	defer ring.wipe()
	err = c.storeRoot(a, "sys.init", map[string]string{"shares": strconv.Itoa(shares), "threshold": strconv.Itoa(threshold)}, root, ring, &sc)
	if err != nil {
		for _, p := range parts {
			wipe(p)
		}
		return nil, err
	}
	c.seal = &sc
	c.dropHandover()
	return parts, nil
}

const notAShare = "not a key share of this key node; it was mistyped, or it is from before the root key was changed"

// Unseal takes one key share. When enough shares have been entered it
// rebuilds the root key and opens the keyring. If the shares do not fit,
// it forgets all of them and returns ErrUnsealFailed.
func (c *Core) Unseal(a Actor, share []byte) (Status, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seal == nil {
		return c.statusLocked(), ErrNotInitialized
	}
	if c.root != nil {
		return c.statusLocked(), nil
	}
	if !c.seal.isShare(share) {
		// Those entered before it stay: whoever mistypes does not send the
		// others back to the start.
		err := c.finish(a, "sys.unseal.share", "", nil, invalid(notAShare))
		return c.statusLocked(), err
	}
	if old, ok := c.pending[share[0]]; ok {
		wipe(old)
	}
	c.pending[share[0]] = append([]byte{}, share...)
	if len(c.pending) < c.seal.Threshold {
		err := c.finish(a, "sys.unseal.share", "", map[string]string{
			"progress": fmt.Sprintf("%d/%d", len(c.pending), c.seal.Threshold),
		}, nil)
		if err != nil {
			// A share that is not on record does not count.
			wipe(c.pending[share[0]])
			delete(c.pending, share[0])
		}
		return c.statusLocked(), err
	}

	parts := make([][]byte, 0, len(c.pending))
	for _, p := range c.pending {
		parts = append(parts, p)
	}
	root, err := shamir.Combine(parts)
	c.clearPending()
	if err != nil {
		return c.statusLocked(), c.finish(a, "sys.unseal", "", nil, ErrUnsealFailed)
	}
	var blob []byte
	err = c.store.View(func(tx *storage.Tx) error {
		blob = tx.Get(storage.BucketSys, storeKeyKeyring)
		return nil
	})
	if err != nil || blob == nil {
		wipe(root)
		return c.statusLocked(), fmt.Errorf("kms: the stored keyring is missing: %v", err)
	}
	ring, err := openKeyring(root, blob)
	if err != nil {
		wipe(root)
		return c.statusLocked(), c.finish(a, "sys.unseal", "", nil, ErrUnsealFailed)
	}
	c.root, c.ring = root, ring
	c.installSigner()
	if err := c.finish(a, "sys.unseal", "", nil, nil); err != nil {
		// No audit record, no unsealed key node.
		c.sealLocked()
		return c.statusLocked(), err
	}
	return c.statusLocked(), c.missingKeys()
}

// missingKeys makes the keys this version needs and the one that
// initialized the key node did not. They are recorded; without them the
// key node does not stay unsealed. One that follows another has nothing to
// make: the leader does. The caller holds the write lock.
func (c *Core) missingKeys() error {
	if c.follows {
		return nil
	}
	for _, k := range c.systemKeys() {
		if _, ok := c.ring.Keys[k.name]; ok {
			continue
		}
		err := c.mutateRing(System, "key.create", k.name, map[string]string{"type": k.typ, "reason": "a key this version needs was missing"},
			func(r *keyring) error { return r.add(k.name, k.typ, c.now().UTC()) })
		if err != nil {
			c.sealLocked()
			return err
		}
	}
	return nil
}

// ResetUnseal forgets the shares entered so far.
func (c *Core) ResetUnseal(a Actor) (Status, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seal == nil {
		return c.statusLocked(), ErrNotInitialized
	}
	if len(c.pending) == 0 {
		return c.statusLocked(), nil
	}
	c.clearPending()
	return c.statusLocked(), c.finish(a, "sys.unseal.reset", "", nil, nil)
}

// Quorum checks that enough holders of key shares stand behind one act:
// the shares must rebuild the root key this key node runs with. It
// changes nothing and gives nothing back, and what the act is, purpose,
// is in the record together with the numbers of the shares.
//
// It gives nobody a new power. Whoever has that many shares can open the
// stored keyring already.
func (c *Core) Quorum(a Actor, purpose string, shares [][]byte) error {
	const action = "sys.quorum"
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.seal == nil {
		return ErrNotInitialized
	}
	if c.root == nil {
		return ErrSealed
	}
	var numbers []string
	seen := map[byte]bool{}
	for i, s := range shares {
		if !c.seal.isShare(s) {
			return c.finish(a, action, purpose, nil, invalid("number %d of what was entered is %s", i+1, notAShare))
		}
		if seen[s[0]] {
			return c.finish(a, action, purpose, nil, invalid("the same key share was given twice"))
		}
		seen[s[0]] = true
		numbers = append(numbers, strconv.Itoa(int(s[0])))
	}
	detail := map[string]string{"shares": strings.Join(numbers, ",")}
	if len(shares) < c.seal.Threshold {
		return c.finish(a, action, purpose, detail, invalid("%d key shares are needed", c.seal.Threshold))
	}
	root, err := shamir.Combine(shares)
	if err != nil {
		return c.finish(a, action, purpose, detail, ErrUnsealFailed)
	}
	defer wipe(root)
	if subtle.ConstantTimeCompare(root, c.root) != 1 {
		return c.finish(a, action, purpose, detail, ErrUnsealFailed)
	}
	return c.finish(a, action, purpose, detail, nil)
}

// Seal drops the root key and every purpose key from memory. That comes
// first and always happens: it is the one thing that is not left undone for
// want of a record. If there is none, the error is ErrSealUnrecorded.
func (c *Core) Seal(a Actor) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seal == nil {
		return ErrNotInitialized
	}
	if c.root == nil {
		return nil
	}
	return c.sealAnd(audit.Event{Actor: a.Name, Source: a.Source, Action: "sys.seal", Outcome: audit.OutcomeOK})
}

// sealAnd seals the key node and then records it, which can take a while.
// Only the key the audit log is signed with stays until then.
func (c *Core) sealAnd(ev audit.Event) error {
	c.dropKeys()
	ev.Happened = true
	_, err := c.log.Append(ev)
	c.dropSigner()
	if err == nil {
		return nil
	}
	if c.log.Later(ev) {
		return fmt.Errorf("%w; it will be as soon as a key node leads (%v)", ErrSealUnrecorded, err)
	}
	return fmt.Errorf("%w (%v)", ErrSealUnrecorded, err)
}

func (c *Core) sealLocked() {
	c.dropSigner()
	c.dropKeys()
}

func (c *Core) dropSigner() {
	c.log.SetSigner(nil)
	wipe(c.signKey)
	c.signKey = nil
}

func (c *Core) dropKeys() {
	wipe(c.root)
	c.root = nil
	c.ring.wipe()
	c.ring = nil
	c.clearPending()
	c.dropHandover()
}

func (c *Core) clearPending() {
	for x, p := range c.pending {
		wipe(p)
		delete(c.pending, x)
	}
}

// installSigner makes the audit log sign with the latest version of the
// audit key. The caller holds the write lock.
//
// Disabling the audit key stops callers from signing with it; the key
// node's own log keeps being signed, because an emergency is when the log
// has to hold. If the key itself is suspect, rotate it.
func (c *Core) installSigner() {
	c.log.SetSigner(nil)
	wipe(c.signKey)
	c.signKey = nil
	if c.ring == nil {
		return
	}
	k := c.ring.Keys[AuditKey]
	if k == nil || k.Type != TypeEd25519 {
		return
	}
	v := k.latest()
	priv := ed25519.NewKeyFromSeed(v.Material)
	version := v.Version
	c.signKey = priv
	c.log.SetSigner(func(digest []byte) (int, []byte) {
		return version, ed25519.Sign(priv, digest)
	})
}

// record writes one successful action to the audit log.
func (c *Core) record(a Actor, action, target string, detail map[string]string) error {
	_, err := c.log.Append(audit.Event{
		Actor: a.Name, Source: a.Source, Action: action, Target: clip(target),
		Outcome: audit.OutcomeOK, Detail: detail,
	})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAudit, err)
	}
	return nil
}

// finish writes the outcome of an action to the audit log and returns the
// error the caller should see. A successful action whose record cannot be
// written becomes a failure, and the caller must then discard its result.
//
// Calls that fail only because the node is sealed or not initialized are
// not recorded: they say nothing about the keys, and health checks would
// fill the log with them.
func (c *Core) finish(a Actor, action, target string, detail map[string]string, opErr error) error {
	if opErr == nil {
		return c.record(a, action, target, detail)
	}
	if errors.Is(opErr, ErrSealed) || errors.Is(opErr, ErrNotInitialized) {
		return opErr
	}
	d := map[string]string{"error": opErr.Error()}
	for k, v := range detail {
		d[k] = v
	}
	_, aerr := c.log.Append(audit.Event{
		Actor: a.Name, Source: a.Source, Action: action, Target: clip(target),
		Outcome: audit.OutcomeError, Detail: d,
	})
	if aerr != nil {
		return errors.Join(opErr, fmt.Errorf("%w: %v", ErrAudit, aerr))
	}
	return opErr
}

// Denied records a request that was refused before it reached the core,
// such as a client asking for something its policy does not allow.
func (c *Core) Denied(a Actor, action, target, reason string) error {
	_, err := c.log.Append(audit.Event{
		Actor: a.Name, Source: a.Source, Action: action, Target: clip(target),
		Outcome: audit.OutcomeDenied, Detail: map[string]string{"reason": reason},
	})
	return err
}

// clip keeps caller-supplied names from bloating the audit log.
func clip(s string) string {
	const max = 200
	if len(s) > max {
		return s[:max]
	}
	return s
}

// mutateRing applies fn to a copy of the keyring and, if fn succeeds,
// stores the copy and writes the audit record in one transaction. Either
// both happen or neither does. The caller holds the write lock.
func (c *Core) mutateRing(a Actor, action, target string, detail map[string]string, fn func(*keyring) error) error {
	if c.seal == nil {
		return ErrNotInitialized
	}
	if c.ring == nil {
		return ErrSealed
	}
	next := c.ring.clone()
	if err := fn(next); err != nil {
		next.wipe()
		return c.finish(a, action, target, detail, err)
	}
	blob, err := sealKeyring(c.root, next)
	if err != nil {
		next.wipe()
		return err
	}
	// A key that is new here is first to be safe at the recovery server, if
	// there is one: what is encrypted with it is lost with it. Those a new
	// version of the program makes at its first start are not in use yet.
	recorded, gone, fresh := false, c.ring.losesTo(next), a != System && next.losesTo(c.ring)
	err = c.store.Update(func(tx *storage.Tx) error {
		if err := c.ours(tx); err != nil {
			return err
		}
		if fresh {
			if err := tx.Confirm(); err != nil {
				return err
			}
		}
		if err := tx.Put(storage.BucketSys, storeKeyKeyring, blob); err != nil {
			return err
		}
		if gone {
			if err := tx.Scrub(); err != nil {
				return err
			}
		}
		if err := c.record(a, action, target, detail); err != nil {
			return err
		}
		recorded = true
		return nil
	})
	if err != nil {
		next.wipe()
		c.inDoubt(err)
		if recorded {
			// The record says it happened, but the store did not keep it.
			c.finish(a, storage.Undone(action, err), target, detail, err)
		}
		return err
	}
	old := c.ring
	c.ring = next
	old.wipe()
	c.installSigner()
	if gone {
		c.scrub()
	}
	return nil
}

// inDoubt drops the keys when it is not known what the store holds: what
// is in memory may not be what is there. The program ends soon after, and
// finds out at its next start.
func (c *Core) inDoubt(err error) {
	if errors.Is(err, storage.ErrInDoubt) {
		c.sealLocked()
	}
}

// ours makes sure that what is about to be written over was encrypted with
// the root key in use. A keyring written over one of another root key could
// be opened by nobody: the shares in people's hands would not fit it.
func (c *Core) ours(tx *storage.Tx) error {
	ring, err := openKeyring(c.root, tx.Get(storage.BucketSys, storeKeyKeyring))
	if err != nil {
		return fmt.Errorf("kms: the stored keyring is not the one in use; nothing was written over it: %w", err)
	}
	ring.wipe()
	return nil
}

// scrub writes the store into a new file, in which nothing is left of what
// was taken out of it. If it cannot be done now, it is done later: see
// Store.Scrub.
func (c *Core) scrub() {
	if err := c.store.Scrub(); err != nil {
		c.logf("the store could not be written anew yet; what was removed is still in its file, encrypted: %v", err)
	}
}

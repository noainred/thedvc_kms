package kms

import (
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/noainred/thedvc_kms/internal/shamir"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// New key shares are handed over before anything depends on them. The
// root key they rebuild is made in memory; each share is shown to the
// person who is to keep it and to nobody else, and is taken as kept when
// it has been entered again. Only when all of them are does the root key
// come into use, in one transaction. A handover that is broken off, or
// that is not done in time, has changed nothing.
//
// That is how a key node gets its first root key, and how it gets
// another. Shares are only ever replaced together with the root key: a
// second set for the same root key would leave the first set as good as
// it was.

// HandoverFor is how long the shares wait to be shown and entered.
const HandoverFor = time.Hour

// ErrHandover means there is no such handover: it is over, too old, or
// was replaced by another.
var ErrHandover = errors.New("kms: these key shares are not being handed over any more")

// Handover is what whoever leads it is told.
type Handover struct {
	ID        string    `json:"id"`
	Shares    int       `json:"shares"`
	Threshold int       `json:"threshold"`
	Until     time.Time `json:"until"`
}

type handover struct {
	Handover
	action string // sys.init or sys.rekey
	root   []byte
	shares map[int][]byte // by number, until it is entered again
	seal   sealConfig
	detail map[string]string // for the record of its end
	stop   func() bool       // of the clock that ends it
}

func (h *handover) wipe() {
	if h.stop != nil {
		h.stop()
	}
	wipe(h.root)
	for _, s := range h.shares {
		wipe(s)
	}
}

// Rekey is what a change of the root key puts on record: who is to keep
// the new shares, in the order of their numbers, and who approved it.
type Rekey struct {
	Holders   []string
	Threshold int
	Reason    string
	By        []string
}

// RootKey says what is kept about the root key: since when it is in use,
// who keeps the shares of it, and how it came to be.
type RootKey struct {
	Shares    int         `json:"shares"`
	Threshold int         `json:"threshold"`
	Since     time.Time   `json:"since"`
	Holders   []string    `json:"holders,omitempty"` // in the order of the numbers; empty if nobody said
	Past      []RootEvent `json:"past,omitempty"`    // oldest first
}

// RootEvent is one change of the root key.
type RootEvent struct {
	At        time.Time `json:"at"`
	Shares    int       `json:"shares"`
	Threshold int       `json:"threshold"`
	Reason    string    `json:"reason,omitempty"` // empty for the first root key
	By        []string  `json:"by,omitempty"`
}

// pastKept is how many changes of the root key are remembered outside the
// audit log, which has them all.
const pastKept = 50

const shareCheckInfo = "dvc-kms/key-share-check/v1"

// shareCheck tells a key share from every other one. It is stored, so that
// a share that was mistyped, or that is of an older root key, is known as
// soon as it is entered. A share is 256 bits nobody can guess, so its check
// gives nothing away.
func shareCheck(share []byte) (string, error) {
	sum, err := hkdf.Key(sha256.New, share, nil, shareCheckInfo, 16)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sum), nil
}

// isShare reports whether these bytes can be a key share of this key node.
// One initialized by an earlier version has no checks stored and finds a
// wrong share only when all of them are put together.
func (s *sealConfig) isShare(share []byte) bool {
	if len(share) != keySize+1 || share[0] == 0 || int(share[0]) > s.Shares {
		return false
	}
	if len(s.Checks) != s.Shares {
		return true
	}
	sum, err := shareCheck(share)
	return err == nil && subtle.ConstantTimeCompare([]byte(sum), []byte(s.Checks[share[0]-1])) == 1
}

func splitOK(shares, threshold int) error {
	if threshold < 2 || shares < threshold || shares > shamir.MaxShares {
		return invalid("need 2 <= threshold <= shares <= %d", shamir.MaxShares)
	}
	return nil
}

// newRoot makes a root key and its shares, and makes sure that the shares
// rebuild it before anybody relies on them.
func newRoot(sc *sealConfig) (root []byte, parts [][]byte, err error) {
	if err := splitOK(sc.Shares, sc.Threshold); err != nil {
		return nil, nil, err
	}
	if root, err = randBytes(keySize); err != nil {
		return nil, nil, err
	}
	fail := func(err error) ([]byte, [][]byte, error) {
		wipe(root)
		for _, p := range parts {
			wipe(p)
		}
		return nil, nil, err
	}
	if parts, err = shamir.Split(root, sc.Shares, sc.Threshold); err != nil {
		return fail(err)
	}
	// Two sets that between them hold the first and the last share.
	for _, set := range [][][]byte{parts[:sc.Threshold], parts[len(parts)-sc.Threshold:]} {
		again, err := shamir.Combine(set)
		if err != nil || subtle.ConstantTimeCompare(again, root) != 1 {
			wipe(again)
			return fail(fmt.Errorf("kms: the new key shares do not rebuild the root key: %v", err))
		}
		wipe(again)
	}
	sc.Checks = nil
	for _, p := range parts {
		sum, err := shareCheck(p)
		if err != nil {
			return fail(err)
		}
		sc.Checks = append(sc.Checks, sum)
	}
	return root, parts, nil
}

// BeginInit starts handing over the first key shares of a key node.
func (c *Core) BeginInit(a Actor, shares, threshold int) (Handover, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seal != nil {
		return Handover{}, c.finish(a, "sys.init", "", nil, ErrAlreadyInitialized)
	}
	now := c.now().UTC()
	return c.begin(a, HandoverInit, sealConfig{Format: 1, Shares: shares, Threshold: threshold, Created: now}, map[string]string{})
}

// BeginRekey starts handing over the shares of another root key. Whether
// it may be done, that is, the current shares and the approvals, is
// checked before this is called.
func (c *Core) BeginRekey(a Actor, r Rekey) (Handover, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seal == nil {
		return Handover{}, ErrNotInitialized
	}
	if c.root == nil {
		return Handover{}, ErrSealed
	}
	sc := *c.seal
	sc.Shares, sc.Threshold = len(r.Holders), r.Threshold
	sc.Holders = append([]string{}, r.Holders...)
	sc.Past = append([]RootEvent{}, c.seal.Past...)
	if len(sc.Past) == 0 {
		sc.Past = append(sc.Past, RootEvent{At: c.seal.Created, Shares: c.seal.Shares, Threshold: c.seal.Threshold})
	}
	sc.Past = append(sc.Past, RootEvent{Shares: sc.Shares, Threshold: sc.Threshold, Reason: r.Reason, By: append([]string{}, r.By...)})
	if n := len(sc.Past); n > pastKept {
		sc.Past = sc.Past[n-pastKept:]
	}
	detail := map[string]string{"reason": r.Reason}
	for i, by := range r.By {
		detail["approver_"+strconv.Itoa(i+1)] = by
	}
	for i, h := range r.Holders {
		detail["share_"+strconv.Itoa(i+1)] = h
	}
	return c.begin(a, HandoverRekey, sc, detail)
}

// begin replaces the handover there may be: whoever is allowed to start
// one is allowed to start again.
func (c *Core) begin(a Actor, action string, sc sealConfig, detail map[string]string) (Handover, error) {
	detail["shares"], detail["threshold"] = strconv.Itoa(sc.Shares), strconv.Itoa(sc.Threshold)
	if err := splitOK(sc.Shares, sc.Threshold); err != nil {
		return Handover{}, c.finish(a, action+".begin", "", detail, err)
	}
	id, err := randBytes(16)
	if err != nil {
		return Handover{}, err
	}
	root, parts, err := newRoot(&sc)
	if err != nil {
		return Handover{}, err
	}
	h := &handover{
		Handover: Handover{ID: hex.EncodeToString(id), Shares: sc.Shares, Threshold: sc.Threshold, Until: c.now().UTC().Add(HandoverFor)},
		action:   action, root: root, shares: map[int][]byte{}, seal: sc, detail: detail,
	}
	for i, p := range parts {
		h.shares[i+1] = p
	}
	if err := c.finish(a, action+".begin", "", detail, nil); err != nil {
		h.wipe()
		return Handover{}, err
	}
	c.dropHandover()
	c.handover = h
	// Nobody has to come back for the shares to leave the memory.
	h.stop = time.AfterFunc(HandoverFor, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.handover == h {
			c.dropHandover()
		}
	}).Stop
	return h.Handover, nil
}

func (c *Core) dropHandover() {
	if c.handover != nil {
		c.handover.wipe()
		c.handover = nil
	}
}

// over returns the handover id names, if it is still going on.
func (c *Core) over(id string) (*handover, error) {
	h := c.handover
	if h != nil && !c.now().Before(h.Until) {
		c.dropHandover()
		h = nil
	}
	if h == nil || subtle.ConstantTimeCompare([]byte(id), []byte(h.ID)) != 1 {
		return nil, ErrHandover
	}
	return h, nil
}

// Share gives out one new key share, to be shown to its holder. It can be
// asked for again until it has been entered.
func (c *Core) Share(a Actor, id string, number int) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	h, err := c.over(id)
	if err != nil {
		return nil, err
	}
	const action = "sys.share.show"
	s, ok := h.shares[number]
	if !ok {
		return nil, c.finish(a, action, strconv.Itoa(number), nil, invalid("that share was entered already, or there is none of that number"))
	}
	if err := c.finish(a, action, strconv.Itoa(number), nil, nil); err != nil {
		return nil, err
	}
	return append([]byte{}, s...), nil
}

// ConfirmShare takes a new key share the way its holder kept it. From then
// on the key node cannot show it again. It returns how many are still to
// be entered.
func (c *Core) ConfirmShare(a Actor, id string, number int, share []byte) (left int, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	h, err := c.over(id)
	if err != nil {
		return 0, err
	}
	const action = "sys.share.confirm"
	s, ok := h.shares[number]
	switch {
	case !ok:
		err = invalid("that share was entered already, or there is none of that number")
	case subtle.ConstantTimeCompare(s, share) != 1:
		err = invalid("that is not share %d", number)
	}
	if err := c.finish(a, action, strconv.Itoa(number), nil, err); err != nil {
		return len(h.shares), err
	}
	wipe(s)
	delete(h.shares, number)
	return len(h.shares), nil
}

// What a handover is for.
const (
	HandoverInit  = "sys.init"
	HandoverRekey = "sys.rekey"
)

// FinishHandover puts the new root key into use. what is what the caller
// takes it for: the first root key of a key node, or another one, which
// more people have to be told of. Every share has to have been entered
// again. The purpose keys stay as they are: they are
// encrypted anew, with the new root key.
//
// The first root key leaves the key node sealed. Entering the shares to
// unseal it is the last test of them.
func (c *Core) FinishHandover(a Actor, id, what string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	h, err := c.over(id)
	if err != nil {
		return err
	}
	if h.action != what {
		return invalid("this is not what these key shares are handed over for")
	}
	if len(h.shares) != 0 {
		return c.finish(a, h.action, "", h.detail, invalid("%d of the new shares have not been entered yet", len(h.shares)))
	}
	now := c.now().UTC()
	sc := h.seal
	sc.Since = now
	if n := len(sc.Past); n > 0 {
		sc.Past[n-1].At = now
	}
	first := h.action == HandoverInit
	ring := c.ring
	switch {
	case first && c.seal != nil:
		return c.finish(a, h.action, "", h.detail, ErrAlreadyInitialized)
	case first:
		if ring, err = c.firstRing(now); err != nil {
			return err
		}
		defer ring.wipe()
	case c.root == nil:
		return ErrSealed
	}
	if err := c.storeRoot(a, h.action, h.detail, h.root, ring, &sc); err != nil {
		return err
	}
	c.seal = &sc
	if !first {
		wipe(c.root)
		c.root = append([]byte{}, h.root...)
	}
	c.dropHandover()
	if !first {
		// The keyring of before is still in the file, encrypted with the
		// root key of before.
		c.scrub()
	}
	return nil
}

// firstRing makes the purpose keys of a new key node.
func (c *Core) firstRing(now time.Time) (*keyring, error) {
	ring := &keyring{Keys: map[string]*keyEntry{}}
	for _, k := range c.systemKeys() {
		if err := ring.add(k.name, k.typ, now); err != nil {
			ring.wipe()
			return nil, err
		}
	}
	return ring, nil
}

// storeRoot stores the keyring encrypted with a root key, together with
// what is known about that root key and its shares, and the audit record.
func (c *Core) storeRoot(a Actor, action string, detail map[string]string, root []byte, ring *keyring, sc *sealConfig) error {
	blob, err := sealKeyring(root, ring)
	if err != nil {
		return err
	}
	// What cannot be opened again is not stored over what can.
	again, err := openKeyring(root, blob)
	if err != nil {
		return fmt.Errorf("kms: the keyring does not open with the new root key: %w", err)
	}
	again.wipe()
	scJSON, err := json.Marshal(sc)
	if err != nil {
		return err
	}
	first, recorded := action == HandoverInit, false
	err = c.store.Update(func(tx *storage.Tx) error {
		if first && tx.Get(storage.BucketSys, storeKeySeal) != nil {
			return ErrAlreadyInitialized
		}
		if !first {
			if err := errors.Join(c.ours(tx), tx.Scrub()); err != nil {
				return err
			}
			// What the recovery server has opens with the shares of before,
			// and could not be read on from here with them.
			tx.BreakJournal()
		}
		if err := tx.Put(storage.BucketSys, storeKeySeal, scJSON); err != nil {
			return err
		}
		if err := tx.Put(storage.BucketSys, storeKeyKeyring, blob); err != nil {
			return err
		}
		if err := c.record(a, action, "", detail); err != nil {
			return err
		}
		recorded = true
		return nil
	})
	c.inDoubt(err)
	if err != nil && recorded {
		// The record says it happened, but the store did not keep it.
		c.finish(a, storage.Undone(action, err), "", detail, err)
	}
	return err
}

// DropHandover breaks a handover off. Nothing has changed then.
func (c *Core) DropHandover(a Actor, id string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	h, err := c.over(id)
	if err != nil {
		return err
	}
	return c.breakOff(a, h, nil)
}

func (c *Core) breakOff(a Actor, h *handover, detail map[string]string) error {
	action := h.action + ".dropped"
	c.dropHandover()
	return c.finish(a, action, "", detail, nil)
}

// StopHandover breaks off whatever handover there is, for somebody who
// does not lead it and wants it to end. It reports whether there was one.
func (c *Core) StopHandover(a Actor, reason string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.handover == nil {
		return false, nil
	}
	return true, c.breakOff(a, c.handover, map[string]string{"reason": clip(reason)})
}

// HandedOver returns the mail addresses a handover gives its shares to,
// and who approved it.
func (c *Core) HandedOver(id string) (holders, by []string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	h, err := c.over(id)
	if err != nil {
		return nil, nil, err
	}
	if n := len(h.seal.Past); n > 0 {
		by = append(by, h.seal.Past[n-1].By...)
	}
	return append(holders, h.seal.Holders...), by, nil
}

// RootKey returns what is known about the root key and its shares.
func (c *Core) RootKey() (RootKey, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.store.InDoubt() {
		return RootKey{}, storage.ErrInDoubt
	}
	if c.seal == nil {
		return RootKey{}, ErrNotInitialized
	}
	k := RootKey{Shares: c.seal.Shares, Threshold: c.seal.Threshold, Since: c.seal.Since,
		Holders: append([]string{}, c.seal.Holders...), Past: append([]RootEvent{}, c.seal.Past...)}
	if k.Since.IsZero() {
		k.Since = c.seal.Created
	}
	if len(k.Past) == 0 {
		k.Past = []RootEvent{{At: c.seal.Created, Shares: c.seal.Shares, Threshold: c.seal.Threshold}}
	}
	return k, nil
}

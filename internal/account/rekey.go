package account

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// The root key is changed, and new key shares are given out, when somebody
// who keeps one leaves or a share is lost. It takes both what the shares
// stand for and what the approvals stand for: as many current shares as it
// takes to unseal, and two approvers, each with a fresh OTP. It is done at
// the key node itself, where the new shares are shown to their holders one
// after another; no share crosses the network.

// HolderSafe stands for the share that no person keeps: it goes into a
// sealed envelope in a safe.
const HolderSafe = "safe"

// Rekey is what is asked for.
type Rekey struct {
	Holders   []string // mail addresses, in the order of the shares' numbers; one of them may be HolderSafe
	Threshold int
	Reason    string
}

// Approved is an approval given on the spot.
type Approved struct {
	Email string
	OTP   string
}

// RekeyPlan is what everybody in the room is shown before anybody enters
// anything.
type RekeyPlan struct {
	Need      int      // current shares it takes
	Approvals int      // approvers it takes
	Holders   []string // "address (name)", or HolderSafe
	Before    []string // who keeps the current shares, if it is known
	NoSpare   bool     // the loss of one new share would lose everything
}

// checked returns the request in the form it is stored in, and the names
// of the holders.
func (r Rekey) checked(tx *storage.Tx) (Rekey, []string, error) {
	var err error
	if r.Reason, err = text("the reason", r.Reason, 200, true); err != nil {
		return r, nil, err
	}
	if r.Threshold < 2 || len(r.Holders) < r.Threshold {
		return r, nil, invalid("at least two shares have to be needed, and there have to be as many holders as are needed")
	}
	var holders, names []string
	for _, h := range r.Holders {
		h = strings.ToLower(strings.TrimSpace(h))
		if slices.Contains(holders, h) {
			return r, nil, invalid("%q is named twice; nobody keeps two shares", h)
		}
		name := h
		if h != HolderSafe {
			acct, err := get[account](tx, storage.BucketAccounts, h)
			if err == ErrNotFound || err == nil && !acct.usable() {
				return r, nil, invalid("%q is not an account in use; a share is kept by somebody with one, or by %q", h, HolderSafe)
			} else if err != nil {
				return r, nil, err
			}
			name = acct.Email + " (" + acct.Name + ")"
		}
		holders, names = append(holders, h), append(names, name)
	}
	r.Holders = holders
	return r, names, nil
}

// PlanRekey checks what can be checked without shares and OTPs. It changes
// nothing.
func (d *Directory) PlanRekey(r Rekey) (RekeyPlan, error) {
	st := d.keys.Status()
	switch {
	case !st.Initialized:
		return RekeyPlan{}, kms.ErrNotInitialized
	case st.Sealed:
		return RekeyPlan{}, kms.ErrSealed
	}
	now, err := d.keys.RootKey()
	if err != nil {
		return RekeyPlan{}, err
	}
	p := RekeyPlan{Need: st.Threshold, Approvals: NeedApprovals, NoSpare: r.Threshold == len(r.Holders), Before: now.Holders}
	err = d.store.View(func(tx *storage.Tx) error {
		_, p.Holders, err = r.checked(tx)
		return err
	})
	return p, err
}

// BeginRekey checks the current shares and the approvals and starts
// handing over the shares of a new root key. Nothing has changed until
// FinishRekey.
func (d *Directory) BeginRekey(a kms.Actor, r Rekey, shares [][]byte, by []Approved) (kms.Handover, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	const action = "sys.rekey.approve"
	none := kms.Handover{}
	err := d.store.View(func(tx *storage.Tx) (err error) {
		r, _, err = r.checked(tx)
		return err
	})
	if err != nil {
		return none, err
	}
	var who []string
	for i := range by {
		by[i].Email = strings.ToLower(strings.TrimSpace(by[i].Email))
		if slices.Contains(who, by[i].Email) {
			return none, invalid("%s cannot approve twice", by[i].Email)
		}
		who = append(who, by[i].Email)
	}
	if len(who) != NeedApprovals {
		return none, invalid("it takes %d approvers", NeedApprovals)
	}
	if err := d.keys.Quorum(a, "sys.rekey", shares); err != nil {
		return none, err
	}
	steps := make([]int64, len(by))
	for i, ap := range by {
		if _, steps[i], err = d.reauth(a, ap.Email, ap.OTP, action, ap.Email, func(a *account) bool { return a.Approver }); err != nil {
			return none, err
		}
	}
	now := d.now().UTC()
	err = d.change(a, func(tx *storage.Tx) (outcome, error) {
		out := outcome{action: action, target: strings.Join(who, " "), detail: map[string]string{"reason": r.Reason}}
		for i, email := range who {
			if err := accepted(tx, email, steps[i], AuthEvent{At: now, What: action, How: "otp", From: a.From}); err != nil {
				return outcome{}, err
			}
		}
		// Those who watch hear of it before it has happened, too: there is
		// time to go and look who is at the key node.
		return out, tellWatchers(tx, Mail{Kind: MailRekey, Result: RekeyBegun, Reason: r.Reason, By: who, At: now}, "", &out)
	})
	if err != nil {
		return none, err
	}
	return d.keys.BeginRekey(a, kms.Rekey{Holders: r.Holders, Threshold: r.Threshold, Reason: r.Reason, By: who})
}

// DropRekey breaks off a change of the root key, for whoever leads it.
func (d *Directory) DropRekey(a kms.Actor, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, by, err := d.keys.HandedOver(id)
	if err != nil {
		return err
	}
	if err := d.keys.DropHandover(a, id); err != nil {
		return err
	}
	if len(by) == 0 {
		return nil // the first root key: nobody was told of it
	}
	return d.tellStopped("키 노드에서 중단함")
}

// StopRekey breaks off whatever change of the root key is under way, for
// somebody who does not lead it. It reports whether there was one.
func (d *Directory) StopRekey(a kms.Actor, reason string) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	reason, err := text("the reason", reason, 200, true)
	if err != nil {
		return false, err
	}
	was, err := d.keys.StopHandover(a, reason)
	if err != nil || !was {
		return was, err
	}
	return true, d.tellStopped(reason)
}

func (d *Directory) tellStopped(reason string) error {
	var out outcome
	err := d.store.View(func(tx *storage.Tx) error {
		return tellWatchers(tx, Mail{Kind: MailRekey, Result: RekeyStopped, Reason: reason, At: d.now().UTC()}, "", &out)
	})
	if err != nil {
		return fmt.Errorf("the change of the root key was broken off, but nobody could be told: %w", err)
	}
	for _, m := range out.mails {
		d.mail.Send(m)
	}
	return nil
}

// stands makes sure that those who approved the change still may, and that
// everybody who has got a new share is still to have one: an hour can have
// passed, and an account that was locked in it is out.
func (d *Directory) stands(id string) error {
	holders, by, err := d.keys.HandedOver(id)
	if err != nil {
		return err
	}
	return d.store.View(func(tx *storage.Tx) error {
		for i, email := range append(slices.Clone(by), holders...) {
			if email == HolderSafe {
				continue
			}
			acct, err := get[account](tx, storage.BucketAccounts, email)
			if err != nil && !errors.Is(err, ErrNotFound) {
				return err
			}
			switch approver := i < len(by); {
			case err != nil || !acct.usable():
				return fmt.Errorf("%w: %s", errNoLonger, email)
			case approver && !acct.Approver:
				return fmt.Errorf("%w: %s", errNoLonger, email)
			}
		}
		return nil
	})
}

var errNoLonger = errors.New("the account can no longer be used, or lost the approval right")

// FinishRekey puts the new root key into use, once every new share has
// been entered again by its holder, and tells those who watch and the
// holders.
func (d *Directory) FinishRekey(a kms.Actor, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.stands(id); errors.Is(err, errNoLonger) {
		_, serr := d.keys.StopHandover(a, err.Error())
		if serr == nil {
			serr = d.tellStopped("승인한 사람이나 새 조각의 보관자가 그사이 계정을 쓸 수 없게 됨")
		}
		return errors.Join(fmt.Errorf("%w: %v; the new key shares are void", ErrState, err), serr)
	} else if err != nil {
		return err
	}
	if err := d.keys.FinishHandover(a, id, kms.HandoverRekey); err != nil {
		return err
	}
	root, err := d.keys.RootKey()
	if err != nil {
		return err
	}
	last := root.Past[len(root.Past)-1]
	m := Mail{Kind: MailRekey, Result: RekeyDone, Reason: last.Reason, By: last.By, At: last.At, Need: root.Threshold}
	var out outcome
	err = d.store.View(func(tx *storage.Tx) error { return tellWatchers(tx, m, "", &out) })
	if err != nil {
		return fmt.Errorf("the root key was changed, but nobody could be told: %w", err)
	}
	for _, h := range root.Holders {
		if h != HolderSafe && !slices.ContainsFunc(out.mails, func(o Mail) bool { return o.To == h }) {
			m.To = h
			out.mails = append(out.mails, m)
		}
	}
	for _, m := range out.mails {
		// The holder of a share is told its number.
		m.Share = 1 + slices.Index(root.Holders, m.To)
		d.mail.Send(m)
	}
	return nil
}

// shareOf returns the number of the key share somebody keeps, or 0.
func (d *Directory) shareOf(email string) int {
	root, err := d.keys.RootKey()
	if err != nil {
		return 0
	}
	return 1 + slices.Index(root.Holders, email)
}

// keepsShare puts it on record, and in the mails, that the account that is
// being shut keeps a key share: it is time for new ones.
func keepsShare(share int, out *outcome) {
	if share == 0 {
		return
	}
	out.detail["key_share"] = strconv.Itoa(share)
	for i := range out.mails {
		out.mails[i].Share = share
	}
}

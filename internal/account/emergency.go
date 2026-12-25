package account

import (
	"fmt"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// An emergency is a change made at the key node itself, without
// approvers, for when no approver can get in any more: every address in
// the list of the console's port is wrong, their OTP apps are lost, or
// too few of them are left. Without it such a directory could never be
// opened again.
//
// What stands in for the approvals is the key shares: as many of their
// holders as it takes to unseal the key node have to enter theirs, for
// this one change. A program cannot check that two people are watching;
// it can check that. Nobody gains by it what they could not do before,
// since with that many shares and this server everything it stores can be
// read.
//
// It mends an account that exists. It makes none, gives no role, and
// takes nothing from anybody. Everybody who would have decided, every
// security administrator, every auditor and the account itself is mailed.

// EmergencyUnlock opens a locked account. The other kinds of an
// emergency are ChangeIP, ChangeMFAReset, and ChangeApprover, which only
// gives the approval right.
const EmergencyUnlock = "unlock"

// Emergency is what is to be done to an account.
type Emergency struct {
	Kind    string
	Subject string
	IP      string // ChangeIP: the new address
	Reason  string
}

// EmergencyPlan is what the holders of the shares are shown before they
// enter them.
type EmergencyPlan struct {
	Email, Name string
	State       string
	Roles       []string
	Approver    bool
	OldIP       string
	Need        int      // key shares it takes
	Warnings    []string // on an address, as an approver sees them
}

// checked returns the emergency with its fields in the form they are
// stored in.
func (e Emergency) checked() (Emergency, error) {
	var err error
	e.Subject = strings.ToLower(strings.TrimSpace(e.Subject))
	if e.Reason, err = text("the reason", e.Reason, 200, true); err != nil {
		return e, err
	}
	switch e.Kind {
	case ChangeIP:
		if e.IP, err = checkIP(e.IP); err != nil {
			return e, err
		}
	case ChangeMFAReset, ChangeApprover, EmergencyUnlock:
		if e.IP != "" {
			return e, invalid("only a change of the IP names one")
		}
	default:
		return e, invalidAs("kind", "%q is not a kind of emergency change", e.Kind)
	}
	return e, nil
}

// fits reports why it cannot be done to the account as it is now, or nil.
// Whether there is a lock to open is found out by opening it.
func (e Emergency) fits(tx *storage.Tx, subj *account) error {
	switch e.Kind {
	case EmergencyUnlock:
		return nil
	case ChangeMFAReset:
		if subj.State == StateActivating {
			return nil // it gets a new activation code
		}
	case ChangeApprover:
		if !subj.usable() {
			return fmt.Errorf("%w: %s is not in use", ErrState, subj.Email)
		}
	}
	c := change{Kind: e.Kind, IP: e.IP, Grant: true}
	return c.fits(tx, subj)
}

// PlanEmergency checks what can be checked without the shares, and says
// what it is about. It changes nothing.
func (d *Directory) PlanEmergency(e Emergency) (EmergencyPlan, error) {
	st := d.keys.Status()
	switch {
	case !st.Initialized:
		return EmergencyPlan{}, kms.ErrNotInitialized
	case st.Sealed:
		return EmergencyPlan{}, kms.ErrSealed
	}
	e, err := e.checked()
	if err != nil {
		return EmergencyPlan{}, err
	}
	p := EmergencyPlan{Need: st.Threshold}
	err = d.store.View(func(tx *storage.Tx) error {
		subj, err := get[account](tx, storage.BucketAccounts, e.Subject)
		if err != nil {
			return err
		}
		p.Email, p.Name, p.State, p.Roles, p.Approver, p.OldIP = subj.Email, subj.Name, subj.State, append([]string{}, subj.Roles...), subj.Approver, subj.IP
		if e.Kind == ChangeIP {
			if p.Warnings, err = d.ipWarnings(tx, e.IP, subj.Email); err != nil {
				return err
			}
		}
		return e.fits(tx, subj)
	})
	return p, err
}

// Emergency does it. The shares are checked for this one change and
// nothing of them is kept.
func (d *Directory) Emergency(a kms.Actor, e Emergency, shares [][]byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	const action = "account.emergency"
	e, err := e.checked()
	if err != nil {
		return err
	}
	if err := d.keys.Quorum(a, action+" "+e.Kind+" "+e.Subject, shares); err != nil {
		return err
	}
	var is issued
	if e.Kind == ChangeMFAReset {
		if is, err = d.newActivation(a, e.Subject); err != nil {
			return err
		}
	}
	now := d.now().UTC()
	return d.change(a, func(tx *storage.Tx) (outcome, error) {
		out := outcome{action: action, target: e.Subject, detail: map[string]string{"kind": e.Kind, "reason": e.Reason}}
		subj, err := get[account](tx, storage.BucketAccounts, e.Subject)
		if err == ErrNotFound {
			out.result = ErrNotFound
			return out, nil
		} else if err != nil {
			return outcome{}, err
		}
		if out.result = e.fits(tx, subj); out.result != nil {
			return out, nil
		}
		// Whoever is to hear of it is worked out before the change: a
		// reset account no longer counts as one in use.
		if err := e.tell(tx, subj, now, &out); err != nil {
			return outcome{}, err
		}
		switch e.Kind {
		case ChangeIP:
			err = moveIP(tx, subj, e.IP, &out)
		case ChangeApprover:
			subj.Approver = true
			out.detail["approver"] = "true"
		case EmergencyUnlock:
			out.result, err = open(tx, subj, now, &out)
		case ChangeMFAReset:
			// Those who were told of it are told as well when the account
			// is set up again.
			var told []string
			for _, m := range out.mails {
				told = append(told, m.To)
			}
			if err = startAnew(tx, subj, is, told, now, &out); err != nil {
				return outcome{}, err
			}
			out.mails = append(out.mails, Mail{Kind: MailMFAReset, To: subj.Email, Name: subj.Name, Account: subj.Email,
				Code: is.code, TTL: ActivationTTL, Emergency: true, At: now})
			err = forgetCodes(tx, subj.Email)
		}
		if err != nil {
			return outcome{}, err
		}
		if out.result != nil {
			out.mails = nil
			return out, nil
		}
		return out, put(tx, storage.BucketAccounts, subj.Email, subj)
	})
}

// tell mails everybody who watches over the accounts, and the account
// itself. A reset account hears of it in the mail with its new code.
func (e Emergency) tell(tx *storage.Tx, subj *account, now time.Time, out *outcome) error {
	m := Mail{Kind: MailEmergency, Name: subj.Name, Account: subj.Email, Change: e.Kind, Grant: true, Reason: e.Reason, Emergency: true, At: now}
	watches := func(o *account) bool {
		return o.Approver || hasRole(RoleSecurity)(o) || hasRole(RoleAuditor)(o)
	}
	return each(tx, storage.BucketAccounts, "", func(_ string, o *account) error {
		if o.Email == subj.Email && e.Kind == ChangeMFAReset {
			return nil
		}
		if o.Email == subj.Email || (o.usable() && watches(o)) {
			m.To = o.Email
			out.mails = append(out.mails, m)
		}
		return nil
	})
}

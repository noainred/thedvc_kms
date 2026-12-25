package account

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// lockedAt reports whether the account is shut for a while after too
// many wrong tries.
func (a *account) lockedAt(now time.Time) bool { return now.Before(a.LockedUntil) }

// countFailure counts a wrong try of somebody who has the account's
// password or its session already: a wrong OTP or code, or a wrong
// password given to change it. The fifth shuts the account everywhere
// for fifteen minutes and tells the security administrators. Wrong
// passwords at the login are counted by wrongPassword.
func countFailure(tx *storage.Tx, email string, try AuthEvent, out *outcome) error {
	acct, err := get[account](tx, storage.BucketAccounts, email)
	if err != nil {
		return err
	}
	now := try.At
	acct.note(try)
	acct.Failures++
	out.detail["failures"] = strconv.Itoa(acct.Failures)
	if acct.Failures >= LoginFailures {
		acct.Failures, acct.LockedUntil = 0, now.Add(LockFor)
		out.detail["locked_until"] = acct.LockedUntil.Format(time.RFC3339)
		if err := tellSecurity(tx, Mail{Kind: MailLocked, Account: email, At: now, Expires: acct.LockedUntil}, out, ""); err != nil {
			return err
		}
	}
	return put(tx, storage.BucketAccounts, email, acct)
}

// failed records a wrong try against an account and counts it. The actor
// of the record is the node that passed the request on: nothing has
// shown yet that the person is who the request says.
func (d *Directory) failed(a kms.Actor, email, action, target, how, why string) error {
	try := AuthEvent{At: d.now().UTC(), What: action, How: how, From: a.From}
	return d.change(a, func(tx *storage.Tx) (outcome, error) {
		out := outcome{action: action, target: target, result: ErrCode, detail: map[string]string{"account": email, "reason": why}}
		return out, countFailure(tx, email, try, &out)
	})
}

// refuse records a refusal that changes nothing.
func (d *Directory) refuse(a kms.Actor, action, target, why string, result error) error {
	return d.change(a, func(*storage.Tx) (outcome, error) {
		return outcome{action: action, target: target, result: result, detail: map[string]string{"reason": why}}, nil
	})
}

// reauth is the fresh OTP asked for before an approval and other weighty
// acts. It returns the account and the OTP step that matched; the caller
// stores the step with accepted, in the same transaction as the act.
func (d *Directory) reauth(a kms.Actor, email, otp, action, target string, allowed func(*account) bool) (*account, int64, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	var acct *account
	err := d.store.View(func(tx *storage.Tx) (err error) {
		acct, err = get[account](tx, storage.BucketAccounts, email)
		return err
	})
	now := d.now().UTC()
	deny := func(why string, result error) (*account, int64, error) {
		return nil, 0, d.change(a, func(*storage.Tx) (outcome, error) {
			return outcome{action: action, target: target, result: result, detail: map[string]string{"account": email, "reason": why}}, nil
		})
	}
	switch {
	case err == ErrNotFound:
		return deny("no such account", ErrDenied)
	case err != nil:
		return nil, 0, err
	case !acct.usable() || !allowed(acct):
		return deny("the account may not do this", ErrDenied)
	case acct.lockedAt(now):
		return deny("locked after wrong tries", ErrCode)
	}
	seed, err := d.open(a, "otp", email, acct.OTP)
	if err != nil {
		return nil, 0, err
	}
	defer wipe(seed)
	step, ok := matchOTP(seed, strings.TrimSpace(otp), now, acct.OTPStep)
	if !ok {
		return nil, 0, d.failed(a, email, action, target, "otp", "wrong OTP")
	}
	return acct, step, nil
}

// accepted stores an OTP step as used, so that the same code is refused
// from then on, clears the count of wrong tries, and notes what the OTP
// was used for.
func accepted(tx *storage.Tx, email string, step int64, use AuthEvent) error {
	acct, err := get[account](tx, storage.BucketAccounts, email)
	if err != nil {
		return err
	}
	if step <= acct.OTPStep {
		return fmt.Errorf("%w: that OTP was used already", ErrCode)
	}
	acct.OTPStep, acct.Failures = step, 0
	use.OK = true
	acct.note(use)
	return put(tx, storage.BucketAccounts, email, acct)
}

// Activation is what the activation screen needs to show the QR code.
type Activation struct {
	Email string
	URI   string // otpauth:// address for the authenticator app. Holds the seed.
}

// activationFor finds the record an activation code names and checks the
// code. A wrong secret is counted against the record; the fifth discards
// it, and a new code has to be asked for.
func (d *Directory) activationFor(a kms.Actor, code, action string) (id string, act *activation, acct *account, err error) {
	code = tidyCode(code)
	if len(code) != 25 {
		return "", nil, nil, d.refuse(a, action, "", "not an activation code", ErrCode)
	}
	id, secret := code[:5], code[5:]
	err = d.store.View(func(tx *storage.Tx) (err error) {
		if act, err = get[activation](tx, storage.BucketAcctAux, auxActivation+id); err != nil {
			return err
		}
		acct, err = get[account](tx, storage.BucketAccounts, act.Email)
		return err
	})
	if err == ErrNotFound {
		return "", nil, nil, d.refuse(a, action, "", "no such activation code", ErrCode)
	} else if err != nil {
		return "", nil, nil, err
	}
	now := d.now().UTC()
	if !now.Before(act.Expires) || acct.State != StateActivating || acct.ActivationID != id {
		return "", nil, nil, d.refuse(a, action, act.Email, "the activation code is no longer good", ErrCode)
	}
	want, err := d.open(a, "activation", act.Email, act.Secret)
	if err != nil {
		return "", nil, nil, err
	}
	if same(string(want), secret) {
		return id, act, acct, nil
	}
	return "", nil, nil, d.change(a, func(tx *storage.Tx) (outcome, error) {
		out := outcome{action: action, target: act.Email, result: ErrCode, detail: map[string]string{"reason": "wrong activation code"}}
		act.Tries++
		if act.Tries >= CodeTries {
			out.detail["note"] = "too many wrong codes; the code is discarded"
			return out, tx.Delete(storage.BucketAcctAux, auxActivation+id)
		}
		return out, put(tx, storage.BucketAcctAux, auxActivation+id, act)
	})
}

// ActivationStart takes the activation code from the approval mail and
// returns what the authenticator app needs. Asking again makes a new
// seed; only the last one can finish the activation.
func (d *Directory) ActivationStart(a kms.Actor, code string) (Activation, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	const action = "account.activation.start"
	_, act, _, err := d.activationFor(a, code, action)
	if err != nil {
		return Activation{}, err
	}
	seed, err := d.random(seedBytes)
	if err != nil {
		return Activation{}, err
	}
	defer wipe(seed)
	cipher, err := d.seal(a, "otp-pending", act.Email, seed)
	if err != nil {
		return Activation{}, err
	}
	err = d.change(a, func(tx *storage.Tx) (outcome, error) {
		acct, err := get[account](tx, storage.BucketAccounts, act.Email)
		if err != nil {
			return outcome{}, err
		}
		acct.PendingOTP = cipher
		return outcome{action: action, target: act.Email}, put(tx, storage.BucketAccounts, act.Email, acct)
	})
	if err != nil {
		return Activation{}, err
	}
	return Activation{Email: act.Email, URI: otpURI(d.issuer, act.Email, seed)}, nil
}

// ActivationFinish sets the password and the OTP and uses up the
// activation code. It returns the recovery codes, which are shown this
// once and stand in for the mail code when mail cannot be read.
func (d *Directory) ActivationFinish(a kms.Actor, code, password, otp string) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	const action = "account.activate"
	if err := CheckPassword(password); err != nil {
		return nil, err
	}
	id, act, acct, err := d.activationFor(a, code, action)
	if err != nil {
		return nil, err
	}
	if acct.PendingOTP == "" {
		return nil, d.refuse(a, action, act.Email, "the OTP was not set up first", ErrState)
	}
	seed, err := d.open(a, "otp-pending", act.Email, acct.PendingOTP)
	if err != nil {
		return nil, err
	}
	defer wipe(seed)
	now := d.now().UTC()
	step, ok := matchOTP(seed, strings.TrimSpace(otp), now, 0)
	if !ok {
		return nil, d.refuse(a, action, act.Email, "wrong OTP", ErrCode)
	}
	hash, err := d.hashPassword(password)
	if err != nil {
		return nil, err
	}
	defer wipe(hash)
	pwCipher, err := d.seal(a, "password", act.Email, hash)
	if err != nil {
		return nil, err
	}
	otpCipher, err := d.seal(a, "otp", act.Email, seed)
	if err != nil {
		return nil, err
	}
	shown, rcCipher, err := d.recoveryCodes(a, act.Email)
	if err != nil {
		return nil, err
	}
	err = d.change(as(a, act.Email), func(tx *storage.Tx) (outcome, error) {
		acct, err := get[account](tx, storage.BucketAccounts, act.Email)
		if err != nil {
			return outcome{}, err
		}
		acct.Password, acct.OTP, acct.OTPStep, acct.PendingOTP = pwCipher, otpCipher, step, ""
		acct.Recovery, acct.RecoveryLeft, acct.ActivationID = rcCipher, len(shown), ""
		acct.PasswordSet, acct.OTPSet, acct.RecoverySet = now, now, now
		acct.State, acct.Activated = StateActivated, now
		out := outcome{action: action, target: act.Email, detail: map[string]string{"ip": acct.IP}}
		// After an MFA reset, those who approved the reset are told, not
		// those who approved the account long ago.
		tell := acct.ApprovedBy
		if len(acct.ResetBy) > 0 {
			tell, acct.ResetBy = acct.ResetBy, nil
			out.detail["note"] = "after an MFA reset"
		}
		for _, to := range append([]string{acct.Email}, tell...) {
			out.mails = append(out.mails, Mail{Kind: MailActivated, To: to, Name: acct.Name, Account: acct.Email, At: now})
		}
		if err := tx.Delete(storage.BucketAcctAux, auxActivation+id); err != nil {
			return outcome{}, err
		}
		return out, put(tx, storage.BucketAccounts, act.Email, acct)
	})
	if err != nil {
		return nil, err
	}
	return shown, nil
}

// The recovery codes an account has left are kept as one ciphertext, so
// that checking one takes the same steps however many are left.
func (d *Directory) sealRecovery(a kms.Actor, email string, codes []string) (string, error) {
	if len(codes) == 0 {
		return "", nil
	}
	raw, err := json.Marshal(codes)
	if err != nil {
		return "", err
	}
	defer wipe(raw)
	return d.seal(a, "recovery", email, raw)
}

func hasRole(role string) func(*account) bool {
	return func(a *account) bool {
		for _, r := range a.Roles {
			if r == role {
				return true
			}
		}
		return false
	}
}

// admin checks that the person acting is a usable account with the role
// the act needs. The node that passes the request on vouches for who is
// logged in; nothing here proves it again. That is why only steps that
// close something go through here, and every step that opens something
// asks for an OTP.
func (d *Directory) admin(a kms.Actor, by, role, action, target string) (string, error) {
	by = strings.ToLower(strings.TrimSpace(by))
	var acct *account
	err := d.store.View(func(tx *storage.Tx) (err error) {
		acct, err = get[account](tx, storage.BucketAccounts, by)
		return err
	})
	if err != nil && err != ErrNotFound {
		return "", err
	}
	if err != nil || !acct.usable() || !hasRole(role)(acct) {
		return "", d.change(a, func(*storage.Tx) (outcome, error) {
			return outcome{action: action, target: target, result: ErrDenied, detail: map[string]string{"account": by, "reason": "needs the role " + role}}, nil
		})
	}
	return by, nil
}

// ResendActivation mails a new activation code and cancels the old one.
// A security administrator does this when a code ran out or was
// discarded. The code goes to the account's own address and nowhere
// else.
func (d *Directory) ResendActivation(a kms.Actor, by, email string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	const action = "account.activation.resend"
	email, _, err := normEmail(email)
	if err != nil {
		return err
	}
	if by, err = d.admin(a, by, RoleSecurity, action, email); err != nil {
		return err
	}
	is, err := d.newActivation(a, email)
	if err != nil {
		return err
	}
	now := d.now().UTC()
	return d.change(as(a, by), func(tx *storage.Tx) (outcome, error) {
		out := outcome{action: action, target: email}
		acct, err := get[account](tx, storage.BucketAccounts, email)
		if err == ErrNotFound {
			out.result = ErrNotFound
			return out, nil
		} else if err != nil {
			return outcome{}, err
		}
		if acct.State != StateActivating {
			out.result = fmt.Errorf("%w: %s is not waiting for activation", ErrState, email)
			return out, nil
		}
		if err := putActivation(tx, acct, is); err != nil {
			return outcome{}, err
		}
		m := Mail{Kind: MailActivationCode, To: email, Name: acct.Name, Account: email, Code: is.code, TTL: ActivationTTL, At: now}
		if strings.HasPrefix(acct.Request, "R-") {
			// Followed with the application it belongs to, so that the
			// screen shows whether this code went out.
			m.Request = acct.Request
		}
		out.mails = []Mail{m}
		// The codes mailed before are void, and so is what is noted about
		// whether they arrived.
		if err := forgetCodes(tx, email); err != nil {
			return outcome{}, err
		}
		return out, put(tx, storage.BucketAccounts, email, acct)
	})
}

// Lock shuts an account at once. It is a step that closes, so a security
// administrator takes it alone, with a reason. A locked account's IP is
// no longer among the allowed ones, and approvals it gave to what is still
// waiting no longer count. The owner hears of it, and so does everybody
// who watches over the accounts: nobody is shut out quietly.
func (d *Directory) Lock(a kms.Actor, by, email, reason string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	const action = "account.lock"
	email, _, err := normEmail(email)
	if err != nil {
		return err
	}
	if reason, err = text("the reason", reason, 200, true); err != nil {
		return err
	}
	if by, err = d.admin(a, by, RoleSecurity, action, email); err != nil {
		return err
	}
	share := d.shareOf(email)
	return d.change(as(a, by), func(tx *storage.Tx) (outcome, error) {
		out := outcome{action: action, target: email, detail: map[string]string{"reason": reason}}
		acct, err := get[account](tx, storage.BucketAccounts, email)
		if err == ErrNotFound {
			out.result = ErrNotFound
			return out, nil
		} else if err != nil {
			return outcome{}, err
		}
		if acct.State == StateLocked {
			out.result = fmt.Errorf("%w: %s is locked already", ErrState, email)
			return out, nil
		}
		if out.result, err = mayLock(tx, acct, by); err != nil || out.result != nil {
			return out, err
		}
		acct.Before, acct.State, acct.LockReason = acct.State, StateLocked, reason
		if err := withdrawApprovals(tx, email, &out); err != nil {
			return outcome{}, err
		}
		m := Mail{Kind: MailShut, Name: acct.Name, Account: email, Reason: reason, By: []string{by}, At: d.now().UTC()}
		if err := tellWatchers(tx, m, email, &out); err != nil {
			return outcome{}, err
		}
		keepsShare(share, &out)
		// Whoever is logged in as this account is logged in no longer.
		ended, err := endSessions(tx, func(s *session) bool { return s.Email == email })
		if err != nil {
			return outcome{}, err
		}
		out.detail["sessions_ended"] = strconv.Itoa(ended)
		return out, put(tx, storage.BucketAccounts, email, acct)
	})
}

// mayLock says why an account cannot be locked, or nil. An approver must
// be left who can undo it, other than whoever locks: one administrator,
// or whoever has taken over that account, cannot shut everybody out. And
// an auditor must be left, who sees what is done.
func mayLock(tx *storage.Tx, acct *account, by string) (why, err error) {
	left := func(in func(*account) bool) (n int, err error) {
		err = each(tx, storage.BucketAccounts, "", func(_ string, o *account) error {
			if o.Email != acct.Email && in(o) {
				n++
			}
			return nil
		})
		return n, err
	}
	if acct.Approver {
		// While the first administrators set their accounts up, the ones
		// who have not done so yet count: one of them has to stay.
		n, err := left(func(o *account) bool {
			return o.Approver && o.Email != by && (o.usable() || !acct.usable() && o.State == StateActivating)
		})
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return invalidAs("last.approver", "besides %s no approver would be left who could unlock it", by), nil
		}
	}
	if hasRole(RoleAuditor)(acct) {
		n, err := left(func(o *account) bool {
			return hasRole(RoleAuditor)(o) && (o.usable() || !acct.usable() && o.State == StateActivating)
		})
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return invalidAs("last."+RoleAuditor, "%s is the only auditor left; nobody would be watching", acct.Email), nil
		}
	}
	return nil, nil
}

// withdrawApprovals takes back the approvals an account gave to whatever
// is still waiting: it was locked, set up anew, or lost the right. What an
// approver who can no longer approve said yes to needs another's yes.
func withdrawApprovals(tx *storage.Tx, email string, out *outcome) error {
	without := func(in []Approval) []Approval {
		var keep []Approval
		for _, ap := range in {
			if ap.By != email {
				keep = append(keep, ap)
			}
		}
		return keep
	}
	var ids []string
	err := each(tx, storage.BucketRequests, "R-", func(key string, r *request) error {
		keep := without(r.Approvals)
		if r.State != ReqPending || len(keep) == len(r.Approvals) {
			return nil
		}
		r.Approvals = keep
		ids = append(ids, r.ID)
		return put(tx, storage.BucketRequests, key, r)
	})
	if err != nil {
		return err
	}
	err = each(tx, storage.BucketChanges, "C-", func(key string, c *change) error {
		keep := without(c.Approvals)
		if c.State != ReqPending || len(keep) == len(c.Approvals) {
			return nil
		}
		c.Approvals = keep
		ids = append(ids, c.ID)
		return put(tx, storage.BucketChanges, key, c)
	})
	if len(ids) > 0 {
		out.detail["approvals_withdrawn"] = strings.Join(ids, " ")
	}
	return err
}

// tellWatchers sends the mail to the account it is about and to everybody
// in use who watches over the accounts: approvers, security administrators
// and auditors.
func tellWatchers(tx *storage.Tx, m Mail, subject string, out *outcome) error {
	return each(tx, storage.BucketAccounts, "", func(_ string, o *account) error {
		if o.Email == subject || o.usable() && (o.Approver || hasRole(RoleSecurity)(o) || hasRole(RoleAuditor)(o)) {
			m.To = o.Email
			out.mails = append(out.mails, m)
		}
		return nil
	})
}

// Unlock opens an account a security administrator locked. Locking shuts
// something and one administrator may do it at once; unlocking opens
// something, so it takes the approval of one approver, who proves who
// they are with a fresh OTP. Nobody unlocks their own account. The
// account goes back to the state it was locked in, and its count of
// wrong tries starts again. One that was still waiting for activation is
// mailed a new code.
func (d *Directory) Unlock(a kms.Actor, approver, otp, email string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	const action = "account.unlock"
	email, _, err := normEmail(email)
	if err != nil {
		return err
	}
	who, step, err := d.reauth(a, approver, otp, action, email, func(acct *account) bool { return acct.Approver && acct.Email != email })
	if err != nil {
		return err
	}
	is, err := d.codeToOpen(a, email)
	if err != nil {
		return err
	}
	return d.change(as(a, who.Email), func(tx *storage.Tx) (outcome, error) {
		now := d.now().UTC()
		out := outcome{action: action, target: email, detail: map[string]string{"by": who.Email}}
		if err := accepted(tx, who.Email, step, AuthEvent{At: now, What: action, About: email, How: "otp", From: a.From}); err != nil {
			return outcome{}, err
		}
		acct, err := get[account](tx, storage.BucketAccounts, email)
		if err == ErrNotFound {
			out.result = ErrNotFound
			return out, nil
		} else if err != nil {
			return outcome{}, err
		}
		locked := acct.State == StateLocked
		if out.result, err = open(tx, acct, is, now, &out); err != nil || out.result != nil {
			return out, err
		}
		out.mails = append(out.mails, Mail{Kind: MailDecided, To: who.Email, Account: email, Result: DecidedUnlock, At: now})
		if locked {
			m := Mail{Kind: MailOpened, Name: acct.Name, Account: email, By: []string{who.Email}, At: now}
			if err := tellWatchers(tx, m, email, &out); err != nil {
				return outcome{}, err
			}
		}
		return out, put(tx, storage.BucketAccounts, email, acct)
	})
}

// codeToOpen makes the activation code ready that opening the account
// takes, if it was locked before it was activated. What needs the key
// node's keys is done before the store is locked for the change.
func (d *Directory) codeToOpen(a kms.Actor, email string) (is issued, err error) {
	waiting := false
	err = d.store.View(func(tx *storage.Tx) error {
		acct, err := get[account](tx, storage.BucketAccounts, email)
		if err == ErrNotFound {
			return nil
		} else if err != nil {
			return err
		}
		waiting = acct.State == StateLocked && acct.Before == StateActivating
		return nil
	})
	if err != nil || !waiting {
		return issued{}, err
	}
	return d.newActivation(a, email)
}

// open undoes a lock, whoever or whatever set it. The first result says
// why there is nothing to open. is comes from codeToOpen.
func open(tx *storage.Tx, acct *account, is issued, now time.Time, out *outcome) (why, err error) {
	wasShut, err := forgetGuesses(tx, acct.Email, now)
	if err != nil {
		return nil, err
	}
	switch {
	case acct.State != StateLocked && (wasShut || acct.lockedAt(now)):
		out.detail["locked_for"] = "wrong tries"
		acct.Failures, acct.LockedUntil = 0, time.Time{}
		return nil, nil
	case acct.State != StateLocked:
		return fmt.Errorf("%w: %s is not locked", ErrState, acct.Email), nil
	case acct.Before == StateActivating:
		// The code it was mailed before has been about while the account
		// was locked, and may be why it was. It gets another.
		if is.id == "" {
			return nil, fmt.Errorf("account: no activation code was made ready for %s", acct.Email)
		}
		if err := putActivation(tx, acct, is); err != nil {
			return nil, err
		}
		if err := forgetCodes(tx, acct.Email); err != nil {
			return nil, err
		}
		out.mails = append(out.mails, Mail{Kind: MailActivationCode, To: acct.Email, Name: acct.Name, Account: acct.Email, Code: is.code, TTL: ActivationTTL, At: now})
	case acct.Before != StateActivated && acct.Before != StateActive:
		// A lock always remembers the state before it. One that does not is
		// not opened on a guess.
		return fmt.Errorf("%w: it is not known what %s was before it was locked", ErrState, acct.Email), nil
	}
	out.detail["locked_for"] = acct.LockReason
	acct.State, acct.Before, acct.LockReason = acct.Before, "", ""
	acct.Failures, acct.LockedUntil = 0, time.Time{}
	return nil, nil
}

// sourceOf takes the address a person connects from, as the node that
// passes the request on saw it. An address that cannot be read is no
// address.
func sourceOf(s string) string {
	ip, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	return ip.Unmap().WithZone("").String()
}

// LoginStart is the first step of a login: mail address and password.
// When both are right, a code is mailed to the address.
//
// It always returns a ticket for the second step, right or wrong, known
// address or not, and takes the same steps to get there: what it returns
// and how long it takes say nothing about the account. Through the
// console door an account logs in only from the IP it was approved with.
//
// What it does say is ErrTooMany, to an address that began many logins
// and finished none; that says something about the address only.
func (d *Directory) LoginStart(a kms.Actor, door, email, password, source string) (string, error) {
	const action = "account.login.password"
	if door != DoorPortal && door != DoorConsole {
		return "", invalid("%q is not a way in", door)
	}
	src := sourceOf(source)
	a.From = src
	// What was typed as the address goes into the record only if it is
	// one. People type passwords into the wrong box.
	target := "(not a mail address)"
	if addr, _, err := normEmail(email); err == nil {
		email, target = addr, addr
	} else {
		email = ""
	}
	raw, err := d.random(32)
	if err != nil {
		return "", err
	}
	tk := hex.EncodeToString(raw)
	code, err := d.digits(6)
	if err != nil {
		return "", err
	}
	cipher, err := d.seal(a, "login-code", keyOf(tk), []byte(code))
	if err != nil {
		return "", err
	}

	// Working a password through takes a tenth of a second and 64 MiB, on
	// purpose. It is done without the lock, so that logins, which anybody
	// on the network can begin, do not hold up approvals, sessions and
	// firewalls. What was true before it is looked at again after it.
	used, done, err := d.beginLogin(a, action, door, email, src)
	if err != nil {
		return "", err
	}
	defer done()
	// One thing is opened with the key and one password is worked
	// through, whatever was found.
	var stored []byte
	if used != "" {
		stored, err = d.open(a, "password", email, used)
	} else {
		var spare []byte
		spare, err = d.open(a, "login-code", keyOf(tk), cipher)
		wipe(spare)
	}
	if err != nil {
		return "", err
	}
	defer wipe(stored)
	if !d.hashing[door].enter() {
		return "", d.refuse(a, action, "", "too many logins at once", ErrTooMany)
	}
	right := d.checkPassword(stored, password)
	d.hashing[door].leave()

	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now().UTC()
	err = d.change(a, func(tx *storage.Tx) (outcome, error) {
		out := outcome{action: action, target: target, detail: map[string]string{"door": door, "from": src}}
		// Whoever sends many guesses at once has them judged one after the
		// other here, each knowing what became of those before it.
		here, err := placeOf(tx, email, src, now)
		if err != nil {
			return outcome{}, err
		}
		if shut, err := sourceShut(tx, door, here, now); err != nil {
			return outcome{}, err
		} else if shut {
			out.detail["reason"] = "too many logins begun from the address"
			out.result = ErrTooMany
			return out, nil
		}
		acct, why, err := mayBegin(tx, door, email, src, now)
		if err != nil {
			return outcome{}, err
		}
		t := ticket{Door: door, Code: cipher, CodeExpires: now.Add(LoginCodeTTL), Sends: 1, Source: src}
		switch {
		case why != "":
			out.denied = true
			out.detail["reason"] = why
		case acct.Password != used:
			// Changed since it was looked at. Neither right nor wrong can
			// be said of the password that is in use now.
			out.denied = true
			out.detail["reason"] = "the password was changed meanwhile"
		case !right:
			out.denied = true
			out.detail["reason"] = "wrong password"
			if err := wrongPassword(tx, email, door, src, now, &out); err != nil {
				return outcome{}, err
			}
		default:
			t.Email = email
			out.mails = []Mail{{Kind: MailLoginCode, To: email, Account: email, Code: code, TTL: LoginCodeTTL, At: now}}
		}
		if err := begun(tx, door, here, now, &out); err != nil {
			return outcome{}, err
		}
		return out, put(tx, storage.BucketAcctAux, auxTicket+keyOf(tk), t)
	})
	if err != nil {
		return "", err
	}
	return tk, nil
}

// beginLogin takes a login in, or refuses the address it comes from. It
// returns the stored password of the account, if there is one, and what
// to call when the login has been judged. Logins that have not been count
// against their address like those that have: otherwise a thousand sent at
// once would all be taken in before the first is counted.
func (d *Directory) beginLogin(a kms.Actor, action, door, email, src string) (stored string, done func(), err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now().UTC()
	from, full := "", false
	err = d.store.View(func(tx *storage.Tx) error {
		here, err := placeOf(tx, email, src, now)
		if err != nil {
			return err
		}
		from = sourceKey(door, here)
		t, err := tallyOf(tx, from, now)
		if err != nil {
			return err
		}
		n := t.Count
		if now.Sub(t.Since) >= LockFor {
			n = 0
		}
		full = t.shut(now) || n+d.begun[from] >= SourceLogins
		acct, err := get[account](tx, storage.BucketAccounts, email)
		if err == ErrNotFound {
			return nil
		} else if err != nil {
			return err
		}
		stored = acct.Password
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	if full {
		return "", nil, d.refuse(a, action, "", "too many logins begun from the address", ErrTooMany)
	}
	d.begun[from]++
	return stored, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.begun[from]--; d.begun[from] <= 0 {
			delete(d.begun, from)
		}
	}, nil
}

// placeOf is what the address of a login is counted as: see place.
func placeOf(tx *storage.Tx, email, src string, now time.Time) (string, error) {
	acct, err := get[account](tx, storage.BucketAccounts, email)
	if err != nil && err != ErrNotFound {
		return "", err
	}
	return place(acct, src, now), nil
}

func sourceShut(tx *storage.Tx, door, from string, now time.Time) (bool, error) {
	t, err := tallyOf(tx, sourceKey(door, from), now)
	return err == nil && t.shut(now), err
}

// mayBegin says why nobody logs in to the account through the door from
// the address, whatever the password. The account is nil if there is none.
func mayBegin(tx *storage.Tx, door, email, src string, now time.Time) (acct *account, why string, err error) {
	acct, err = get[account](tx, storage.BucketAccounts, email)
	if err == ErrNotFound {
		return nil, "no such account", nil
	} else if err != nil {
		return nil, "", err
	}
	shut, err := acct.shutTo(tx, door, src, now)
	switch {
	case err != nil:
		return nil, "", err
	case !acct.usable():
		why = "the account is " + acct.State
	case acct.lockedAt(now):
		why = "locked after wrong tries"
	case shut:
		why = "the address is shut after wrong passwords"
	case src == "":
		why = "no source address"
	case door == DoorConsole && src != acct.IP:
		why = "not the account's IP"
	case door == DoorConsole && !consoleRole(acct):
		why = "no role for the console"
	}
	return acct, why, nil
}

// LoginResend mails a new login code for a ticket.
func (d *Directory) LoginResend(a kms.Actor, tk, source string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	code, err := d.digits(6)
	if err != nil {
		return err
	}
	cipher, err := d.seal(a, "login-code", keyOf(tk), []byte(code))
	if err != nil {
		return err
	}
	now := d.now().UTC()
	a.From = sourceOf(source)
	key := auxTicket + keyOf(tk)
	return d.change(a, func(tx *storage.Tx) (outcome, error) {
		out := outcome{action: "account.login.resend"}
		t, err := get[ticket](tx, storage.BucketAcctAux, key)
		if err == ErrNotFound || (err == nil && (!now.Before(t.CodeExpires) || t.Source != sourceOf(source))) {
			out.result = ErrCode
			return out, nil
		} else if err != nil {
			return outcome{}, err
		}
		out.target = t.Email
		if t.Sends >= CodeSends {
			out.result = ErrTooMany
			return out, nil
		}
		t.Sends++
		t.Code, t.CodeExpires = cipher, now.Add(LoginCodeTTL)
		if t.Email != "" {
			out.mails = []Mail{{Kind: MailLoginCode, To: t.Email, Account: t.Email, Code: code, TTL: LoginCodeTTL, At: now}}
		}
		return out, put(tx, storage.BucketAcctAux, key, t)
	})
}

// LoginFinish is the second step: the OTP together with the code from
// the mail, or with a recovery code in its place when mail cannot be
// read. Both must be right, and a failure does not say which was wrong.
// It has to come through the door and from the address the first step
// came from.
func (d *Directory) LoginFinish(a kms.Actor, door, tk, otp, mailCode, recovery, source string) (Identity, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	const action = "account.login"
	if (mailCode == "") == (recovery == "") {
		return Identity{}, invalid("give the mail code or a recovery code, one of the two")
	}
	a.From = sourceOf(source)
	how := "otp+mail"
	if mailCode == "" {
		how = "otp+recovery"
	}
	key := auxTicket + keyOf(tk)
	var t *ticket
	var acct *account
	err := d.store.View(func(tx *storage.Tx) (err error) {
		if t, err = get[ticket](tx, storage.BucketAcctAux, key); err != nil || t.Email == "" {
			return err
		}
		acct, err = get[account](tx, storage.BucketAccounts, t.Email)
		return err
	})
	now := d.now().UTC()
	switch {
	case err == ErrNotFound:
		return Identity{}, d.refuse(a, action, "", "no such ticket", ErrCode)
	case err != nil:
		return Identity{}, err
	case !now.Before(t.CodeExpires):
		return Identity{}, d.refuse(a, action, t.Email, "the ticket ran out", ErrCode)
	case t.Door != door:
		return Identity{}, d.refuse(a, action, t.Email, "not through the door the login began at", ErrCode)
	case t.Source == "" || t.Source != sourceOf(source):
		return Identity{}, d.refuse(a, action, t.Email, "not from the address the login began at", ErrCode)
	}
	if t.Email == "" {
		// Nothing can come of this ticket. Two things are opened with the
		// key all the same, as for a ticket something can come of.
		for i := 0; i < 2; i++ {
			spare, err := d.open(a, "login-code", keyOf(tk), t.Code)
			if err != nil {
				return Identity{}, err
			}
			wipe(spare)
		}
		return Identity{}, d.refuse(a, action, "", "the first step had failed", ErrCode)
	}
	if !acct.usable() || acct.lockedAt(now) || (door == DoorConsole && (!consoleRole(acct) || t.Source != acct.IP)) {
		return Identity{}, d.refuse(a, action, t.Email, "the account cannot log in now", ErrCode)
	}
	seed, err := d.open(a, "otp", acct.Email, acct.OTP)
	if err != nil {
		return Identity{}, err
	}
	defer wipe(seed)
	// Both halves are worked out before either is judged.
	step, otpOK := matchOTP(seed, strings.TrimSpace(otp), now, acct.OTPStep)
	second := false
	var left []string
	switch {
	case mailCode != "":
		want, err := d.open(a, "login-code", keyOf(tk), t.Code)
		if err != nil {
			return Identity{}, err
		}
		second = same(string(want), strings.TrimSpace(mailCode))
		wipe(want)
	case acct.Recovery == "":
		spare, err := d.open(a, "login-code", keyOf(tk), t.Code)
		if err != nil {
			return Identity{}, err
		}
		wipe(spare)
	default:
		raw, err := d.open(a, "recovery", acct.Email, acct.Recovery)
		if err != nil {
			return Identity{}, err
		}
		var codes []string
		err = json.Unmarshal(raw, &codes)
		wipe(raw)
		if err != nil {
			return Identity{}, fmt.Errorf("account: the stored recovery codes are unreadable: %w", err)
		}
		typed := tidyCode(recovery)
		for _, c := range codes {
			if !second && same(c, typed) {
				second = true
			} else {
				left = append(left, c)
			}
		}
	}
	if !otpOK || !second {
		return Identity{}, d.failed(a, acct.Email, action, acct.Email, how, "wrong OTP or code")
	}
	usedRecovery := mailCode == ""
	rcCipher := acct.Recovery
	if usedRecovery {
		if rcCipher, err = d.sealRecovery(a, acct.Email, left); err != nil {
			return Identity{}, err
		}
	}
	var id Identity
	err = d.change(as(a, acct.Email), func(tx *storage.Tx) (outcome, error) {
		if err := accepted(tx, acct.Email, step, AuthEvent{At: now, What: action, How: how, From: a.From}); err != nil {
			return outcome{}, err
		}
		acct, err := get[account](tx, storage.BucketAccounts, acct.Email)
		if err != nil {
			return outcome{}, err
		}
		out := outcome{action: action, target: acct.Email, detail: map[string]string{"door": t.Door, "from": t.Source}}
		first := acct.State == StateActivated
		if first {
			acct.State = StateActive
			out.detail["note"] = "first login"
		}
		if usedRecovery {
			acct.Recovery, acct.RecoveryLeft = rcCipher, len(left)
			out.detail["second"] = "recovery code"
			out.detail["recovery_left"] = strconv.Itoa(len(left))
		}
		acct.LastLogin = now
		if err := finished(tx, acct, t.Door, t.Source, now); err != nil {
			return outcome{}, err
		}
		token, err := d.newSession(tx, acct, t.Door, t.Source, now, &out)
		if err != nil {
			return outcome{}, err
		}
		id = Identity{Door: t.Door, Email: acct.Email, Name: acct.Name, Roles: append([]string{}, acct.Roles...),
			Approver: acct.Approver, IP: acct.IP, FirstLogin: first, Session: token, Until: now.Add(SessionIdle)}
		if err := tx.Delete(storage.BucketAcctAux, key); err != nil {
			return outcome{}, err
		}
		return out, put(tx, storage.BucketAccounts, acct.Email, acct)
	})
	if err != nil {
		return Identity{}, err
	}
	return id, nil
}

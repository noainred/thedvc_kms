package account

import (
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// What a person sees and does about their own account, after a login:
// the mockup's "내 보안 설정" board. Every call takes the session, not a
// mail address: a node cannot ask about, or act on, an account nobody is
// logged in to.

// PendingOTPTTL is how long a new OTP can be registered after the
// current one was entered. An assumed value.
const PendingOTPTTL = 10 * time.Minute

// SelfInfo is an account as its owner sees it.
type SelfInfo struct {
	AccountInfo
	PasswordSet time.Time
	OTPSet      time.Time
	RecoverySet time.Time
	Recent      []AuthEvent  // newest first
	Changes     []ChangeInfo // those it asked for and those about it, newest first
}

// SeesPeople reports whether the person may read the lists of accounts,
// applications and changes. They hold names, phone numbers and
// addresses: they are for those who decide, those who manage accounts
// and those who audit. An assumed rule.
func (id Identity) SeesPeople() bool {
	if id.Approver {
		return true
	}
	for _, r := range id.Roles {
		if r == RoleSecurity || r == RoleAuditor {
			return true
		}
	}
	return false
}

// Reader checks a session and that its owner may read the lists about
// people. what names the list, for the record of a refusal.
func (d *Directory) Reader(a kms.Actor, door, token, source, what string) (Identity, error) {
	id, err := d.Session(a, door, token, source)
	if err != nil {
		return Identity{}, err
	}
	if door != DoorConsole || !id.SeesPeople() {
		a.From = sourceOf(source)
		d.mu.Lock()
		defer d.mu.Unlock()
		return Identity{}, d.refuse(as(a, id.Email), "account.read", what, "not an approver, a security administrator or an auditor at the console", ErrDenied)
	}
	return id, nil
}

// Self returns the account a session belongs to.
func (d *Directory) Self(a kms.Actor, door, token, source string) (SelfInfo, error) {
	id, err := d.Session(a, door, token, source)
	if err != nil {
		return SelfInfo{}, err
	}
	var out SelfInfo
	err = d.store.View(func(tx *storage.Tx) error {
		acct, err := get[account](tx, storage.BucketAccounts, id.Email)
		if err != nil {
			return err
		}
		out = SelfInfo{AccountInfo: acct.info(), PasswordSet: acct.PasswordSet, OTPSet: acct.OTPSet, RecoverySet: acct.RecoverySet}
		for i := len(acct.Recent) - 1; i >= 0; i-- {
			out.Recent = append(out.Recent, acct.Recent[i])
		}
		return nil
	})
	if err != nil {
		return SelfInfo{}, err
	}
	all, err := d.Changes()
	if err != nil {
		return SelfInfo{}, err
	}
	for _, c := range all {
		if c.By == id.Email || c.Subject == id.Email {
			c.Warnings = nil // for the approvers: one says that another account uses the address
			out.Changes = append(out.Changes, c)
		}
	}
	return out, nil
}

// OTPStart begins the registration of another authenticator app. It
// takes an OTP of the current one: a session alone must not be enough to
// replace what the next login is proved with. The current OTP stays good
// until OTPFinish.
func (d *Directory) OTPStart(a kms.Actor, door, token, source, otp string) (Activation, error) {
	id, err := d.Session(a, door, token, source)
	if err != nil {
		return Activation{}, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	const action = "account.otp.start"
	a.From = sourceOf(source)
	who, step, err := d.reauth(a, id.Email, otp, action, id.Email, func(*account) bool { return true })
	if err != nil {
		return Activation{}, err
	}
	seed, err := d.random(seedBytes)
	if err != nil {
		return Activation{}, err
	}
	defer wipe(seed)
	cipher, err := d.seal(a, "otp-pending", who.Email, seed)
	if err != nil {
		return Activation{}, err
	}
	now := d.now().UTC()
	err = d.change(as(a, who.Email), func(tx *storage.Tx) (outcome, error) {
		if err := accepted(tx, who.Email, step, AuthEvent{At: now, What: action, How: "otp", From: a.From}); err != nil {
			return outcome{}, err
		}
		acct, err := get[account](tx, storage.BucketAccounts, who.Email)
		if err != nil {
			return outcome{}, err
		}
		acct.PendingOTP, acct.PendingUntil, acct.PendingBy, acct.PendingTries = cipher, now.Add(PendingOTPTTL), keyOf(token), 0
		return outcome{action: action, target: who.Email}, put(tx, storage.BucketAccounts, who.Email, acct)
	})
	if err != nil {
		return Activation{}, err
	}
	return Activation{Email: who.Email, URI: otpURI(d.issuer, who.Email, seed)}, nil
}

// OTPFinish takes a code of the new app and puts it in the place of the
// old one. Only the session that began it can finish it. The account's
// other sessions end: they were opened with the OTP that is no longer
// good.
func (d *Directory) OTPFinish(a kms.Actor, door, token, source, otp string) error {
	id, err := d.Session(a, door, token, source)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	const action = "account.otp.change"
	a.From = sourceOf(source)
	var acct *account
	if err := d.store.View(func(tx *storage.Tx) (err error) {
		acct, err = get[account](tx, storage.BucketAccounts, id.Email)
		return err
	}); err != nil {
		return err
	}
	now := d.now().UTC()
	if !acct.usable() || acct.PendingOTP == "" || !now.Before(acct.PendingUntil) || !same(acct.PendingBy, keyOf(token)) {
		return d.refuse(as(a, id.Email), action, id.Email, "no new OTP is being registered in this session", ErrState)
	}
	seed, err := d.open(a, "otp-pending", acct.Email, acct.PendingOTP)
	if err != nil {
		return err
	}
	defer wipe(seed)
	step, ok := matchOTP(seed, strings.TrimSpace(otp), now, 0)
	if !ok {
		// The person is known; it is the new app that is not set up right.
		// That does not count towards the lock, but the seed is not left
		// open to guesses either.
		return d.change(as(a, id.Email), func(tx *storage.Tx) (outcome, error) {
			out := outcome{action: action, target: id.Email, result: ErrCode, detail: map[string]string{"reason": "wrong OTP of the new app"}}
			acct, err := get[account](tx, storage.BucketAccounts, id.Email)
			if err != nil {
				return outcome{}, err
			}
			if acct.PendingTries++; acct.PendingTries >= CodeTries {
				acct.PendingOTP, acct.PendingBy = "", ""
				out.detail["note"] = "too many wrong codes; the new OTP is discarded"
			}
			return out, put(tx, storage.BucketAccounts, id.Email, acct)
		})
	}
	cipher, err := d.seal(a, "otp", acct.Email, seed)
	if err != nil {
		return err
	}
	return d.change(as(a, id.Email), func(tx *storage.Tx) (outcome, error) {
		acct, err := get[account](tx, storage.BucketAccounts, id.Email)
		if err != nil {
			return outcome{}, err
		}
		acct.OTP, acct.OTPStep, acct.OTPSet = cipher, step, now
		acct.PendingOTP, acct.PendingBy, acct.PendingUntil, acct.PendingTries = "", "", time.Time{}, 0
		acct.note(AuthEvent{At: now, What: action, How: "otp", From: a.From, OK: true})
		if err := endOthers(tx, id.Email, token); err != nil {
			return outcome{}, err
		}
		out := outcome{action: action, target: id.Email}
		out.mails = []Mail{{Kind: MailOTPChanged, To: id.Email, Name: acct.Name, Account: id.Email, At: now}}
		return out, put(tx, storage.BucketAccounts, id.Email, acct)
	})
}

// endOthers ends every session of an account but the one with the token.
func endOthers(tx *storage.Tx, email, token string) error {
	mine := auxSession + keyOf(token)
	return each(tx, storage.BucketAcctAux, auxSession, func(key string, s *session) error {
		if s.Email != email || key == mine {
			return nil
		}
		return tx.Delete(storage.BucketAcctAux, key)
	})
}

// ChangePassword puts another password in the place of the one in use.
// It takes the current one and an OTP: neither a browser left open nor a
// password somebody else has come to know is enough. A wrong password
// counts towards the lock as it does at a login, and the OTP that came
// with it is used up. The account's other sessions end, and logins that
// got as far as the second step with the old password are void.
func (d *Directory) ChangePassword(a kms.Actor, door, token, source, current, next, otp string) error {
	id, err := d.Session(a, door, token, source)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	const action = "account.password.change"
	a.From = sourceOf(source)
	if err := CheckPassword(next); err != nil {
		return err
	}
	if next == current {
		return invalidAs("password.same", "the new password is the one in use")
	}
	who, step, err := d.reauth(a, id.Email, otp, action, id.Email, func(*account) bool { return true })
	if err != nil {
		return err
	}
	stored, err := d.open(a, "password", who.Email, who.Password)
	if err != nil {
		return err
	}
	right := d.checkPassword(stored, current)
	wipe(stored)
	now := d.now().UTC()
	if !right {
		return d.change(a, func(tx *storage.Tx) (outcome, error) {
			acct, err := get[account](tx, storage.BucketAccounts, who.Email)
			if err != nil {
				return outcome{}, err
			}
			acct.OTPStep = step
			if err := put(tx, storage.BucketAccounts, who.Email, acct); err != nil {
				return outcome{}, err
			}
			out := outcome{action: action, target: who.Email, result: ErrCode, detail: map[string]string{"account": who.Email, "reason": "wrong current password"}}
			return out, countFailure(tx, who.Email, AuthEvent{At: now, What: action, How: "password", From: a.From}, &out)
		})
	}
	hash, err := d.hashPassword(next)
	if err != nil {
		return err
	}
	defer wipe(hash)
	cipher, err := d.seal(a, "password", who.Email, hash)
	if err != nil {
		return err
	}
	return d.change(as(a, who.Email), func(tx *storage.Tx) (outcome, error) {
		if err := accepted(tx, who.Email, step, AuthEvent{At: now, What: action, How: "password+otp", From: a.From}); err != nil {
			return outcome{}, err
		}
		acct, err := get[account](tx, storage.BucketAccounts, who.Email)
		if err != nil {
			return outcome{}, err
		}
		acct.Password, acct.PasswordSet = cipher, now
		if err := endOthers(tx, who.Email, token); err != nil {
			return outcome{}, err
		}
		if err := each(tx, storage.BucketAcctAux, auxTicket, func(key string, t *ticket) error {
			if t.Email != who.Email {
				return nil
			}
			return tx.Delete(storage.BucketAcctAux, key)
		}); err != nil {
			return outcome{}, err
		}
		out := outcome{action: action, target: who.Email}
		out.mails = []Mail{{Kind: MailPassword, To: who.Email, Name: acct.Name, Account: who.Email, At: now}}
		return out, put(tx, storage.BucketAccounts, who.Email, acct)
	})
}

// NewRecoveryCodes makes new recovery codes and cancels the old ones. It
// takes an OTP, and returns the codes, which are shown this once.
func (d *Directory) NewRecoveryCodes(a kms.Actor, door, token, source, otp string) ([]string, error) {
	id, err := d.Session(a, door, token, source)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	const action = "account.recovery.new"
	a.From = sourceOf(source)
	who, step, err := d.reauth(a, id.Email, otp, action, id.Email, func(*account) bool { return true })
	if err != nil {
		return nil, err
	}
	shown, cipher, err := d.recoveryCodes(a, who.Email)
	if err != nil {
		return nil, err
	}
	now := d.now().UTC()
	err = d.change(as(a, who.Email), func(tx *storage.Tx) (outcome, error) {
		if err := accepted(tx, who.Email, step, AuthEvent{At: now, What: action, How: "otp", From: a.From}); err != nil {
			return outcome{}, err
		}
		acct, err := get[account](tx, storage.BucketAccounts, who.Email)
		if err != nil {
			return outcome{}, err
		}
		acct.Recovery, acct.RecoveryLeft, acct.RecoverySet = cipher, len(shown), now
		out := outcome{action: action, target: who.Email}
		out.mails = []Mail{{Kind: MailRecoveryNew, To: who.Email, Name: acct.Name, Account: who.Email, At: now}}
		return out, put(tx, storage.BucketAccounts, who.Email, acct)
	})
	if err != nil {
		return nil, err
	}
	return shown, nil
}

// recoveryCodes makes a set of recovery codes, as they are shown and as
// they are stored.
func (d *Directory) recoveryCodes(a kms.Actor, email string) (shown []string, cipher string, err error) {
	var plain []string
	for i := 0; i < RecoveryCodes; i++ {
		rc, err := d.letters(10)
		if err != nil {
			return nil, "", err
		}
		shown, plain = append(shown, group(rc)), append(plain, rc)
	}
	cipher, err = d.sealRecovery(a, email, plain)
	return shown, cipher, err
}

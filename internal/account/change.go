package account

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// A change is a request to alter an account that exists. Like an
// application it waits for approvers, each of whom proves who they are
// with a fresh OTP, and it takes effect in the same store transaction
// as the approval that completes it.
//
// Three rules hold for every kind. Whoever asks proves who they are with
// a fresh OTP: a session alone, which could have been taken over, does
// not start a change. Whoever asked does not approve it. And the account
// a change is about does not approve it either: nobody decides on their
// own roles, their own approval right or their own MFA.

// Kinds of change, as on the mockup's "계정 · 권한 결재" board.
const (
	ChangeIP       = "ip"        // 접속 IP 변경: asked for by the account itself, one approver
	ChangeRoles    = "roles"     // 역할 추가 · 변경: asked for by a security administrator, two
	ChangeApprover = "approver"  // 결재 권한 부여 · 회수: the same
	ChangeMFAReset = "mfa-reset" // MFA 초기화: the same
)

// needFor is how many approvers a kind of change takes. The numbers are
// the mockup's, which calls them assumed.
func needFor(kind string) int {
	if kind == ChangeIP {
		return 1
	}
	return NeedApprovals
}

// Change is what is asked for.
type Change struct {
	Kind string
	// Subject is the mail address of the account to change. An IP change
	// is always about the account that asks.
	Subject string
	IP      string   // ChangeIP: the new address
	Roles   []string // ChangeRoles: every role the account is to hold afterwards
	Grant   bool     // ChangeApprover: true gives the approval right, false takes it
	Reason  string
}

type change struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	By      string `json:"by"`
	Reason  string `json:"reason"`
	State   string `json:"state"`
	Need    int    `json:"need"`

	IP       string   `json:"ip,omitempty"`
	OldIP    string   `json:"old_ip,omitempty"`
	Roles    []string `json:"roles,omitempty"`
	OldRoles []string `json:"old_roles,omitempty"`
	Grant    bool     `json:"grant,omitempty"`

	Created      time.Time  `json:"created"`
	Expires      time.Time  `json:"expires"`
	Closed       time.Time  `json:"closed,omitempty"`
	Approvals    []Approval `json:"approvals,omitempty"`
	RejectedBy   string     `json:"rejected_by,omitempty"`
	RejectReason string     `json:"reject_reason,omitempty"`
}

// ChangeInfo is a change as the approval screen shows it.
type ChangeInfo struct {
	ID           string
	Kind         string
	Subject      string
	SubjectName  string
	By           string
	Reason       string
	State        string
	Need         int
	IP, OldIP    string
	Roles        []string
	OldRoles     []string
	Grant        bool
	Created      time.Time
	Expires      time.Time
	Closed       time.Time
	Approvals    []Approval
	RejectedBy   string
	RejectReason string
	Warnings     []string   // on a waiting IP change, as on an application
	Mails        []Delivery // how its mails fared
}

// ChangeReceipt is what whoever asked is shown.
type ChangeReceipt struct {
	ID        string
	Need      int
	Expires   time.Time
	Approvers []Contact // who may decide it
}

const auxChangeCounter = "counter/change"

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	x, y := append([]string{}, a...), append([]string{}, b...)
	sort.Strings(x)
	sort.Strings(y)
	return strings.Join(x, ",") == strings.Join(y, ",")
}

// fits reports why the change cannot be made to the account as it is
// now, or nil. It is asked when the change is requested and again when
// the last approval comes in: days can lie between the two.
func (c *change) fits(tx *storage.Tx, subj *account) error {
	switch c.Kind {
	case ChangeIP:
		switch {
		case !subj.usable():
			return fmt.Errorf("%w: %s is not in use", ErrState, subj.Email)
		case subj.IP == c.IP:
			return fmt.Errorf("%w: that is the account's IP already", ErrState)
		}
	case ChangeRoles:
		if err := CheckRoles(c.Roles); err != nil {
			return err
		}
		if sameSet(subj.Roles, c.Roles) {
			return fmt.Errorf("%w: those are the account's roles already", ErrState)
		}
		// Without an auditor nobody watches; without a security
		// administrator nobody can ask for a role to be given again.
		for _, role := range []string{RoleAuditor, RoleSecurity} {
			// Whatever state the account is in: one that is locked now may
			// be the only one there is.
			if !hasRole(role)(subj) || hasRole(role)(&account{Roles: c.Roles}) {
				continue
			}
			others, err := countOthers(tx, subj.Email, hasRole(role))
			if err != nil {
				return err
			}
			if others == 0 {
				return invalidAs("last."+role, "%s is the only account in use with the role %s", subj.Email, role)
			}
		}
	case ChangeApprover:
		if subj.Approver == c.Grant {
			return fmt.Errorf("%w: the account's approval right is that already", ErrState)
		}
		if !c.Grant {
			others, err := countOthers(tx, subj.Email, func(o *account) bool { return o.Approver })
			if err != nil {
				return err
			}
			if others < MinApprovers {
				return invalidAs("last.approver", "at least %d people must hold the approval right", MinApprovers)
			}
		}
	case ChangeMFAReset:
		if !subj.usable() {
			// A reset puts the account back to waiting for activation. Done
			// to a locked account it would undo the lock.
			return fmt.Errorf("%w: only an account in use has its MFA reset", ErrState)
		}
	default:
		return invalidAs("kind", "%q is not a kind of change", c.Kind)
	}
	return nil
}

// countOthers counts the accounts in use, other than one, that match.
func countOthers(tx *storage.Tx, except string, match func(*account) bool) (int, error) {
	n := 0
	err := each(tx, storage.BucketAccounts, "", func(_ string, o *account) error {
		if o.Email != except && o.usable() && match(o) {
			n++
		}
		return nil
	})
	return n, err
}

// deciders lists the approvers who may decide a change: everyone who
// holds the approval right and can use it, without whoever asked and
// without the account it is about.
func deciders(tx *storage.Tx, c *change) ([]*account, error) {
	as, err := approvers(tx)
	if err != nil {
		return nil, err
	}
	out := as[:0:0]
	for _, ap := range as {
		if ap.Email != c.By && ap.Email != c.Subject {
			out = append(out, ap)
		}
	}
	return out, nil
}

func (c *change) mail(kind, to string, subj *account) Mail {
	return Mail{Kind: kind, To: to, Name: subj.Name, Account: c.Subject, Request: c.ID, Change: c.Kind,
		Role: strings.Join(c.Roles, ","), Grant: c.Grant, Need: c.Need, By: []string{c.By}, At: c.Created, Expires: c.Expires}
}

// The mails of a change. None of them carries an IP: a mail that leaks
// does not show which addresses are let in.
func (c *change) receipt(subj *account, as []Contact) Mail {
	m := c.mail(MailChangeReceipt, c.By, subj)
	m.Approvers = as
	return m
}

func (c *change) ask(subj *account, to string) Mail {
	m := c.mail(MailChangeRequest, to, subj)
	m.Reason = c.Reason
	return m
}

func (c *change) notice(subj *account) Mail { return c.mail(MailChangeNotice, c.Subject, subj) }

func (c *change) result(subj *account, to string) Mail {
	m := c.mail(MailChangeResult, to, subj)
	m.Result, m.At, m.By = c.State, c.Closed, nil
	for _, ap := range c.Approvals {
		m.By = append(m.By, ap.By)
	}
	if c.State == ReqRejected {
		m.By, m.Reason = []string{c.RejectedBy}, c.RejectReason
	}
	return m
}

// results are the mails that say how a change ended: to whoever asked,
// and to the account it is about when that is someone else.
func (c *change) results(subj *account, tellSubject bool) []Mail {
	out := []Mail{c.result(subj, c.By)}
	if tellSubject && c.Subject != c.By {
		out = append(out, c.result(subj, c.Subject))
	}
	return out
}

// RequestChange files a change. by is who asks, proved by otp.
//
// Through the portal, which is open to any address, an account asks only
// about its own IP. What concerns other accounts is asked for at the
// console, from the PC the administrator was approved with.
func (d *Directory) RequestChange(a kms.Actor, door, by, otp string, in Change) (ChangeReceipt, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	const action = "account.change.request"
	by = strings.ToLower(strings.TrimSpace(by))
	subject := strings.ToLower(strings.TrimSpace(in.Subject))
	reason, err := text("the reason", in.Reason, 500, true)
	if err != nil {
		return ChangeReceipt{}, err
	}
	c := change{Kind: in.Kind, By: by, Reason: reason, State: ReqPending, Need: needFor(in.Kind)}
	allowed := hasRole(RoleSecurity)
	switch in.Kind {
	case ChangeIP:
		if subject != "" && subject != by {
			return ChangeReceipt{}, invalid("an IP change is asked for by the account itself")
		}
		subject = by
		if c.IP, err = checkIP(in.IP); err != nil {
			return ChangeReceipt{}, err
		}
		allowed = func(*account) bool { return true }
	case ChangeRoles:
		if err := CheckRoles(in.Roles); err != nil {
			return ChangeReceipt{}, err
		}
		c.Roles = append([]string{}, in.Roles...)
		sort.Strings(c.Roles)
	case ChangeApprover:
		c.Grant = in.Grant
	case ChangeMFAReset:
	default:
		return ChangeReceipt{}, invalidAs("kind", "%q is not a kind of change", in.Kind)
	}
	if subject, _, err = normEmail(subject); err != nil {
		return ChangeReceipt{}, err
	}
	c.Subject = subject
	if in.Kind != ChangeIP && door != DoorConsole {
		return ChangeReceipt{}, d.refuse(as(a, by), action, subject, "only at the console", ErrDenied)
	}
	who, step, err := d.reauth(a, by, otp, action, subject, allowed)
	if err != nil {
		return ChangeReceipt{}, err
	}
	now := d.now().UTC()
	var rcpt ChangeReceipt
	err = d.change(as(a, who.Email), func(tx *storage.Tx) (outcome, error) {
		out := outcome{action: action, target: subject, detail: map[string]string{"kind": c.Kind, "by": who.Email}}
		if err := accepted(tx, who.Email, step, AuthEvent{At: now, What: action, About: subject, How: "otp", From: a.From}); err != nil {
			return outcome{}, err
		}
		subj, err := get[account](tx, storage.BucketAccounts, subject)
		if err == ErrNotFound {
			out.result = ErrNotFound
			return out, nil
		} else if err != nil {
			return outcome{}, err
		}
		if why := c.fits(tx, subj); why != nil {
			out.result = why
			return out, nil
		}
		waiting := false
		err = each(tx, storage.BucketChanges, "C-", func(_ string, o *change) error {
			waiting = waiting || (o.State == ReqPending && now.Before(o.Expires) && o.Kind == c.Kind && o.Subject == subject)
			return nil
		})
		if err != nil {
			return outcome{}, err
		}
		if waiting {
			out.result = fmt.Errorf("%w: a change of this kind is waiting for %s already", ErrState, subject)
			return out, nil
		}
		as, err := deciders(tx, &c)
		if err != nil {
			return outcome{}, err
		}
		if len(as) < c.Need {
			out.result = invalidAs("approvers", "%d approver(s) are needed besides who asks and the account it is about; there are %d", c.Need, len(as))
			return out, nil
		}
		n := 0
		if cnt, err := get[int](tx, storage.BucketAcctAux, auxChangeCounter); err == nil {
			n = *cnt
		} else if err != ErrNotFound {
			return outcome{}, err
		}
		n++
		if err := put(tx, storage.BucketAcctAux, auxChangeCounter, n); err != nil {
			return outcome{}, err
		}
		c.ID = fmt.Sprintf("C-%04d", n)
		c.Created, c.Expires = now, now.Add(RequestTTL)
		c.OldIP, c.OldRoles = subj.IP, append([]string{}, subj.Roles...)
		out.target = c.ID
		out.detail["account"] = subject
		c.describe(out.detail)
		out.mails = append(out.mails, c.receipt(subj, contacts(as)))
		for _, ap := range as {
			out.mails = append(out.mails, c.ask(subj, ap.Email))
		}
		if subject != who.Email {
			// The account learns that someone asked for its roles or its MFA
			// to be changed before anyone decides it.
			out.mails = append(out.mails, c.notice(subj))
		}
		rcpt = ChangeReceipt{ID: c.ID, Need: c.Need, Expires: c.Expires, Approvers: contacts(as)}
		return out, put(tx, storage.BucketChanges, c.ID, c)
	})
	if err != nil {
		return ChangeReceipt{}, err
	}
	return rcpt, nil
}

// describe writes what the change asks for into an audit record.
func (c *change) describe(detail map[string]string) {
	switch c.Kind {
	case ChangeIP:
		detail["ip"] = c.OldIP + " -> " + c.IP
	case ChangeRoles:
		detail["roles"] = strings.Join(c.OldRoles, "+") + " -> " + strings.Join(c.Roles, "+")
	case ChangeApprover:
		detail["approver"] = strconv.FormatBool(c.Grant)
	}
}

func (d *Directory) changeInfo(tx *storage.Tx, c *change, mails map[string][]Delivery) (ChangeInfo, error) {
	info := ChangeInfo{ID: c.ID, Kind: c.Kind, Subject: c.Subject, By: c.By, Reason: c.Reason, State: c.State, Need: c.Need,
		IP: c.IP, OldIP: c.OldIP, Roles: append([]string{}, c.Roles...), OldRoles: append([]string{}, c.OldRoles...), Grant: c.Grant,
		Created: c.Created, Expires: c.Expires, Closed: c.Closed, Approvals: append([]Approval{}, c.Approvals...),
		RejectedBy: c.RejectedBy, RejectReason: c.RejectReason, Mails: mails[c.ID]}
	if subj, err := get[account](tx, storage.BucketAccounts, c.Subject); err == nil {
		info.SubjectName = subj.Name
	} else if err != ErrNotFound {
		return info, err
	}
	if c.Kind == ChangeIP && c.State == ReqPending {
		var err error
		if info.Warnings, err = d.ipWarnings(tx, c.IP, c.Subject); err != nil {
			return info, err
		}
	}
	return info, nil
}

// ipWarnings is what an approver should weigh about an address: another
// account uses it, it lies outside the management networks, or no such
// networks are configured so that it was not checked against any.
func (d *Directory) ipWarnings(tx *storage.Tx, addr, except string) ([]string, error) {
	var out []string
	shared := false
	if err := each(tx, storage.BucketAccounts, "", func(_ string, a *account) error {
		shared = shared || (a.IP == addr && a.Email != except)
		return nil
	}); err != nil {
		return nil, err
	}
	if shared {
		out = append(out, WarnIPShared)
	}
	if ip, err := netip.ParseAddr(addr); err == nil && len(d.nets) > 0 {
		inside := false
		for _, n := range d.nets {
			inside = inside || n.Contains(ip)
		}
		if !inside {
			out = append(out, WarnIPOutside)
		}
	} else if len(d.nets) == 0 {
		out = append(out, WarnNetsUnset)
	}
	return out, nil
}

// Changes lists the changes, newest first.
func (d *Directory) Changes() ([]ChangeInfo, error) {
	var list []ChangeInfo
	err := d.store.View(func(tx *storage.Tx) error {
		mails, err := deliveries(tx)
		if err != nil {
			return err
		}
		return each(tx, storage.BucketChanges, "C-", func(_ string, c *change) error {
			info, err := d.changeInfo(tx, c, mails)
			list = append(list, info)
			return err
		})
	})
	sort.Slice(list, func(i, j int) bool { return list[i].ID > list[j].ID })
	return list, err
}

// decideChange is the common part of ApproveChange and RejectChange.
func (d *Directory) decideChange(a kms.Actor, id, approver, otp, action string, prepare func(c *change) error,
	fn func(tx *storage.Tx, c *change, now time.Time, out *outcome) error) (ChangeInfo, error) {
	who, step, err := d.reauth(a, approver, otp, action, id, func(acct *account) bool { return acct.Approver })
	if err != nil {
		return ChangeInfo{}, err
	}
	known := strings.HasPrefix(id, "C-") && len(id) <= 16
	if prepare != nil && known {
		var c *change
		err := d.store.View(func(tx *storage.Tx) (err error) {
			if c, err = get[change](tx, storage.BucketChanges, id); err == ErrNotFound {
				c, err = nil, nil
			}
			return err
		})
		if err != nil {
			return ChangeInfo{}, err
		}
		if c != nil {
			if err := prepare(c); err != nil {
				return ChangeInfo{}, err
			}
		}
	}
	now := d.now().UTC()
	var info ChangeInfo
	err = d.change(as(a, who.Email), func(tx *storage.Tx) (outcome, error) {
		out := outcome{action: action, target: id, detail: map[string]string{"by": who.Email}}
		if err := accepted(tx, who.Email, step, AuthEvent{At: now, What: action, About: id, How: "otp", From: a.From}); err != nil {
			return outcome{}, err
		}
		if !known {
			out.result = ErrNotFound
			return out, nil
		}
		c, err := get[change](tx, storage.BucketChanges, id)
		if err == ErrNotFound {
			out.result = ErrNotFound
			return out, nil
		} else if err != nil {
			return outcome{}, err
		}
		out.detail["kind"], out.detail["account"] = c.Kind, c.Subject
		switch {
		case c.State != ReqPending || !now.Before(c.Expires):
			out.result = fmt.Errorf("%w: %s is not waiting for approval", ErrState, id)
		case who.Email == c.By:
			out.result = fmt.Errorf("%w: %s asked for it", ErrDenied, who.Email)
		case who.Email == c.Subject:
			out.result = fmt.Errorf("%w: it is about %s's own account", ErrDenied, who.Email)
		default:
			for _, ap := range c.Approvals {
				if ap.By == who.Email {
					out.result = fmt.Errorf("%w: %s gave an approval already", ErrDenied, who.Email)
				}
			}
		}
		if out.result != nil {
			return out, nil
		}
		if err := fn(tx, c, now, &out); err != nil {
			return outcome{}, err
		}
		if out.result != nil {
			// Nothing of this decision is kept but the record of it.
			out.mails = nil
			return out, nil
		}
		out.mails = append(out.mails, Mail{Kind: MailDecided, To: who.Email, Account: c.Subject, Request: id, Change: c.Kind,
			Role: strings.Join(c.Roles, ","), Grant: c.Grant, Result: decisionOf(action), At: now})
		if err := put(tx, storage.BucketChanges, id, c); err != nil {
			return outcome{}, err
		}
		if err := queue(tx, out.mails, now); err != nil {
			return outcome{}, err
		}
		mails, err := deliveries(tx)
		if err != nil {
			return outcome{}, err
		}
		info, err = d.changeInfo(tx, c, mails)
		return out, err
	})
	return info, err
}

// ApproveChange records one approver's yes. With the last one needed the
// change is made, in the same transaction.
func (d *Directory) ApproveChange(a kms.Actor, id, approver, otp string) (ChangeInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	// A reset ends with a new activation code. It is made ahead and used
	// only if this turns out to be the approval that completes the reset.
	var is issued
	prepare := func(c *change) (err error) {
		if c.Kind == ChangeMFAReset {
			is, err = d.newActivation(a, c.Subject)
		}
		return err
	}
	return d.decideChange(a, id, approver, otp, "account.change.approve", prepare, func(tx *storage.Tx, c *change, now time.Time, out *outcome) error {
		if why, err := c.stillAsked(tx); err != nil {
			return err
		} else if why != nil {
			out.result = why
			return nil
		}
		c.Approvals = append(c.Approvals, Approval{By: out.detail["by"], At: now})
		out.detail["approvals"] = fmt.Sprintf("%d of %d", len(c.Approvals), c.Need)
		if len(c.Approvals) < c.Need {
			return nil
		}
		subj, err := get[account](tx, storage.BucketAccounts, c.Subject)
		if err == ErrNotFound {
			out.result = fmt.Errorf("%w: %s is no longer an account", ErrState, c.Subject)
			return nil
		} else if err != nil {
			return err
		}
		if why := c.fits(tx, subj); why != nil {
			out.result = why
			return nil
		}
		by := make([]string, 0, len(c.Approvals))
		for _, ap := range c.Approvals {
			by = append(by, ap.By)
		}
		c.State, c.Closed = ReqApproved, now
		tellSubject := true
		switch c.Kind {
		case ChangeIP:
			if err := moveIP(tx, subj, c.IP, out); err != nil {
				return err
			}
		case ChangeRoles:
			out.detail["roles"] = strings.Join(subj.Roles, "+") + " -> " + strings.Join(c.Roles, "+")
			subj.Roles = append([]string{}, c.Roles...)
		case ChangeApprover:
			out.detail["approver"] = strconv.FormatBool(c.Grant)
			subj.Approver = c.Grant
			if !c.Grant {
				if err := withdrawApprovals(tx, subj.Email, out); err != nil {
					return err
				}
			}
		case ChangeMFAReset:
			if is.id == "" {
				return fmt.Errorf("account: no activation code was made ready for %s", id)
			}
			if err := startAnew(tx, subj, is, by, now, out); err != nil {
				return err
			}
			out.mails = append(out.mails, Mail{Kind: MailMFAReset, To: subj.Email, Name: subj.Name, Account: subj.Email, Request: c.ID,
				Code: is.code, TTL: ActivationTTL, By: by, At: now})
			tellSubject = false
		}
		out.mails = append(out.mails, c.results(subj, tellSubject)...)
		return put(tx, storage.BucketAccounts, subj.Email, subj)
	})
}

// stillAsked says why the change can no longer be approved, or nil: who
// asked for it was locked since, or has lost the role it takes to ask.
func (c *change) stillAsked(tx *storage.Tx) (why, err error) {
	by, err := get[account](tx, storage.BucketAccounts, c.By)
	if err != nil && err != ErrNotFound {
		return nil, err
	}
	if err == ErrNotFound || !by.usable() || c.Kind != ChangeIP && !hasRole(RoleSecurity)(by) {
		return invalidAs("requester", "%s, who asked for it, could not ask for it any more; reject it", c.By), nil
	}
	return nil, nil
}

// decisionOf names an approver's decision for the mail about it.
func decisionOf(action string) string {
	if strings.HasSuffix(action, ".reject") {
		return DecidedReject
	}
	return DecidedApprove
}

// moveIP gives an account another address to log in from.
func moveIP(tx *storage.Tx, subj *account, ip string, out *outcome) error {
	out.detail["ip"] = subj.IP + " -> " + ip
	subj.IP = ip
	// A console session belongs to the PC of the old address, and so does
	// a login that is under way there.
	ended, err := endSessions(tx, func(s *session) bool { return s.Email == subj.Email && s.Door == DoorConsole })
	if err != nil {
		return err
	}
	out.detail["sessions_ended"] = strconv.Itoa(ended)
	return dropTickets(tx, func(t *ticket) bool { return t.Email == subj.Email && t.Door == DoorConsole })
}

// startAnew takes away everything an account proved itself with, and
// whoever is logged in as it is logged in no longer. It is set up anew
// with the code mailed to its own address, like a new account.
func startAnew(tx *storage.Tx, subj *account, is issued, by []string, now time.Time, out *outcome) error {
	subj.Password, subj.OTP, subj.PendingOTP, subj.Recovery, subj.RecoveryLeft = "", "", "", "", 0
	subj.PasswordSet, subj.OTPSet, subj.RecoverySet = time.Time{}, time.Time{}, time.Time{}
	subj.PendingBy, subj.PendingUntil = "", time.Time{}
	subj.Failures, subj.LockedUntil = 0, time.Time{}
	if _, err := forgetGuesses(tx, subj.Email, now); err != nil {
		return err
	}
	subj.State, subj.ResetBy = StateActivating, by
	if err := withdrawApprovals(tx, subj.Email, out); err != nil {
		return err
	}
	if err := putActivation(tx, subj, is); err != nil {
		return err
	}
	ended, err := endSessions(tx, func(s *session) bool { return s.Email == subj.Email })
	out.detail["sessions_ended"] = strconv.Itoa(ended)
	return err
}

// RejectChange ends a change. One approver is enough and a reason is
// required: whoever asked is told it.
func (d *Directory) RejectChange(a kms.Actor, id, approver, otp, reason string) (ChangeInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	reason, err := text("the reason", reason, 500, true)
	if err != nil {
		return ChangeInfo{}, err
	}
	return d.decideChange(a, id, approver, otp, "account.change.reject", nil, func(tx *storage.Tx, c *change, now time.Time, out *outcome) error {
		c.State, c.Closed, c.RejectedBy, c.RejectReason = ReqRejected, now, out.detail["by"], reason
		subj, err := get[account](tx, storage.BucketAccounts, c.Subject)
		if err == ErrNotFound {
			subj = &account{Email: c.Subject}
		} else if err != nil {
			return err
		}
		out.mails = append(out.mails, c.results(subj, true)...)
		return nil
	})
}

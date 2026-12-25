package account

import (
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// Admin is a first administrator, registered by hand at installation.
type Admin struct {
	Name     string
	Email    string
	Phone    string
	IP       string
	Roles    []string
	Approver bool
}

// Application is what the application form holds.
type Application struct {
	Name   string
	Email  string
	Dept   string
	Phone  string
	IP     string
	Role   string // one role; more are asked for once the account exists
	Reason string
}

// Warnings on an application.
const (
	WarnIPShared  = "ip-shared"  // another account uses the same IP
	WarnIPOutside = "ip-outside" // the IP is outside the management networks
	WarnNetsUnset = "nets-unset" // no management networks are configured: the IP was not checked against any
)

// as names a person as the actor of a record, with the node the request
// came through as its source.
func as(a kms.Actor, person string) kms.Actor {
	via := a.Name
	if a.Source != "" {
		via += " " + a.Source
	}
	return kms.Actor{Name: person, Source: "via " + via, From: a.From}
}

func (d *Directory) person(email, name, phone, ip string) (string, string, string, string, error) {
	email, dom, err := normEmail(email)
	if err != nil {
		return "", "", "", "", err
	}
	if !d.domains[dom] {
		return "", "", "", "", invalidAs("email.domain", "only company mail addresses are accepted")
	}
	if name, err = text("the name", name, 80, true); err != nil {
		return "", "", "", "", err
	}
	if phone = strings.TrimSpace(phone); !phoneRE.MatchString(phone) {
		return "", "", "", "", invalidAs("phone", "that is not a phone number")
	}
	if ip, err = checkIP(ip); err != nil {
		return "", "", "", "", err
	}
	return email, name, phone, ip, nil
}

type issued struct {
	id   string
	code string // as mailed; a secret
	rec  activation
}

// newActivation makes an activation code. Its first group says which
// record it belongs to, so that wrong guesses can be counted against it;
// the other four groups are the secret, 100 bits of it.
func (d *Directory) newActivation(a kms.Actor, email string) (issued, error) {
	id, err := d.letters(5)
	if err != nil {
		return issued{}, err
	}
	secret, err := d.letters(20)
	if err != nil {
		return issued{}, err
	}
	cipher, err := d.seal(a, "activation", email, []byte(secret))
	if err != nil {
		return issued{}, err
	}
	return issued{id: id, code: group(id + secret), rec: activation{Email: email, Secret: cipher, Expires: d.now().UTC().Add(ActivationTTL)}}, nil
}

func putActivation(tx *storage.Tx, acct *account, is issued) error {
	if tx.Get(storage.BucketAcctAux, auxActivation+is.id) != nil {
		return fmt.Errorf("account: an activation code could not be issued; try again")
	}
	if acct.ActivationID != "" {
		if err := tx.Delete(storage.BucketAcctAux, auxActivation+acct.ActivationID); err != nil {
			return err
		}
	}
	acct.ActivationID = is.id
	acct.PendingOTP = ""
	return put(tx, storage.BucketAcctAux, auxActivation+is.id, is.rec)
}

// SetupDone reports whether the first administrators have been
// registered. After that, accounts come only from applications.
func (d *Directory) SetupDone() (bool, error) {
	done := false
	err := d.store.View(func(tx *storage.Tx) error {
		done = tx.Get(storage.BucketAcctAux, auxSetup) != nil
		return nil
	})
	return done, err
}

// Bootstrap registers the first administrators. It works once, on an
// empty directory: right after installation there is nobody to approve
// anyone. Each of them still has to activate the account with the code
// mailed to them, like everyone after them.
func (d *Directory) Bootstrap(a kms.Actor, admins []Admin) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now().UTC()
	var accts []*account
	var codes []issued
	seen := map[string]bool{}
	nApprovers, nAuditors, nSecurity := 0, 0, 0
	for _, ad := range admins {
		email, name, phone, ip, err := d.person(ad.Email, ad.Name, ad.Phone, ad.IP)
		if err != nil {
			return fmt.Errorf("%s: %w", ad.Email, err)
		}
		if err := CheckRoles(ad.Roles); err != nil {
			return fmt.Errorf("%s: %w", email, err)
		}
		if seen[email] {
			return invalid("%s is listed twice", email)
		}
		seen[email] = true
		if ad.Approver {
			nApprovers++
		}
		if len(ad.Roles) == 1 && ad.Roles[0] == RoleAuditor {
			nAuditors++
		}
		if hasRole(RoleSecurity)(&account{Roles: ad.Roles}) {
			nSecurity++
		}
		accts = append(accts, &account{
			Email: email, Name: name, Phone: phone, IP: ip, Roles: append([]string{}, ad.Roles...),
			Approver: ad.Approver, State: StateActivating, Request: bySetup, Created: now,
		})
	}
	if nApprovers < MinApprovers {
		return invalid("at least %d people must hold the approval right; there are %d", MinApprovers, nApprovers)
	}
	if nAuditors < 1 {
		return invalid("at least one auditor is required")
	}
	if nSecurity < 1 {
		// Only a security administrator asks for a role to be given.
		return invalid("at least one security administrator is required")
	}
	for _, acct := range accts {
		is, err := d.newActivation(a, acct.Email)
		if err != nil {
			return err
		}
		codes = append(codes, is)
	}
	return d.change(a, func(tx *storage.Tx) (outcome, error) {
		if tx.Get(storage.BucketAcctAux, auxSetup) != nil {
			return outcome{}, fmt.Errorf("%w: the first administrators were registered already", ErrState)
		}
		n := 0
		if err := each(tx, storage.BucketAccounts, "", func(string, *account) error { n++; return nil }); err != nil {
			return outcome{}, err
		}
		if n > 0 {
			return outcome{}, fmt.Errorf("%w: the directory is not empty", ErrState)
		}
		out := outcome{action: "account.setup", target: "first administrators", detail: map[string]string{"count": strconv.Itoa(len(accts))}}
		for i, acct := range accts {
			if err := putActivation(tx, acct, codes[i]); err != nil {
				return outcome{}, err
			}
			if err := put(tx, storage.BucketAccounts, acct.Email, acct); err != nil {
				return outcome{}, err
			}
			who := strings.Join(acct.Roles, "+")
			if acct.Approver {
				who += ", approver"
			}
			out.detail["admin."+strconv.Itoa(i+1)] = acct.Email + " (" + who + ")"
			out.mails = append(out.mails, Mail{Kind: MailActivationCode, To: acct.Email, Name: acct.Name, Account: acct.Email,
				Role: strings.Join(acct.Roles, ","), Code: codes[i].code, TTL: ActivationTTL, At: now})
		}
		return out, put(tx, storage.BucketAcctAux, auxSetup, map[string]time.Time{"closed": now})
	})
}

// Signup takes an application and mails a code to its address. Nothing
// is received until the code comes back through VerifyEmail.
//
// The handle it returns names the application for that step. An address
// that already has an account gets a handle too, and a mail saying so,
// and nothing more: the caller cannot tell the two apart.
func (d *Directory) Signup(a kms.Actor, app Application) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	email, name, phone, ip, err := d.person(app.Email, app.Name, app.Phone, app.IP)
	if err != nil {
		return "", err
	}
	dept, err := text("the department", app.Dept, 80, true)
	if err != nil {
		return "", err
	}
	reason, err := text("the reason", app.Reason, 500, true)
	if err != nil {
		return "", err
	}
	if err := CheckRoles([]string{app.Role}); err != nil {
		return "", err
	}
	raw, err := d.random(32)
	if err != nil {
		return "", err
	}
	handle := hex.EncodeToString(raw)
	code, err := d.digits(6)
	if err != nil {
		return "", err
	}
	cipher, err := d.seal(a, "signup-code", keyOf(handle), []byte(code))
	if err != nil {
		return "", err
	}
	now := d.now().UTC()
	err = d.change(a, func(tx *storage.Tx) (outcome, error) {
		out := outcome{action: "account.signup", target: email, detail: map[string]string{"role": app.Role}}
		// So many for one mail address, and so many from one PC: each
		// sends a mail to an address nobody has proved to be theirs. The
		// tight limit is on the two together: somebody who applies in
		// another's name uses up their own share of it, not the other's.
		type count struct {
			key    string
			limit  int
			recent []time.Time
		}
		from := network(a.From)
		counts := []count{{key: auxRate + "both/" + email + "/" + from, limit: SignupsPerDay}, {key: auxRate + "to/" + email, limit: SignupsToOne}}
		if a.From != "" {
			counts = append(counts, count{key: auxRate + "pc/" + from, limit: SignupsPerPC})
		}
		for i := range counts {
			c := &counts[i]
			old, err := get[[]time.Time](tx, storage.BucketAcctAux, c.key)
			if err == ErrNotFound {
				continue
			} else if err != nil {
				return outcome{}, err
			}
			for _, t := range *old {
				if now.Sub(t) < 24*time.Hour {
					c.recent = append(c.recent, t)
				}
			}
			if len(c.recent) >= c.limit {
				out.result = ErrTooMany
				return out, nil
			}
		}
		for _, c := range counts {
			if err := put(tx, storage.BucketAcctAux, c.key, append(c.recent, now)); err != nil {
				return outcome{}, err
			}
		}
		req := request{Email: email, Name: name, Dept: dept, Phone: phone, IP: ip, Role: app.Role, Reason: reason,
			State: reqUnverified, Code: cipher, CodeExpires: now.Add(MailCodeTTL), CodeSends: 1, Created: now}
		if tx.Get(storage.BucketAccounts, email) != nil {
			req.State = reqDecoy
			out.denied = true
			out.detail["reason"] = "the address has an account"
			out.mails = []Mail{{Kind: MailExists, To: email, Account: email, At: now}}
		} else {
			out.mails = []Mail{{Kind: MailSignupCode, To: email, Name: name, Code: code, TTL: MailCodeTTL, At: now}}
		}
		return out, put(tx, storage.BucketRequests, "h/"+keyOf(handle), req)
	})
	if err != nil {
		return "", err
	}
	return handle, nil
}

// ResendSignupCode mails a new code for an application that is waiting
// for one. The old code stops working.
func (d *Directory) ResendSignupCode(a kms.Actor, handle string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	code, err := d.digits(6)
	if err != nil {
		return err
	}
	cipher, err := d.seal(a, "signup-code", keyOf(handle), []byte(code))
	if err != nil {
		return err
	}
	now := d.now().UTC()
	key := "h/" + keyOf(handle)
	return d.change(a, func(tx *storage.Tx) (outcome, error) {
		out := outcome{action: "account.signup.resend"}
		req, err := get[request](tx, storage.BucketRequests, key)
		if err == ErrNotFound {
			out.result = ErrCode
			return out, nil
		} else if err != nil {
			return outcome{}, err
		}
		out.target = req.Email
		if req.CodeSends >= CodeSends {
			out.result = ErrTooMany
			return out, nil
		}
		req.CodeSends++
		req.Code, req.CodeExpires, req.CodeTries = cipher, now.Add(MailCodeTTL), 0
		if req.State == reqUnverified {
			out.mails = []Mail{{Kind: MailSignupCode, To: req.Email, Name: req.Name, Code: code, TTL: MailCodeTTL, At: now}}
		}
		return out, put(tx, storage.BucketRequests, key, req)
	})
}

// VerifyEmail takes the code from the mail. When it matches, the
// application is received: it gets its number, goes to the approvers, and
// the applicant is told who they are.
func (d *Directory) VerifyEmail(a kms.Actor, handle, code string) (Receipt, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	key := "h/" + keyOf(handle)
	var req *request
	err := d.store.View(func(tx *storage.Tx) (err error) {
		req, err = get[request](tx, storage.BucketRequests, key)
		return err
	})
	now := d.now().UTC()
	match := false
	const action = "account.signup.verify"
	switch {
	case err == ErrNotFound:
		return Receipt{}, d.refuse(a, action, "", "no such application", ErrCode)
	case err != nil:
		return Receipt{}, err
	case now.Before(req.CodeExpires):
		// The stored code is opened and compared for an application that
		// can never be received, too: the answer takes the same steps.
		want, err := d.open(a, "signup-code", keyOf(handle), req.Code)
		if err != nil {
			return Receipt{}, err
		}
		match = same(string(want), strings.TrimSpace(code)) && req.State == reqUnverified
	}
	var rcpt Receipt
	err = d.change(a, func(tx *storage.Tx) (outcome, error) {
		out := outcome{action: action, target: req.Email}
		if !match {
			req.CodeTries++
			out.result = ErrCode
			if req.CodeTries >= CodeTries {
				out.detail = map[string]string{"note": "too many wrong codes; the application is discarded"}
				return out, tx.Delete(storage.BucketRequests, key)
			}
			return out, put(tx, storage.BucketRequests, key, req)
		}
		// The address is the applicant's: the code proved it. What follows
		// can be said outright.
		if tx.Get(storage.BucketAccounts, req.Email) != nil {
			out.result = invalid("this address has an account already")
			return out, tx.Delete(storage.BucketRequests, key)
		}
		waiting := false
		if err := each(tx, storage.BucketRequests, "R-", func(_ string, o *request) error {
			waiting = waiting || (o.State == ReqPending && o.Email == req.Email)
			return nil
		}); err != nil {
			return outcome{}, err
		}
		if waiting {
			out.result = invalid("an application for this address is waiting for approval already")
			return out, tx.Delete(storage.BucketRequests, key)
		}
		n := 0
		if c, err := get[int](tx, storage.BucketAcctAux, auxCounter); err == nil {
			n = *c
		} else if err != ErrNotFound {
			return outcome{}, err
		}
		n++
		if err := put(tx, storage.BucketAcctAux, auxCounter, n); err != nil {
			return outcome{}, err
		}
		req.ID = fmt.Sprintf("R-%04d", n)
		req.State, req.Received, req.Expires = ReqPending, now, now.Add(RequestTTL)
		req.Code, req.CodeTries, req.CodeExpires = "", 0, time.Time{}
		as, err := approvers(tx)
		if err != nil {
			return outcome{}, err
		}
		rcpt = Receipt{ID: req.ID, IP: req.IP, Expires: req.Expires, Need: NeedApprovals, Approvers: contacts(as)}
		out.target = req.ID
		out.detail = map[string]string{"account": req.Email, "role": req.Role, "ip": req.IP}
		out.mails = append(out.mails, req.receipt(rcpt.Approvers))
		for _, ap := range as {
			out.mails = append(out.mails, req.ask(ap.Email))
		}
		if err := tx.Delete(storage.BucketRequests, key); err != nil {
			return outcome{}, err
		}
		return out, put(tx, storage.BucketRequests, req.ID, req)
	})
	if err != nil {
		return Receipt{}, err
	}
	return rcpt, nil
}

// The mails of an application, built from what the store holds of it, so
// that one that failed can be sent again as it was.
func (r *request) receipt(as []Contact) Mail {
	return Mail{Kind: MailReceipt, To: r.Email, Name: r.Name, Account: r.Email, Request: r.ID,
		Role: r.Role, At: r.Received, Expires: r.Expires, Approvers: as}
}

func (r *request) ask(to string) Mail {
	return Mail{Kind: MailApprovalRequest, To: to, Name: r.Name, Dept: r.Dept, Request: r.ID, Role: r.Role, Reason: r.Reason, At: r.Received}
}

func (r *request) rejected() Mail {
	return Mail{Kind: MailRejected, To: r.Email, Name: r.Name, Account: r.Email, Request: r.ID,
		Role: r.Role, Reason: r.RejectReason, By: []string{r.RejectedBy}, At: r.Closed}
}

func (r *request) expired(to string) Mail {
	return Mail{Kind: MailExpired, To: to, Name: r.Name, Account: r.Email, Request: r.ID, At: r.Closed}
}

func (d *Directory) reqInfo(tx *storage.Tx, r *request, mails map[string][]Delivery) (RequestInfo, error) {
	info := RequestInfo{ID: r.ID, Email: r.Email, Name: r.Name, Dept: r.Dept, Phone: r.Phone, IP: r.IP, Role: r.Role,
		Reason: r.Reason, State: r.State, Received: r.Received, Expires: r.Expires, Closed: r.Closed,
		Approvals: append([]Approval{}, r.Approvals...), RejectedBy: r.RejectedBy, RejectReason: r.RejectReason, Mails: mails[r.ID]}
	if r.State != ReqPending {
		return info, nil
	}
	var err error
	info.Warnings, err = d.ipWarnings(tx, r.IP, "")
	return info, err
}

// Requests lists the applications that were received, newest first, and
// counts those still waiting for their mail code. The approvers see only
// that count: an application nobody has confirmed is not shown to them.
func (d *Directory) Requests() (list []RequestInfo, unverified int, err error) {
	err = d.store.View(func(tx *storage.Tx) error {
		mails, err := deliveries(tx)
		if err != nil {
			return err
		}
		return each(tx, storage.BucketRequests, "", func(key string, r *request) error {
			if strings.HasPrefix(key, "h/") {
				if r.State == reqUnverified {
					unverified++
				}
				return nil
			}
			info, err := d.reqInfo(tx, r, mails)
			list = append(list, info)
			return err
		})
	})
	sort.Slice(list, func(i, j int) bool { return list[i].ID > list[j].ID })
	return list, unverified, err
}

// decide is the common part of Approve and Reject: the approver proves
// who they are with a fresh OTP, and the application must be waiting.
func (d *Directory) decide(a kms.Actor, id, approver, otp, action string, prepare func(email string) error, fn func(tx *storage.Tx, req *request, now time.Time, out *outcome) error) (RequestInfo, error) {
	who, step, err := d.reauth(a, approver, otp, action, id, func(acct *account) bool { return acct.Approver })
	if err != nil {
		return RequestInfo{}, err
	}
	if prepare != nil && strings.HasPrefix(id, "R-") {
		// Whatever needs the key node's keys is made ready here, before
		// the store is locked for the change.
		email := ""
		err := d.store.View(func(tx *storage.Tx) error {
			if req, err := get[request](tx, storage.BucketRequests, id); err == nil {
				email = req.Email
			} else if err != ErrNotFound {
				return err
			}
			return nil
		})
		if err != nil {
			return RequestInfo{}, err
		}
		if email != "" {
			if err := prepare(email); err != nil {
				return RequestInfo{}, err
			}
		}
	}
	now := d.now().UTC()
	var info RequestInfo
	err = d.change(as(a, who.Email), func(tx *storage.Tx) (outcome, error) {
		out := outcome{action: action, target: id, detail: map[string]string{"by": who.Email}}
		if err := accepted(tx, who.Email, step, AuthEvent{At: now, What: action, About: id, How: "otp", From: a.From}); err != nil {
			return outcome{}, err
		}
		if !strings.HasPrefix(id, "R-") {
			out.result = ErrNotFound
			return out, nil
		}
		req, err := get[request](tx, storage.BucketRequests, id)
		if err == ErrNotFound {
			out.result = ErrNotFound
			return out, nil
		} else if err != nil {
			return outcome{}, err
		}
		switch {
		case req.State != ReqPending || !now.Before(req.Expires):
			out.result = fmt.Errorf("%w: %s is not waiting for approval", ErrState, id)
		default:
			for _, ap := range req.Approvals {
				if ap.By == who.Email {
					out.result = fmt.Errorf("%w: %s gave an approval already", ErrDenied, who.Email)
				}
			}
		}
		if out.result != nil {
			return out, nil
		}
		if err := fn(tx, req, now, &out); err != nil {
			return outcome{}, err
		}
		if out.result != nil {
			return out, nil
		}
		// What is approved is what the node in between passed on, not what
		// the approver saw on their screen. This mail comes from the key
		// node itself: it is how they can tell.
		out.mails = append(out.mails, Mail{Kind: MailDecided, To: who.Email, Account: req.Email, Request: id, Role: req.Role,
			Result: decisionOf(action), At: now})
		if err := put(tx, storage.BucketRequests, id, req); err != nil {
			return outcome{}, err
		}
		// Noted here as well as by change, so that the answer shows the
		// mails of this decision as on their way.
		if err := queue(tx, out.mails, now); err != nil {
			return outcome{}, err
		}
		mails, err := deliveries(tx)
		if err != nil {
			return outcome{}, err
		}
		info, err = d.reqInfo(tx, req, mails)
		return out, err
	})
	return info, err
}

// Approve records one approver's yes. With the second, from a different
// approver, the account is created with the role that was asked for,
// waiting for activation, and its activation code is mailed.
func (d *Directory) Approve(a kms.Actor, id, approver, otp string) (RequestInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	// The activation code is made ahead; it is used only if this turns
	// out to be the approval that completes the request.
	var is issued
	prepare := func(email string) (err error) {
		is, err = d.newActivation(a, email)
		return err
	}
	return d.decide(a, id, approver, otp, "account.request.approve", prepare, func(tx *storage.Tx, req *request, now time.Time, out *outcome) error {
		req.Approvals = append(req.Approvals, Approval{By: out.detail["by"], At: now})
		out.detail["approvals"] = fmt.Sprintf("%d of %d", len(req.Approvals), NeedApprovals)
		if len(req.Approvals) < NeedApprovals {
			return nil
		}
		if tx.Get(storage.BucketAccounts, req.Email) != nil {
			out.result = fmt.Errorf("%w: %s has an account already", ErrState, req.Email)
			return nil
		}
		by := make([]string, 0, len(req.Approvals))
		for _, ap := range req.Approvals {
			by = append(by, ap.By)
		}
		acct := &account{Email: req.Email, Name: req.Name, Dept: req.Dept, Phone: req.Phone, IP: req.IP,
			Roles: []string{req.Role}, State: StateActivating, Request: req.ID, ApprovedBy: by, Created: now}
		if err := putActivation(tx, acct, is); err != nil {
			return err
		}
		req.State, req.Closed = ReqApproved, now
		out.mails = append(out.mails, Mail{Kind: MailApproved, To: req.Email, Name: req.Name, Account: req.Email, Request: req.ID,
			Role: req.Role, Code: is.code, TTL: ActivationTTL, By: by, At: now})
		return put(tx, storage.BucketAccounts, acct.Email, acct)
	})
}

// Reject ends an application. One approver is enough, and a reason is
// required: it is what the applicant is told.
func (d *Directory) Reject(a kms.Actor, id, approver, otp, reason string) (RequestInfo, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	reason, err := text("the reason", reason, 500, true)
	if err != nil {
		return RequestInfo{}, err
	}
	return d.decide(a, id, approver, otp, "account.request.reject", nil, func(tx *storage.Tx, req *request, now time.Time, out *outcome) error {
		req.State, req.Closed, req.RejectedBy, req.RejectReason = ReqRejected, now, out.detail["by"], reason
		out.mails = append(out.mails, req.rejected())
		return nil
	})
}

// Sweep does what time does: applications nobody confirmed are dropped
// after a day, applications and changes nobody decided expire after
// seven, accounts nobody activated are removed after thirty, mails that
// never left are marked as failed, and used-up codes go.
// It reports how many things it changed.
func (d *Directory) Sweep(a kms.Actor) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now().UTC()
	due := 0
	scan := func(tx *storage.Tx, apply bool, out *outcome) error {
		n := map[string]int{}
		var as []*account
		if apply {
			var err error
			if as, err = approvers(tx); err != nil {
				return err
			}
		}
		var del [][2]string
		err := each(tx, storage.BucketRequests, "", func(key string, r *request) error {
			switch {
			case strings.HasPrefix(key, "h/") && now.Sub(r.Created) >= UnverifiedTTL:
				n["unverified"]++
				del = append(del, [2]string{storage.BucketRequests, key})
			case r.State == ReqPending && !now.Before(r.Expires):
				n["expired"]++
				if apply {
					r.State, r.Closed = ReqExpired, now
					out.mails = append(out.mails, r.expired(r.Email))
					for _, ap := range as {
						out.mails = append(out.mails, r.expired(ap.Email))
					}
					return put(tx, storage.BucketRequests, key, r)
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		err = each(tx, storage.BucketChanges, "C-", func(key string, c *change) error {
			if c.State != ReqPending || now.Before(c.Expires) {
				return nil
			}
			n["changes-expired"]++
			if !apply {
				return nil
			}
			c.State, c.Closed = ReqExpired, now
			subj, err := get[account](tx, storage.BucketAccounts, c.Subject)
			if err == ErrNotFound {
				subj = &account{Email: c.Subject}
			} else if err != nil {
				return err
			}
			out.mails = append(out.mails, c.results(subj, true)...)
			return put(tx, storage.BucketChanges, key, c)
		})
		if err != nil {
			return err
		}
		// A mail that has been on its way this long was in the memory of a
		// key node that has stopped since, or was dropped. It is marked as
		// failed, so that the screen shows it and it can be sent again.
		var lost []Delivery
		err = each(tx, storage.BucketAcctAux, auxMail, func(key string, dl *Delivery) error {
			if (dl.State != MailQueued && dl.State != MailRetrying) || now.Sub(dl.At) < MailLostAfter {
				return nil
			}
			n["mails-lost"]++
			if !apply {
				return nil
			}
			lost = append(lost, *dl)
			dl.State, dl.At = MailFailed, now
			return put(tx, storage.BucketAcctAux, key, dl)
		})
		if err != nil {
			return err
		}
		for _, dl := range lost {
			notices, err := undelivered(tx, dl.Request, dl.Kind, now)
			if err != nil {
				return err
			}
			out.mails = append(out.mails, notices...)
		}
		err = each(tx, storage.BucketAccounts, "", func(key string, acct *account) error {
			// An account whose MFA was reset waits for activation again; it
			// was in use before and is not removed. Nor is a first
			// administrator: they are registered once, and with too few of
			// them left nobody could approve anybody, ever.
			if acct.State == StateActivating && acct.Request != bySetup && acct.Activated.IsZero() && now.Sub(acct.Created) >= ActivationWindow {
				n["not-activated"]++
				del = append(del, [2]string{storage.BucketAccounts, key})
				if acct.ActivationID != "" {
					del = append(del, [2]string{storage.BucketAcctAux, auxActivation + acct.ActivationID})
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		err = each(tx, storage.BucketAcctAux, auxTicket, func(key string, t *ticket) error {
			if !now.Before(t.CodeExpires) {
				n["tickets"]++
				del = append(del, [2]string{storage.BucketAcctAux, key})
			}
			return nil
		})
		if err != nil {
			return err
		}
		err = each(tx, storage.BucketAcctAux, auxSession, func(key string, s *session) error {
			if over, _ := s.ended(now); over {
				n["sessions"]++
				del = append(del, [2]string{storage.BucketAcctAux, key})
			}
			return nil
		})
		if err != nil {
			return err
		}
		err = each(tx, storage.BucketAcctAux, auxRate, func(key string, ts *[]time.Time) error {
			for _, t := range *ts {
				if now.Sub(t) < 24*time.Hour {
					return nil
				}
			}
			n["rates"]++
			del = append(del, [2]string{storage.BucketAcctAux, key})
			return nil
		})
		if err != nil {
			return err
		}
		err = each(tx, storage.BucketAcctAux, auxGuess, func(key string, t *tally) error {
			if t.stale(now) {
				n["guesses"]++
				del = append(del, [2]string{storage.BucketAcctAux, key})
			}
			return nil
		})
		if err != nil {
			return err
		}
		due = 0
		for k, v := range n {
			due += v
			if apply {
				out.detail[k] = strconv.Itoa(v)
			}
		}
		if apply {
			for _, kv := range del {
				if err := tx.Delete(kv[0], kv[1]); err != nil {
					return err
				}
			}
		}
		return nil
	}
	// Most of the time there is nothing to do, and then nothing is
	// written, to the store or to the audit log.
	if err := d.store.View(func(tx *storage.Tx) error { return scan(tx, false, nil) }); err != nil || due == 0 {
		return 0, err
	}
	err := d.change(a, func(tx *storage.Tx) (outcome, error) {
		out := outcome{action: "account.sweep", detail: map[string]string{}}
		err := scan(tx, true, &out)
		return out, err
	})
	return due, err
}

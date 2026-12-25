package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
)

// The account routes. The portal and the gate nodes pass on what a
// person typed; passwords, OTPs and codes are checked here, in the key
// node, and the callers get back yes or no.

var (
	errNoAccounts  = errors.New("api: accounts are not set up on this key node")
	errMail        = errors.New("api: the mail server did not take the mail")
	errNoMailLogin = errors.New("api: this key node is not set up to log in to a mail server (no mail.username in the configuration)")
)

type adminIn struct {
	Name     string   `json:"name"`
	Email    string   `json:"email"`
	Phone    string   `json:"phone"`
	IP       string   `json:"ip"`
	Roles    []string `json:"roles"`
	Approver bool     `json:"approver"`
}

type contactOut struct {
	Name  string   `json:"name"`
	Email string   `json:"email"`
	Phone string   `json:"phone"`
	Roles []string `json:"roles"`
}

type accountOut struct {
	Email         string     `json:"email"`
	Name          string     `json:"name"`
	Dept          string     `json:"dept,omitempty"`
	Phone         string     `json:"phone"`
	IP            string     `json:"ip"`
	Roles         []string   `json:"roles"`
	Approver      bool       `json:"approver"`
	State         string     `json:"state"`
	LockReason    string     `json:"lock_reason,omitempty"`
	RecoveryCodes int        `json:"recovery_codes"`
	LastLogin     *time.Time `json:"last_login,omitempty"`
	LockedUntil   *time.Time `json:"locked_until,omitempty"`
}

type approvalOut struct {
	By string    `json:"by"`
	At time.Time `json:"at"`
}

type requestOut struct {
	ID           string        `json:"id"`
	Email        string        `json:"email"`
	Name         string        `json:"name"`
	Dept         string        `json:"dept"`
	Phone        string        `json:"phone"`
	IP           string        `json:"ip"`
	Role         string        `json:"role"`
	Reason       string        `json:"reason"`
	State        string        `json:"state"`
	Received     time.Time     `json:"received"`
	Expires      time.Time     `json:"expires"`
	Closed       *time.Time    `json:"closed,omitempty"`
	Approvals    []approvalOut `json:"approvals"`
	Need         int           `json:"need"`
	RejectedBy   string        `json:"rejected_by,omitempty"`
	RejectReason string        `json:"reject_reason,omitempty"`
	Warnings     []string      `json:"warnings,omitempty"`
}

func contactsOut(cs []account.Contact) []contactOut {
	out := make([]contactOut, 0, len(cs))
	for _, c := range cs {
		out = append(out, contactOut{Name: c.Name, Email: c.Email, Phone: c.Phone, Roles: c.Roles})
	}
	return out
}

func when(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

func reqOut(r account.RequestInfo) requestOut {
	out := requestOut{ID: r.ID, Email: r.Email, Name: r.Name, Dept: r.Dept, Phone: r.Phone, IP: r.IP, Role: r.Role,
		Reason: r.Reason, State: r.State, Received: r.Received, Expires: r.Expires, Closed: when(r.Closed),
		Approvals: []approvalOut{}, Need: account.NeedApprovals, RejectedBy: r.RejectedBy, RejectReason: r.RejectReason, Warnings: r.Warnings}
	for _, a := range r.Approvals {
		out.Approvals = append(out.Approvals, approvalOut{By: a.By, At: a.At})
	}
	return out
}

type route func(pattern, perm string, keyScoped bool, h handler)

// sessionIn is how a request names the person it is made for: by the
// session the key node gave that person at their login, and the address
// their request came from. A node cannot name a person by mail address:
// it can only pass on a session somebody holds.
type sessionIn struct {
	Session string `json:"session"`
	Source  string `json:"source"`
}

type identityOut struct {
	Email      string     `json:"email"`
	Name       string     `json:"name"`
	Roles      []string   `json:"roles"`
	Approver   bool       `json:"approver"`
	IP         string     `json:"ip"`
	Door       string     `json:"door"`
	FirstLogin bool       `json:"first_login"`
	Session    string     `json:"session,omitempty"`
	Until      *time.Time `json:"until,omitempty"`
}

func idOut(id account.Identity) identityOut {
	return identityOut{Email: id.Email, Name: id.Name, Roles: id.Roles, Approver: id.Approver, IP: id.IP, Door: id.Door,
		FirstLogin: id.FirstLogin, Session: id.Session, Until: when(id.Until)}
}

func (s *Server) accountRoutes(add route) {
	// with wraps a handler that needs the directory.
	with := func(h func(d *account.Directory, c caller, r *http.Request) (any, error)) handler {
		return func(c caller, r *http.Request) (any, error) {
			if s.accounts == nil {
				return nil, errNoAccounts
			}
			return h(s.accounts, c, r)
		}
	}
	done := struct {
		OK bool `json:"ok"`
	}{true}

	// The first administrators: from the server itself, once.
	add("GET /v1/accounts/setup", permLocal, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		ok, err := d.SetupDone()
		return struct {
			Done       bool `json:"done"`
			MailTested bool `json:"mail_tested"`
		}{ok, s.mailTested.Load()}, err
	}))
	// The password at the mail server: entered at the server itself,
	// kept encrypted, never given back.
	add("GET /v1/mail/password", permLocal, false, func(c caller, r *http.Request) (any, error) {
		if s.mailLogin == nil {
			return nil, errNoMailLogin
		}
		set, at, err := s.mailLogin.IsSet()
		out := struct {
			Set bool       `json:"set"`
			At  *time.Time `json:"at,omitempty"`
		}{Set: set}
		if set {
			out.At = &at
		}
		return out, err
	})
	add("PUT /v1/mail/password", permLocal, false, func(c caller, r *http.Request) (any, error) {
		if s.mailLogin == nil {
			return nil, errNoMailLogin
		}
		var in struct {
			Password string `json:"password"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if err := s.mailLogin.Set(c.actor, in.Password); err != nil {
			return nil, err
		}
		// A new password has not been seen to work yet.
		s.mailTested.Store(false)
		return done, nil
	})
	add("DELETE /v1/mail/password", permLocal, false, func(c caller, r *http.Request) (any, error) {
		if s.mailLogin == nil {
			return nil, errNoMailLogin
		}
		return done, s.mailLogin.Clear(c.actor)
	})
	// The mail test of the installation: one mail to a company address.
	add("POST /v1/mail/test", permLocal, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			To string `json:"to"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if s.mailTest == nil {
			return nil, errNoAccounts
		}
		to, err := d.CompanyAddress(in.To)
		if err != nil {
			return nil, err
		}
		if err := s.mailTest(r.Context(), to); err != nil {
			return nil, fmt.Errorf("%w: %v", errMail, err)
		}
		s.mailTested.Store(true)
		return done, nil
	}))
	add("POST /v1/accounts/setup", permLocal, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			Admins []adminIn `json:"admins"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if !s.mailTested.Load() {
			// They can be registered once and get their codes by mail: a
			// mail server that does not work would leave nobody able to
			// log in.
			return nil, fmt.Errorf("%w: send a test mail first; the first administrators get their activation codes by mail", account.ErrState)
		}
		admins := make([]account.Admin, 0, len(in.Admins))
		for _, a := range in.Admins {
			admins = append(admins, account.Admin{Name: a.Name, Email: a.Email, Phone: a.Phone, IP: a.IP, Roles: a.Roles, Approver: a.Approver})
		}
		return done, d.Bootstrap(c.actor, admins)
	}))

	// Applications.
	add("POST /v1/accounts/signup", PermAccountsApply, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			Name   string `json:"name"`
			Email  string `json:"email"`
			Dept   string `json:"dept"`
			Phone  string `json:"phone"`
			IP     string `json:"ip"`
			Role   string `json:"role"`
			Reason string `json:"reason"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		h, err := d.Signup(c.actor, account.Application{Name: in.Name, Email: in.Email, Dept: in.Dept, Phone: in.Phone, IP: in.IP, Role: in.Role, Reason: in.Reason})
		return struct {
			Handle string `json:"handle"`
		}{h}, err
	}))
	add("POST /v1/accounts/signup/resend", PermAccountsApply, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			Handle string `json:"handle"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return done, d.ResendSignupCode(c.actor, in.Handle)
	}))
	add("POST /v1/accounts/signup/verify", PermAccountsApply, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			Handle string `json:"handle"`
			Code   string `json:"code"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		rc, err := d.VerifyEmail(c.actor, in.Handle, in.Code)
		if err != nil {
			return nil, err
		}
		return struct {
			ID        string       `json:"id"`
			IP        string       `json:"ip"`
			Expires   time.Time    `json:"expires"`
			Need      int          `json:"need"`
			Approvers []contactOut `json:"approvers"`
		}{rc.ID, rc.IP, rc.Expires, rc.Need, contactsOut(rc.Approvers)}, nil
	}))
	add("POST /v1/accounts/activation/start", PermAccountsApply, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			Code string `json:"code"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		act, err := d.ActivationStart(c.actor, in.Code)
		if err != nil {
			return nil, err
		}
		// The address holds the new OTP seed. It goes to the person's
		// screen as a QR code, once, and the caller must not keep it.
		return struct {
			Email  string `json:"email"`
			OTPURI string `json:"otp_uri"`
		}{act.Email, act.URI}, nil
	}))
	add("POST /v1/accounts/activation/finish", PermAccountsApply, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			Code     string `json:"code"`
			Password string `json:"password"`
			OTP      string `json:"otp"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		codes, err := d.ActivationFinish(c.actor, in.Code, in.Password, in.OTP)
		if err != nil {
			return nil, err
		}
		return struct {
			RecoveryCodes []string `json:"recovery_codes"`
		}{codes}, nil
	}))

	// Logins. The door is the client's, from the configuration.
	add("POST /v1/accounts/login/start", PermAccountsLogin, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			Email    string `json:"email"`
			Password string `json:"password"`
			Source   string `json:"source"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		tk, err := d.LoginStart(c.actor, c.client.Door, in.Email, in.Password, in.Source)
		return struct {
			Ticket string `json:"ticket"`
		}{tk}, err
	}))
	add("POST /v1/accounts/login/resend", PermAccountsLogin, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			Ticket string `json:"ticket"`
			Source string `json:"source"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return done, d.LoginResend(c.actor, in.Ticket, in.Source)
	}))
	add("POST /v1/accounts/login/finish", PermAccountsLogin, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			Ticket       string `json:"ticket"`
			OTP          string `json:"otp"`
			MailCode     string `json:"mail_code"`
			RecoveryCode string `json:"recovery_code"`
			Source       string `json:"source"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		id, err := d.LoginFinish(c.actor, c.client.Door, in.Ticket, in.OTP, in.MailCode, in.RecoveryCode, in.Source)
		if err != nil {
			return nil, err
		}
		return idOut(id), nil
	}))
	// Who a session belongs to, asked on every request a person makes
	// after their login.
	add("POST /v1/accounts/session", PermAccountsLogin, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in sessionIn
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		id, err := d.Session(c.actor, c.client.Door, in.Session, in.Source)
		if err != nil {
			return nil, err
		}
		return idOut(id), nil
	}))
	add("POST /v1/accounts/logout", PermAccountsLogin, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			Session string `json:"session"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return done, d.Logout(c.actor, c.client.Door, in.Session)
	}))

	// What the screens list.
	add("GET /v1/accounts", PermAccountsRead, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		as, err := d.Accounts()
		if err != nil {
			return nil, err
		}
		out := struct {
			Accounts []accountOut `json:"accounts"`
		}{[]accountOut{}}
		for _, a := range as {
			out.Accounts = append(out.Accounts, accountOut{Email: a.Email, Name: a.Name, Dept: a.Dept, Phone: a.Phone, IP: a.IP, Roles: a.Roles,
				Approver: a.Approver, State: a.State, LockReason: a.LockReason, RecoveryCodes: a.Recovery, LastLogin: when(a.LastLogin), LockedUntil: when(a.LockedUntil)})
		}
		return out, nil
	}))
	add("GET /v1/accounts/approvers", PermAccountsRead, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		cs, err := d.Approvers()
		return struct {
			Approvers []contactOut `json:"approvers"`
		}{contactsOut(cs)}, err
	}))
	add("GET /v1/accounts/allowed-ips", PermAccountsRead, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		ips, err := d.AllowedIPs()
		return struct {
			IPs []string `json:"ips"`
		}{ips}, err
	}))
	add("GET /v1/accounts/requests", PermAccountsRead, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		list, unverified, err := d.Requests()
		if err != nil {
			return nil, err
		}
		out := struct {
			Requests   []requestOut `json:"requests"`
			Unverified int          `json:"unverified"`
		}{[]requestOut{}, unverified}
		for _, q := range list {
			out.Requests = append(out.Requests, reqOut(q))
		}
		return out, nil
	}))

	// Decisions. Each carries the approver's OTP, which the directory
	// checks: a caller cannot approve in someone's name without it.
	add("POST /v1/accounts/requests/{id}/approve", PermAccountsDecide, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			sessionIn
			OTP string `json:"otp"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		who, err := d.Session(c.actor, c.client.Door, in.Session, in.Source)
		if err != nil {
			return nil, err
		}
		info, err := d.Approve(c.actor, r.PathValue("id"), who.Email, in.OTP)
		if err != nil {
			return nil, err
		}
		return reqOut(info), nil
	}))
	add("POST /v1/accounts/requests/{id}/reject", PermAccountsDecide, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			sessionIn
			OTP    string `json:"otp"`
			Reason string `json:"reason"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		who, err := d.Session(c.actor, c.client.Door, in.Session, in.Source)
		if err != nil {
			return nil, err
		}
		info, err := d.Reject(c.actor, r.PathValue("id"), who.Email, in.OTP, in.Reason)
		if err != nil {
			return nil, err
		}
		return reqOut(info), nil
	}))

	// Steps that close something. The caller vouches for who is logged in.
	// Unlocking opens an account, so it is an approver's decision.
	add("POST /v1/accounts/unlock", PermAccountsDecide, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			sessionIn
			OTP   string `json:"otp"`
			Email string `json:"email"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		who, err := d.Session(c.actor, c.client.Door, in.Session, in.Source)
		if err != nil {
			return nil, err
		}
		return struct{}{}, d.Unlock(c.actor, who.Email, in.OTP, in.Email)
	}))
	add("POST /v1/accounts/lock", PermAccountsManage, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			sessionIn
			Email  string `json:"email"`
			Reason string `json:"reason"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		who, err := d.Session(c.actor, c.client.Door, in.Session, in.Source)
		if err != nil {
			return nil, err
		}
		return done, d.Lock(c.actor, who.Email, in.Email, in.Reason)
	}))
	add("POST /v1/accounts/activation/resend", PermAccountsManage, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			sessionIn
			Email string `json:"email"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		who, err := d.Session(c.actor, c.client.Door, in.Session, in.Source)
		if err != nil {
			return nil, err
		}
		return done, d.ResendActivation(c.actor, who.Email, in.Email)
	}))
}

// classifyAccount turns the directory's errors into answers. A wrong
// code, password or OTP is one answer, whatever was wrong.
func classifyAccount(err error) (int, string) {
	short := func(prefix string) string {
		return strings.TrimPrefix(strings.TrimPrefix(err.Error(), "account: "), prefix)
	}
	switch {
	case errors.Is(err, errMail):
		// Only the admin socket gets here; the reason helps whoever sets
		// the mail server up, and holds nothing of a mail.
		return http.StatusBadGateway, strings.TrimPrefix(err.Error(), "api: ")
	case errors.Is(err, errNoMailLogin):
		return http.StatusConflict, strings.TrimPrefix(err.Error(), "api: ")
	case errors.Is(err, errNoAccounts):
		return http.StatusServiceUnavailable, "accounts are not set up on this key node"
	case errors.Is(err, account.ErrNoSession):
		return http.StatusUnauthorized, "not logged in"
	case errors.Is(err, account.ErrCode):
		return http.StatusForbidden, "that did not match"
	case errors.Is(err, account.ErrWeakPassword):
		return http.StatusBadRequest, fmt.Sprintf("the password must be %d to %d characters with letters, digits and symbols", account.MinPassword, account.MaxPassword)
	case errors.Is(err, account.ErrInvalid):
		return http.StatusBadRequest, short("invalid request: ")
	case errors.Is(err, account.ErrDenied):
		return http.StatusForbidden, "not allowed"
	case errors.Is(err, account.ErrNotFound):
		return http.StatusNotFound, "not found"
	case errors.Is(err, account.ErrState):
		return http.StatusConflict, short("not in a state for that: ")
	case errors.Is(err, account.ErrTooMany):
		return http.StatusTooManyRequests, "too many requests; try again later"
	}
	return 0, ""
}

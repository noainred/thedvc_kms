package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/kms"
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
	MFA           bool       `json:"mfa"`
	LastLogin     *time.Time `json:"last_login,omitempty"`
	LockedUntil   *time.Time `json:"locked_until,omitempty"`
	Shut          []shutOut  `json:"shut,omitempty"`
	Opens         []string   `json:"opens"` // the closed doors the account has business at
	KeyShare      int        `json:"key_share,omitempty"`
}

// firewallOut is what is known of one node's firewall.
type firewallOut struct {
	Name     string     `json:"name"`
	Current  bool       `json:"current"`
	Lost     bool       `json:"lost"`
	Seen     *time.Time `json:"seen,omitempty"`
	Applied  *time.Time `json:"applied,omitempty"`
	Restored *time.Time `json:"restored,omitempty"`
	Console  []string   `json:"console"`
	Devices  []string   `json:"devices"`
}

func orNone(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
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
	Mails        []deliveryOut `json:"mails,omitempty"`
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

func acctOut(a account.AccountInfo) accountOut {
	out := accountOut{Email: a.Email, Name: a.Name, Dept: a.Dept, Phone: a.Phone, IP: a.IP, Roles: a.Roles, Approver: a.Approver, State: a.State,
		LockReason: a.LockReason, KeyShare: a.Share, RecoveryCodes: a.Recovery, MFA: a.MFA, LastLogin: when(a.LastLogin), LockedUntil: when(a.LockedUntil), Opens: a.Opens}
	for _, s := range a.Shut {
		out.Shut = append(out.Shut, shutOut{s.Door, s.From, s.Until})
	}
	return out
}

func reqOut(r account.RequestInfo) requestOut {
	out := requestOut{ID: r.ID, Email: r.Email, Name: r.Name, Dept: r.Dept, Phone: r.Phone, IP: r.IP, Role: r.Role,
		Reason: r.Reason, State: r.State, Received: r.Received, Expires: r.Expires, Closed: when(r.Closed),
		Approvals: []approvalOut{}, Need: account.NeedApprovals, RejectedBy: r.RejectedBy, RejectReason: r.RejectReason, Warnings: r.Warnings,
		Mails: mailsOut(r.Mails)}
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

// door is the way in whose logins the caller passes on. The local admin
// socket has none: nobody is logged in there.
func (c caller) door() string {
	if c.client == nil {
		return ""
	}
	return c.client.Door
}

// as marks the caller's requests with the address of the person they are
// made for. The session was good, so the address is the one of the
// login.
func (c caller) as(source string) kms.Actor {
	a := c.actor
	if ip, err := netip.ParseAddr(strings.TrimSpace(source)); err == nil {
		a.From = ip.Unmap().WithZone("").String()
	}
	return a
}

// visitor marks a caller's requests with the address of a person who is
// not logged in: an applicant, or somebody activating an account. The
// address goes into the audit log and is counted, so a page server has
// to give it. The local admin socket has none to give.
func (c caller) visitor(source string) (kms.Actor, error) {
	a := c.as(source)
	if a.From == "" && !c.local {
		return a, fmt.Errorf("%w: the address the person connects from is missing", account.ErrInvalid)
	}
	return a, nil
}

type shutOut struct {
	Door  string    `json:"door"`
	From  string    `json:"from"` // empty: every address the account is not at home at
	Until time.Time `json:"until"`
}

type deliveryOut struct {
	Kind  string    `json:"kind"`
	To    string    `json:"to"`
	State string    `json:"state"`
	Tries int       `json:"tries,omitempty"`
	At    time.Time `json:"at"`
	Again bool      `json:"again,omitempty"` // it failed and can be sent once more
}

func mailsOut(list []account.Delivery) []deliveryOut {
	out := make([]deliveryOut, 0, len(list))
	for _, dl := range list {
		out = append(out, deliveryOut{dl.Kind, dl.To, dl.State, dl.Tries, dl.At, dl.Again})
	}
	return out
}

type changeOut struct {
	ID           string        `json:"id"`
	Kind         string        `json:"kind"`
	Subject      string        `json:"subject"`
	SubjectName  string        `json:"subject_name,omitempty"`
	By           string        `json:"by"`
	Reason       string        `json:"reason"`
	State        string        `json:"state"`
	IP           string        `json:"ip,omitempty"`
	OldIP        string        `json:"old_ip,omitempty"`
	Roles        []string      `json:"roles,omitempty"`
	OldRoles     []string      `json:"old_roles,omitempty"`
	Grant        bool          `json:"grant,omitempty"`
	Created      time.Time     `json:"created"`
	Expires      time.Time     `json:"expires"`
	Closed       *time.Time    `json:"closed,omitempty"`
	Approvals    []approvalOut `json:"approvals"`
	Need         int           `json:"need"`
	RejectedBy   string        `json:"rejected_by,omitempty"`
	RejectReason string        `json:"reject_reason,omitempty"`
	Warnings     []string      `json:"warnings,omitempty"`
	Mails        []deliveryOut `json:"mails,omitempty"`
}

func chgOut(c account.ChangeInfo) changeOut {
	out := changeOut{ID: c.ID, Kind: c.Kind, Subject: c.Subject, SubjectName: c.SubjectName, By: c.By, Reason: c.Reason, State: c.State,
		IP: c.IP, Roles: c.Roles, OldRoles: c.OldRoles, Grant: c.Grant, Created: c.Created, Expires: c.Expires, Closed: when(c.Closed),
		Approvals: []approvalOut{}, Need: c.Need, RejectedBy: c.RejectedBy, RejectReason: c.RejectReason, Warnings: c.Warnings, Mails: mailsOut(c.Mails)}
	if c.Kind == account.ChangeIP {
		out.OldIP = c.OldIP
	}
	if c.Kind != account.ChangeRoles {
		out.OldRoles = nil
	}
	for _, a := range c.Approvals {
		out.Approvals = append(out.Approvals, approvalOut{By: a.By, At: a.At})
	}
	return out
}

// emergencyIn is an account.Emergency, with the key shares it takes.
type emergencyIn struct {
	Kind   string   `json:"kind"`
	Email  string   `json:"email"`
	IP     string   `json:"ip,omitempty"`
	Reason string   `json:"reason"`
	Shares []string `json:"shares,omitempty"`
}

func (in emergencyIn) what() account.Emergency {
	return account.Emergency{Kind: in.Kind, Subject: in.Email, IP: in.IP, Reason: in.Reason}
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

	// An account mended with key shares, for when no approver can get in.
	add("POST /v1/accounts/emergency/plan", permLocal, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in emergencyIn
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if len(in.Shares) != 0 {
			return nil, fmt.Errorf("%w: a plan takes no key shares", kms.ErrInvalid)
		}
		p, err := d.PlanEmergency(in.what())
		if err != nil {
			return nil, err
		}
		return struct {
			Email    string   `json:"email"`
			Name     string   `json:"name"`
			State    string   `json:"state"`
			Roles    []string `json:"roles"`
			Approver bool     `json:"approver"`
			IP       string   `json:"ip"`
			Need     int      `json:"need"`
			Warnings []string `json:"warnings,omitempty"`
		}{p.Email, p.Name, p.State, p.Roles, p.Approver, p.OldIP, p.Need, p.Warnings}, nil
	}))
	add("POST /v1/accounts/emergency", permLocal, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in emergencyIn
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		shares, err := decodeShares(in.Shares)
		if err != nil {
			return nil, err
		}
		defer wipeAll(shares)
		return done, d.Emergency(c.actor, in.what(), shares)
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
			Source string `json:"source"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		who, err := c.visitor(in.Source)
		if err != nil {
			return nil, err
		}
		h, err := d.Signup(who, account.Application{Name: in.Name, Email: in.Email, Dept: in.Dept, Phone: in.Phone, IP: in.IP, Role: in.Role, Reason: in.Reason})
		return struct {
			Handle string `json:"handle"`
		}{h}, err
	}))
	add("POST /v1/accounts/signup/resend", PermAccountsApply, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			Handle string `json:"handle"`
			Source string `json:"source"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		who, err := c.visitor(in.Source)
		if err != nil {
			return nil, err
		}
		return done, d.ResendSignupCode(who, in.Handle)
	}))
	add("POST /v1/accounts/signup/verify", PermAccountsApply, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			Handle string `json:"handle"`
			Code   string `json:"code"`
			Source string `json:"source"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		who, err := c.visitor(in.Source)
		if err != nil {
			return nil, err
		}
		rc, err := d.VerifyEmail(who, in.Handle, in.Code)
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
			Code   string `json:"code"`
			Source string `json:"source"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		who, err := c.visitor(in.Source)
		if err != nil {
			return nil, err
		}
		act, err := d.ActivationStart(who, in.Code)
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
			Source   string `json:"source"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		who, err := c.visitor(in.Source)
		if err != nil {
			return nil, err
		}
		codes, err := d.ActivationFinish(who, in.Code, in.Password, in.OTP)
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
		tk, err := d.LoginStart(c.actor, c.door(), in.Email, in.Password, in.Source)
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
		id, err := d.LoginFinish(c.actor, c.door(), in.Ticket, in.OTP, in.MailCode, in.RecoveryCode, in.Source)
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
		id, err := d.Session(c.actor, c.door(), in.Session, in.Source)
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
		return done, d.Logout(c.actor, c.door(), in.Session)
	}))

	// What the screens list. The lists hold names, phone numbers and
	// addresses. A node cannot read them on its own: each is read for
	// somebody who is logged in at the console and whose role lets them.
	list := func(pattern, what string, h func(d *account.Directory) (any, error)) {
		add(pattern, PermAccountsRead, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
			var in sessionIn
			if err := decode(r, &in); err != nil {
				return nil, err
			}
			if _, err := d.Reader(c.actor, c.door(), in.Session, in.Source, what); err != nil {
				return nil, err
			}
			return h(d)
		}))
	}
	list("POST /v1/accounts/list", "accounts", func(d *account.Directory) (any, error) {
		as, err := d.Accounts()
		if err != nil {
			return nil, err
		}
		out := struct {
			Accounts []accountOut `json:"accounts"`
		}{[]accountOut{}}
		for _, a := range as {
			out.Accounts = append(out.Accounts, acctOut(a))
		}
		return out, nil
	})
	list("POST /v1/accounts/approvers/list", "approvers", func(d *account.Directory) (any, error) {
		cs, err := d.Approvers()
		return struct {
			Approvers []contactOut `json:"approvers"`
		}{contactsOut(cs)}, err
	})
	list("POST /v1/accounts/requests/list", "applications", func(d *account.Directory) (any, error) {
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
	})
	list("POST /v1/accounts/changes/list", "changes", func(d *account.Directory) (any, error) {
		list, err := d.Changes()
		if err != nil {
			return nil, err
		}
		out := struct {
			Changes []changeOut `json:"changes"`
		}{[]changeOut{}}
		for _, q := range list {
			out.Changes = append(out.Changes, chgOut(q))
		}
		return out, nil
	})
	list("POST /v1/accounts/firewall", "firewall", func(d *account.Directory) (any, error) {
		nodes, err := d.FirewallNodes(s.firewalls)
		if err != nil {
			return nil, err
		}
		out := struct {
			Nodes []firewallOut `json:"nodes"`
		}{[]firewallOut{}}
		for _, n := range nodes {
			out.Nodes = append(out.Nodes, firewallOut{Name: n.Name, Current: n.Current, Lost: n.Lost, Seen: when(n.Seen), Applied: when(n.Applied),
				Restored: when(n.Restored), Console: orNone(n.Has.Console), Devices: orNone(n.Has.Devices)})
		}
		return out, nil
	})
	// Which nodes there are, and what is good of their certificates.
	list("POST /v1/accounts/nodes", "nodes", func(*account.Directory) (any, error) { return s.nodeList() })
	// How far the recovery server is.
	list("POST /v1/accounts/recovery", "recovery", func(*account.Directory) (any, error) { return s.recoverySeen() })
	// What the firewalls let in: addresses and nothing about whose they
	// are. A node's firewall asks for it on its own, with nobody logged
	// in, and says what it has in force.
	add("POST /v1/firewall/sync", PermAccountsIPs, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			Applied  string `json:"applied"`
			Restored string `json:"restored"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		l, err := d.FirewallSync(c.actor, in.Applied, in.Restored)
		if err != nil {
			return nil, err
		}
		return struct {
			Console  []string `json:"console"`
			Devices  []string `json:"devices"`
			Revision string   `json:"revision"`
		}{orNone(l.Console), orNone(l.Devices), l.Revision()}, nil
	}))

	// What a person sees and does about their own account.
	add("POST /v1/accounts/self", PermAccountsSelf, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in sessionIn
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		me, err := d.Self(c.actor, c.door(), in.Session, in.Source)
		if err != nil {
			return nil, err
		}
		out := struct {
			accountOut
			PasswordSet *time.Time          `json:"password_set,omitempty"`
			OTPSet      *time.Time          `json:"otp_set,omitempty"`
			RecoverySet *time.Time          `json:"recovery_set,omitempty"`
			Recent      []account.AuthEvent `json:"recent"`
			Changes     []changeOut         `json:"changes"`
		}{accountOut: acctOut(me.AccountInfo), PasswordSet: when(me.PasswordSet), OTPSet: when(me.OTPSet), RecoverySet: when(me.RecoverySet), Recent: me.Recent, Changes: []changeOut{}}
		for _, q := range me.Changes {
			out.Changes = append(out.Changes, chgOut(q))
		}
		return out, nil
	}))
	add("POST /v1/accounts/self/otp/start", PermAccountsSelf, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			sessionIn
			OTP string `json:"otp"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		act, err := d.OTPStart(c.actor, c.door(), in.Session, in.Source, in.OTP)
		if err != nil {
			return nil, err
		}
		return struct {
			Email  string `json:"email"`
			OTPURI string `json:"otp_uri"`
		}{act.Email, act.URI}, nil
	}))
	add("POST /v1/accounts/self/otp/finish", PermAccountsSelf, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			sessionIn
			OTP string `json:"otp"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return done, d.OTPFinish(c.actor, c.door(), in.Session, in.Source, in.OTP)
	}))
	add("POST /v1/accounts/self/password", PermAccountsSelf, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			sessionIn
			Password    string `json:"password"`
			NewPassword string `json:"new_password"`
			OTP         string `json:"otp"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return done, d.ChangePassword(c.actor, c.door(), in.Session, in.Source, in.Password, in.NewPassword, in.OTP)
	}))
	add("POST /v1/accounts/self/recovery", PermAccountsSelf, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			sessionIn
			OTP string `json:"otp"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		codes, err := d.NewRecoveryCodes(c.actor, c.door(), in.Session, in.Source, in.OTP)
		if err != nil {
			return nil, err
		}
		return struct {
			RecoveryCodes []string `json:"recovery_codes"`
		}{codes}, nil
	}))

	// Changes to an account that exists. Whoever asks gives an OTP, and
	// so does whoever decides.
	add("POST /v1/accounts/changes", PermAccountsSelf, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			sessionIn
			OTP     string   `json:"otp"`
			Kind    string   `json:"kind"`
			Subject string   `json:"subject"`
			IP      string   `json:"ip"`
			Roles   []string `json:"roles"`
			Grant   bool     `json:"grant"`
			Reason  string   `json:"reason"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		who, err := d.Session(c.actor, c.door(), in.Session, in.Source)
		if err != nil {
			return nil, err
		}
		rc, err := d.RequestChange(c.as(in.Source), c.door(), who.Email, in.OTP,
			account.Change{Kind: in.Kind, Subject: in.Subject, IP: in.IP, Roles: in.Roles, Grant: in.Grant, Reason: in.Reason})
		if err != nil {
			return nil, err
		}
		return struct {
			ID        string       `json:"id"`
			Need      int          `json:"need"`
			Expires   time.Time    `json:"expires"`
			Approvers []contactOut `json:"approvers"`
		}{rc.ID, rc.Need, rc.Expires, contactsOut(rc.Approvers)}, nil
	}))
	add("POST /v1/accounts/changes/{id}/approve", PermAccountsDecide, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			sessionIn
			OTP string `json:"otp"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		who, err := d.Session(c.actor, c.door(), in.Session, in.Source)
		if err != nil {
			return nil, err
		}
		info, err := d.ApproveChange(c.as(in.Source), r.PathValue("id"), who.Email, in.OTP)
		if err != nil {
			return nil, err
		}
		return chgOut(info), nil
	}))
	add("POST /v1/accounts/changes/{id}/reject", PermAccountsDecide, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			sessionIn
			OTP    string `json:"otp"`
			Reason string `json:"reason"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		who, err := d.Session(c.actor, c.door(), in.Session, in.Source)
		if err != nil {
			return nil, err
		}
		info, err := d.RejectChange(c.as(in.Source), r.PathValue("id"), who.Email, in.OTP, in.Reason)
		if err != nil {
			return nil, err
		}
		return chgOut(info), nil
	}))
	// Mails of a request that could not be delivered, once more.
	add("POST /v1/accounts/mail/resend", PermAccountsManage, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			sessionIn
			Request string `json:"request"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		who, err := d.Session(c.actor, c.door(), in.Session, in.Source)
		if err != nil {
			return nil, err
		}
		n, err := d.ResendMail(c.as(in.Source), who.Email, in.Request)
		return struct {
			Sent int `json:"sent"`
		}{n}, err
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
		who, err := d.Session(c.actor, c.door(), in.Session, in.Source)
		if err != nil {
			return nil, err
		}
		info, err := d.Approve(c.as(in.Source), r.PathValue("id"), who.Email, in.OTP)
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
		who, err := d.Session(c.actor, c.door(), in.Session, in.Source)
		if err != nil {
			return nil, err
		}
		info, err := d.Reject(c.as(in.Source), r.PathValue("id"), who.Email, in.OTP, in.Reason)
		if err != nil {
			return nil, err
		}
		return reqOut(info), nil
	}))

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
		who, err := d.Session(c.actor, c.door(), in.Session, in.Source)
		if err != nil {
			return nil, err
		}
		return struct{}{}, d.Unlock(c.as(in.Source), who.Email, in.OTP, in.Email)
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
		who, err := d.Session(c.actor, c.door(), in.Session, in.Source)
		if err != nil {
			return nil, err
		}
		return done, d.Lock(c.as(in.Source), who.Email, in.Email, in.Reason)
	}))
	add("POST /v1/accounts/activation/resend", PermAccountsManage, false, with(func(d *account.Directory, c caller, r *http.Request) (any, error) {
		var in struct {
			sessionIn
			Email string `json:"email"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		who, err := d.Session(c.actor, c.door(), in.Session, in.Source)
		if err != nil {
			return nil, err
		}
		return done, d.ResendActivation(c.as(in.Source), who.Email, in.Email)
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

package keyclient

import (
	"context"
	"net/url"
	"time"
)

// What the management console asks the key node. A request made for a
// person carries that person's session and the address they are at; the
// key node works out who it is. This node never names a person.

// Identity is who is logged in.
type Identity struct {
	Email      string    `json:"email"`
	Name       string    `json:"name"`
	Roles      []string  `json:"roles"`
	Approver   bool      `json:"approver"`
	IP         string    `json:"ip"`
	Door       string    `json:"door"`
	FirstLogin bool      `json:"first_login"`
	Session    string    `json:"session"` // at a login only
	Until      time.Time `json:"until"`   // when the session ends if it is not used again
}

// Has reports whether the person holds a role.
func (id Identity) Has(role string) bool {
	for _, r := range id.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// Person is the session and address a request is made with.
type Person struct {
	Session string `json:"session"`
	Source  string `json:"source"`
}

// LoginStart passes on a mail address and a password. The key node
// answers with a ticket for the second step whether they were right or
// not; only the mail it sends, or does not send, differs.
func (c *Client) LoginStart(ctx context.Context, email, password, source string) (ticket string, err error) {
	var out struct {
		Ticket string `json:"ticket"`
	}
	err = c.post(ctx, pathLogin, map[string]string{"email": email, "password": password, "source": source}, &out)
	return out.Ticket, err
}

// LoginResend asks for the mail code again.
func (c *Client) LoginResend(ctx context.Context, ticket, source string) error {
	return c.post(ctx, "/v1/accounts/login/resend", map[string]string{"ticket": ticket, "source": source}, nil)
}

// LoginFinish passes on the OTP and the mail code, or a recovery code in
// place of the mail code. The answer holds the session.
func (c *Client) LoginFinish(ctx context.Context, ticket, otp, mailCode, recoveryCode, source string) (Identity, error) {
	var id Identity
	err := c.post(ctx, "/v1/accounts/login/finish", map[string]string{"ticket": ticket, "otp": otp, "mail_code": mailCode,
		"recovery_code": recoveryCode, "source": source}, &id)
	return id, err
}

// Session asks who a session belongs to.
func (c *Client) Session(ctx context.Context, p Person) (Identity, error) {
	var id Identity
	err := c.post(ctx, "/v1/accounts/session", p, &id)
	return id, err
}

// Logout ends a session.
func (c *Client) Logout(ctx context.Context, session string) error {
	return c.post(ctx, "/v1/accounts/logout", map[string]string{"session": session}, nil)
}

// Approval is one approver's yes.
type Approval struct {
	By string    `json:"by"`
	At time.Time `json:"at"`
}

// Request is an application for an account.
type Request struct {
	ID           string     `json:"id"`
	Email        string     `json:"email"`
	Name         string     `json:"name"`
	Dept         string     `json:"dept"`
	Phone        string     `json:"phone"`
	IP           string     `json:"ip"`
	Role         string     `json:"role"`
	Reason       string     `json:"reason"`
	State        string     `json:"state"` // pending, approved, rejected, expired
	Received     time.Time  `json:"received"`
	Expires      time.Time  `json:"expires"`
	Closed       *time.Time `json:"closed"`
	Approvals    []Approval `json:"approvals"`
	Need         int        `json:"need"`
	RejectedBy   string     `json:"rejected_by"`
	RejectReason string     `json:"reject_reason"`
	Warnings     []string   `json:"warnings"`
	Mails        []Delivery `json:"mails"`
}

// Delivery is how one mail about a request fared.
type Delivery struct {
	Kind  string    `json:"kind"`
	To    string    `json:"to"`
	State string    `json:"state"` // queued, retrying, sent, failed
	Tries int       `json:"tries"`
	At    time.Time `json:"at"`
	Again bool      `json:"again"` // it failed and can be sent once more
}

// Requests lists the applications, newest first, and counts those whose
// mail address has not been confirmed. Like the other lists it is read
// for somebody: the key node checks that their role lets them.
func (c *Client) Requests(ctx context.Context, p Person) (list []Request, unverified int, err error) {
	var out struct {
		Requests   []Request `json:"requests"`
		Unverified int       `json:"unverified"`
	}
	err = c.post(ctx, "/v1/accounts/requests/list", p, &out)
	return out.Requests, out.Unverified, err
}

// Shut is an address an account takes no password from for a while,
// after wrong ones, through one of the doors. From is empty for every
// address the account has not been used at.
type Shut struct {
	Door  string    `json:"door"`
	From  string    `json:"from"`
	Until time.Time `json:"until"`
}

// Account is an account as the users screen shows it.
type Account struct {
	Email         string     `json:"email"`
	Name          string     `json:"name"`
	Dept          string     `json:"dept"`
	Phone         string     `json:"phone"`
	IP            string     `json:"ip"`
	Roles         []string   `json:"roles"`
	Approver      bool       `json:"approver"`
	State         string     `json:"state"` // activating, activated, active, locked
	LockReason    string     `json:"lock_reason"`
	LockedUntil   *time.Time `json:"locked_until"`
	Shut          []Shut     `json:"shut"`
	Opens         []string   `json:"opens"`     // the closed doors it has business at: "console", "devices"
	KeyShare      int        `json:"key_share"` // number of the key share its owner keeps, 0 for none, -1 if that is not recorded
	LastLogin     *time.Time `json:"last_login"`
	RecoveryCodes int        `json:"recovery_codes"` // how many are left
	MFA           bool       `json:"mfa"`            // whether an OTP is registered
}

// Accounts lists every account.
func (c *Client) Accounts(ctx context.Context, p Person) ([]Account, error) {
	var out struct {
		Accounts []Account `json:"accounts"`
	}
	err := c.post(ctx, "/v1/accounts/list", p, &out)
	return out.Accounts, err
}

// Firewalls lists what is known of each node's firewall.
func (c *Client) Firewalls(ctx context.Context, p Person) ([]Firewall, error) {
	var out struct {
		Nodes []Firewall `json:"nodes"`
	}
	err := c.post(ctx, "/v1/accounts/firewall", p, &out)
	return out.Nodes, err
}

// NodeCert is a node as the key node's own CA knows it.
type NodeCert struct {
	Name   string    `json:"name"`
	State  string    `json:"state"`
	Serial string    `json:"serial"`
	From   time.Time `json:"from"`
	Until  time.Time `json:"until"`
	Code   time.Time `json:"code"` // until when an enrolment code is good
	At     time.Time `json:"at"`   // of the revocation
	By     string    `json:"by"`
	Reason string    `json:"reason"`
	Listed bool      `json:"listed"`
}

// NodeCA is the certificate of that CA and of the root above it.
type NodeCA struct {
	Subject    string    `json:"subject"`
	Until      time.Time `json:"until"`
	KeyVersion int       `json:"key_version"`
	Root       string    `json:"root"`
	RootPrint  string    `json:"root_print"`
	RootUntil  time.Time `json:"root_until"`
}

// NodeCerts is what there is to see of the nodes' certificates. On is
// false when the company's own CA certifies the nodes.
type NodeCerts struct {
	On    bool       `json:"on"`
	Until time.Time  `json:"until"` // of the key node's own
	CA    *NodeCA    `json:"ca"`
	Nodes []NodeCert `json:"nodes"`
}

// What can be wrong with the recovery server, as the key node names it.
const (
	TroubleAway    = "away"
	TroubleRefused = "refused"
	TroubleFull    = "full"
	TroubleForeign = "foreign"
	TroubleCopy    = "copy"
)

// Recovery is how far the recovery server is. Trouble names the kind of
// problem; one that is not in the list above is another.
type Recovery struct {
	On      bool      `json:"on"`
	Name    string    `json:"name"`
	Set     time.Time `json:"set"`
	Linked  bool      `json:"linked"`
	Trouble string    `json:"trouble"`
	Since   time.Time `json:"since"`
	Began   time.Time `json:"began"`
	Sent    time.Time `json:"sent"`
	Waiting uint64    `json:"waiting"` // changes that are only at the key node
	Copy    time.Time `json:"copy"`
	Size    int64     `json:"size"`
	Free    int64     `json:"free"`
	Keys    bool      `json:"keys"` // keys can be made
}

// Recovery says how far the recovery server is.
func (c *Client) Recovery(ctx context.Context, p Person) (Recovery, error) {
	var out Recovery
	err := c.post(ctx, "/v1/accounts/recovery", p, &out)
	return out, err
}

// NodeCerts lists the nodes and their certificates.
func (c *Client) NodeCerts(ctx context.Context, p Person) (NodeCerts, error) {
	var out NodeCerts
	err := c.post(ctx, "/v1/accounts/nodes", p, &out)
	return out, err
}

// Approvers lists who holds the approval right and can use it.
func (c *Client) Approvers(ctx context.Context, p Person) ([]Contact, error) {
	var out struct {
		Approvers []Contact `json:"approvers"`
	}
	err := c.post(ctx, "/v1/accounts/approvers/list", p, &out)
	return out.Approvers, err
}

// Approve passes on an approval by the person the session belongs to,
// with the OTP they typed for it.
func (c *Client) Approve(ctx context.Context, p Person, id, otp string) (Request, error) {
	var out Request
	err := c.post(ctx, "/v1/accounts/requests/"+url.PathEscape(id)+"/approve", struct {
		Person
		OTP string `json:"otp"`
	}{p, otp}, &out)
	return out, err
}

// Reject passes on a rejection, with its reason.
func (c *Client) Reject(ctx context.Context, p Person, id, otp, reason string) (Request, error) {
	var out Request
	err := c.post(ctx, "/v1/accounts/requests/"+url.PathEscape(id)+"/reject", struct {
		Person
		OTP    string `json:"otp"`
		Reason string `json:"reason"`
	}{p, otp, reason}, &out)
	return out, err
}

// ResendActivation asks for a new activation code to be mailed to an
// account that was approved and has not been activated.
func (c *Client) ResendActivation(ctx context.Context, p Person, email string) error {
	return c.post(ctx, "/v1/accounts/activation/resend", struct {
		Person
		Email string `json:"email"`
	}{p, email}, nil)
}

// Lock closes an account. It takes effect at once.
func (c *Client) Lock(ctx context.Context, p Person, email, reason string) error {
	return c.post(ctx, "/v1/accounts/lock", struct {
		Person
		Email  string `json:"email"`
		Reason string `json:"reason"`
	}{p, email, reason}, nil)
}

// Unlock opens a locked account, with the OTP of the approver the
// session belongs to.
func (c *Client) Unlock(ctx context.Context, p Person, email, otp string) error {
	return c.post(ctx, "/v1/accounts/unlock", struct {
		Person
		Email string `json:"email"`
		OTP   string `json:"otp"`
	}{p, email, otp}, nil)
}

// ResendMail has the mails of a request that failed sent again. It
// reports how many there were.
func (c *Client) ResendMail(ctx context.Context, p Person, request string) (int, error) {
	var out struct {
		Sent int `json:"sent"`
	}
	err := c.post(ctx, "/v1/accounts/mail/resend", struct {
		Person
		Request string `json:"request"`
	}{p, request}, &out)
	return out.Sent, err
}

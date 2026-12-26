package keyclient

import (
	"context"
	"net/url"
	"time"
)

// Changes to accounts that exist, and what a person sees and does about
// their own account.

// Kinds of change.
const (
	ChangeIP       = "ip"
	ChangeRoles    = "roles"
	ChangeApprover = "approver"
	ChangeMFAReset = "mfa-reset"
)

// Change is what is asked for.
type Change struct {
	Kind    string   `json:"kind"`
	Subject string   `json:"subject,omitempty"` // the account concerned; empty for one's own
	IP      string   `json:"ip,omitempty"`
	Roles   []string `json:"roles,omitempty"`
	Grant   bool     `json:"grant,omitempty"` // give the approval right, or take it
	Reason  string   `json:"reason"`
}

// ChangeReceipt is the answer to a request for a change.
type ChangeReceipt struct {
	ID        string    `json:"id"`
	Need      int       `json:"need"`
	Expires   time.Time `json:"expires"`
	Approvers []Contact `json:"approvers"`
}

// ChangeRequest is a request for a change, as the screens show it.
type ChangeRequest struct {
	ID           string     `json:"id"`
	Kind         string     `json:"kind"`
	Subject      string     `json:"subject"`
	SubjectName  string     `json:"subject_name"`
	By           string     `json:"by"`
	Reason       string     `json:"reason"`
	State        string     `json:"state"` // pending, approved, rejected, expired
	IP           string     `json:"ip"`
	OldIP        string     `json:"old_ip"`
	Roles        []string   `json:"roles"`
	OldRoles     []string   `json:"old_roles"`
	Grant        bool       `json:"grant"`
	Created      time.Time  `json:"created"`
	Expires      time.Time  `json:"expires"`
	Closed       *time.Time `json:"closed"`
	Approvals    []Approval `json:"approvals"`
	Need         int        `json:"need"`
	RejectedBy   string     `json:"rejected_by"`
	RejectReason string     `json:"reject_reason"`
	Warnings     []string   `json:"warnings"`
	Mails        []Delivery `json:"mails"`
}

// AskChange passes on a request for a change, with the OTP of whoever
// asks. A change to another account is taken from the console only.
func (c *Client) AskChange(ctx context.Context, p Person, otp string, in Change) (ChangeReceipt, error) {
	var out ChangeReceipt
	err := c.post(ctx, "/v1/accounts/changes", struct {
		Person
		OTP string `json:"otp"`
		Change
	}{p, otp, in}, &out)
	return out, err
}

// Changes lists the requests for changes, newest first.
func (c *Client) Changes(ctx context.Context, p Person) ([]ChangeRequest, error) {
	var out struct {
		Changes []ChangeRequest `json:"changes"`
	}
	err := c.post(ctx, "/v1/accounts/changes/list", p, &out)
	return out.Changes, err
}

// ApproveChange passes on an approval, with the approver's OTP.
func (c *Client) ApproveChange(ctx context.Context, p Person, id, otp string) (ChangeRequest, error) {
	var out ChangeRequest
	err := c.post(ctx, "/v1/accounts/changes/"+url.PathEscape(id)+"/approve", struct {
		Person
		OTP string `json:"otp"`
	}{p, otp}, &out)
	return out, err
}

// RejectChange passes on a rejection, with its reason.
func (c *Client) RejectChange(ctx context.Context, p Person, id, otp, reason string) (ChangeRequest, error) {
	var out ChangeRequest
	err := c.post(ctx, "/v1/accounts/changes/"+url.PathEscape(id)+"/reject", struct {
		Person
		OTP    string `json:"otp"`
		Reason string `json:"reason"`
	}{p, otp, reason}, &out)
	return out, err
}

// AuthEvent is one time an account proved, or failed to prove, who it is.
type AuthEvent struct {
	At    time.Time `json:"at"`
	What  string    `json:"what"`
	About string    `json:"about"` // what an OTP was asked for again for: the number of a request, or an account
	How   string    `json:"how"`   // password, otp, otp+mail, otp+recovery, password+otp
	From  string    `json:"from"`
	OK    bool      `json:"ok"`
}

// Self is an account as its owner sees it.
type Self struct {
	Account
	PasswordSet *time.Time      `json:"password_set"`
	OTPSet      *time.Time      `json:"otp_set"`
	RecoverySet *time.Time      `json:"recovery_set"`
	Recent      []AuthEvent     `json:"recent"`  // newest first
	Changes     []ChangeRequest `json:"changes"` // newest first
}

// Self asks for the account a session belongs to.
func (c *Client) Self(ctx context.Context, p Person) (Self, error) {
	var out Self
	err := c.post(ctx, "/v1/accounts/self", p, &out)
	return out, err
}

// OTPStart begins the registration of another authenticator app, with an
// OTP of the current one. The answer holds the new seed.
func (c *Client) OTPStart(ctx context.Context, p Person, otp string) (Activation, error) {
	var out Activation
	err := c.post(ctx, "/v1/accounts/self/otp/start", struct {
		Person
		OTP string `json:"otp"`
	}{p, otp}, &out)
	if err == nil && out.OTPURI == "" {
		return Activation{}, ErrUnreachable
	}
	return out, err
}

// OTPFinish passes on a code of the new app, which then takes the place
// of the old one.
func (c *Client) OTPFinish(ctx context.Context, p Person, otp string) error {
	return c.post(ctx, "/v1/accounts/self/otp/finish", struct {
		Person
		OTP string `json:"otp"`
	}{p, otp}, nil)
}

// ChangePassword puts another password in the place of the current one.
func (c *Client) ChangePassword(ctx context.Context, p Person, current, next, otp string) error {
	return c.post(ctx, "/v1/accounts/self/password", struct {
		Person
		Password    string `json:"password"`
		NewPassword string `json:"new_password"`
		OTP         string `json:"otp"`
	}{p, current, next, otp}, nil)
}

// NewRecoveryCodes asks for new recovery codes; the old ones are void.
// The codes exist in the clear only in this answer.
func (c *Client) NewRecoveryCodes(ctx context.Context, p Person, otp string) ([]string, error) {
	var out struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	err := c.post(ctx, "/v1/accounts/self/recovery", struct {
		Person
		OTP string `json:"otp"`
	}{p, otp}, &out)
	return out.RecoveryCodes, err
}

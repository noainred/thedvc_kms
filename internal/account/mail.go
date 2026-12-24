package account

import (
	"fmt"
	"time"
)

// Kinds of mail, numbered as on the mockup's "통보 메일" board where it
// numbers them.
const (
	MailSignupCode      = "signup-code"      // 0 · to the applicant
	MailReceipt         = "receipt"          // 1 · to the applicant, with the approvers
	MailApprovalRequest = "approval-request" // 2 · to every approver
	MailApproved        = "approved"         // 3 · to the applicant, with the activation code
	MailRejected        = "rejected"         // 4 · to the applicant, with the reason
	MailLoginCode       = "login-code"       // 5 · to the account logging in
	MailExists          = "exists"           // to an address that already has an account
	MailExpired         = "expired"          // to the applicant and the approvers
	MailActivationCode  = "activation-code"  // a first administrator's code, or a new code
	MailActivated       = "activated"        // to the account and to who approved it
	MailLocked          = "locked"           // to the security administrators
)

// Mail is one mail to send. What it says is put into words by the mailer;
// this is only what it is about.
//
// Code is a secret. A mail is never written to a log or to the store.
type Mail struct {
	Kind      string
	To        string
	Name      string // of the person the mail is about
	Dept      string
	Account   string // mail address of the account the mail is about
	Request   string // R-number
	Role      string
	Reason    string
	Code      string
	TTL       time.Duration // how long Code is good for
	By        []string      // who approved or rejected
	At        time.Time
	Expires   time.Time
	Approvers []Contact
}

// String leaves the code out, so that a mail printed by mistake does not
// put one in a log.
func (m Mail) String() string {
	code := ""
	if m.Code != "" {
		code = " code=(hidden)"
	}
	return fmt.Sprintf("mail %s to %s%s", m.Kind, m.To, code)
}

// GoString is String: %#v must not show the code either.
func (m Mail) GoString() string { return m.String() }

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
	MailLocked          = "locked"           // to the security administrators, and to the owner of the account; Shut says what
	MailShut            = "shut"             // to the owner, the approvers, the security administrators and the auditors: a security administrator locked the account
	MailOpened          = "opened"           // to the same: the lock was lifted
	MailDecided         = "decided"          // to an approver: what their OTP was used for just now; Result says which decision

	// Changes to an account that exists: its IP, its roles, its approval
	// right, its MFA. The board names them; they are worded in the mailer.
	MailChangeReceipt = "change-receipt"   // to who asked, with the approvers
	MailChangeRequest = "change-request"   // to every approver who may decide it
	MailChangeNotice  = "change-notice"    // to the account it is about, when someone else asked
	MailChangeResult  = "change-result"    // to who asked and to the account it is about
	MailMFAReset      = "mfa-reset"        // to the account, with a new activation code
	MailOTPChanged    = "otp-changed"      // to the account, when it registered another OTP app
	MailPassword      = "password-changed" // to the account, when it chose another password
	MailRecoveryNew   = "recovery-new"     // to the account, when it had new recovery codes made
	MailUndelivered   = "undelivered"      // to the operators: a mail could not be delivered
	MailEmergency     = "emergency"        // to the approvers, security administrators, auditors and the account: it was changed at the key node with key shares
	MailFirewall      = "firewall"         // to the security administrators: a node's firewall rules were changed by hand; Account names the node, Result what was found
	MailRekey         = "rekey"            // to the approvers, security administrators, auditors, and at the end the holders of the shares: the root key is being changed, or was; Result says which
	MailNode          = "node"             // to the approvers, security administrators and auditors, or for upkeep to the operators and security administrators: something happened to a node or the node CA; Account names the node, Result says what
	MailStandby       = "standby"          // to the approvers, security administrators and auditors, or for upkeep to the operators and security administrators: something happened to the way to the recovery server, which Account names; Result says what
	MailCluster       = "cluster"          // to the same: something happened to one of the key nodes that work as one, which Account names; Result says what
	MailBackup        = "backup"           // to the operators and security administrators: the key node could not make a backup
)

// What an approver's OTP was used for, in the Result of a MailDecided.
const (
	DecidedApprove = "approve"
	DecidedReject  = "reject"
	DecidedUnlock  = "unlock"
)

// How far a change of the root key is, in the Result of a MailRekey.
const (
	RekeyBegun   = "begun"
	RekeyDone    = "done"
	RekeyStopped = "stopped" // nothing was changed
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

	Change string // kind of change, in the mails about one
	Grant  bool   // an approval right is given, not taken
	Need   int    // approvals a change needs
	Result string // how a request ended: ReqApproved, ReqRejected, ReqExpired
	Failed string // kind of the mail that could not be delivered
	Shut   string // what wrong passwords shut; empty for a whole account
	Door   string // the way in that was shut
	Share  int    // number of the key share that who it is about keeps, or 0

	Emergency bool // it was done at the key node with key shares, not by approvers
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

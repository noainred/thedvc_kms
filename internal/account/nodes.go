package account

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// What accounts have to do with the nodes around the key node: an approver
// has a say in who becomes one, and people hear of what happens to them.

// HasApprover reports whether there is anybody who can approve something
// now. Until the first administrators have registered their OTP there is
// not.
func (d *Directory) HasApprover() (bool, error) {
	has := false
	err := d.store.View(func(tx *storage.Tx) error {
		as, err := approvers(tx)
		has = len(as) > 0
		return err
	})
	return has, err
}

// Vouch checks the OTP of one approver for something that is done at the
// key node itself and is no account's business: a new node, a certificate
// for the node CA. It returns who it was. While there is no approver yet it
// returns nobody.
func (d *Directory) Vouch(a kms.Actor, by Approved, action, target string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	has, err := d.HasApprover()
	if err != nil {
		return "", err
	}
	by.Email = strings.ToLower(strings.TrimSpace(by.Email))
	switch {
	case !has && by.Email != "":
		return "", invalid("there is no approver yet")
	case !has:
		return "", nil
	case by.Email == "":
		return "", invalid("it takes the OTP of an approver")
	}
	acct, step, err := d.reauth(a, by.Email, by.OTP, action, target, func(a *account) bool { return a.Approver })
	if err != nil {
		return "", err
	}
	err = d.change(a, func(tx *storage.Tx) (outcome, error) {
		return outcome{action: action, target: target, detail: map[string]string{"account": acct.Email}},
			accepted(tx, acct.Email, step, AuthEvent{At: d.now().UTC(), What: action, How: "otp", From: a.From})
	})
	if err != nil {
		return "", err
	}
	return acct.Email, nil
}

// Reasoned returns a reason in the form it is kept in, or says what is
// wrong with it.
func Reasoned(s string) (string, error) { return text("the reason", s, 200, true) }

// What happened to a node, in the Result of a MailNode.
const (
	NodeCode     = "code"      // an enrolment code was made
	NodeEnrolled = "enrolled"  // a node was enrolled with one
	NodeRevoked  = "revoked"   // it was shut out by somebody
	NodeCopied   = "copied"    // it was shut out because its certificate is in use twice
	NodeUnknown  = "unknown"   // a certificate of the node CA is in use that the key node did not issue
	NodeEnding   = "ending"    // it did not renew its certificate
	NodeCA       = "ca"        // the node CA has got another certificate
	NodeCARoot   = "ca-root"   // and one of another root CA
	NodeCAEnding = "ca-ending" // that of the node CA ends soon
)

// NodeNotice is what people are told about a node.
type NodeNotice struct {
	What      string
	Node      string
	Reason    string
	By        string
	At, Until time.Time
}

var nodeNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)

// NodeEvent mails what happened to a node: to those who watch over the
// system, and what is only upkeep to the operators and the security
// administrators.
func (d *Directory) NodeEvent(a kms.Actor, n NodeNotice) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if n.Node != "" && !nodeNameRE.MatchString(n.Node) {
		// Out of a certificate the key node did not issue: anybody's words.
		n.Node = ""
	}
	m := Mail{Kind: MailNode, Account: n.Node, Result: n.What, Reason: n.Reason, At: n.At, Expires: n.Until}
	if n.By != "" {
		m.By = []string{n.By}
	}
	return d.change(a, func(tx *storage.Tx) (outcome, error) {
		out := outcome{action: "node.mail", target: n.Node, detail: map[string]string{"what": n.What}}
		var err error
		switch n.What {
		case NodeEnding, NodeCAEnding:
			err = each(tx, storage.BucketAccounts, "", func(_ string, o *account) error {
				if o.usable() && (hasRole(RoleOperator)(o) || hasRole(RoleSecurity)(o)) {
					m.To = o.Email
					out.mails = append(out.mails, m)
				}
				return nil
			})
		default:
			err = tellWatchers(tx, m, "", &out)
		}
		out.detail["told"] = strconv.Itoa(len(out.mails))
		return out, err
	})
}

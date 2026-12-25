package account

import (
	"strconv"
	"time"

	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// What happened to the way to the recovery server, in the Result of a
// MailStandby.
const (
	StandbySet     = "set"     // a recovery server was set
	StandbyOff     = "off"     // it was taken out of use
	StandbyLost    = "lost"    // nothing gets there
	StandbyFull    = "full"    // because it has no room
	StandbyRefused = "refused" // because it does not know this key node
	StandbyCopy    = "copy"    // changes get there, whole copies do not
	StandbyForeign = "foreign" // another key node sends there as this one
	StandbyBack    = "back"    // it gets there again
	StandbyBehind  = "behind"  // it has something this key node has not
	StandbyLess    = "less"    // it has less than it said it had
)

// StandbyNotice is what people are told about it.
type StandbyNotice struct {
	What      string
	Server    string // the name of the recovery server
	Reason    string
	By        string
	At, Since time.Time
}

// StandbyEvent mails what happened to the way to the recovery server: what
// somebody did, or may have done, to those who watch over the system, and
// what is a matter of upkeep to the operators and the security
// administrators.
func (d *Directory) StandbyEvent(a kms.Actor, n StandbyNotice) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !nodeNameRE.MatchString(n.Server) {
		n.Server = "" // it names itself
	}
	m := Mail{Kind: MailStandby, Account: n.Server, Result: n.What, Reason: n.Reason, At: n.At, Expires: n.Since}
	if n.By != "" {
		m.By = []string{n.By}
	}
	return d.change(a, func(tx *storage.Tx) (outcome, error) {
		out := outcome{action: "recovery.mail", detail: map[string]string{"what": n.What}}
		var err error
		switch n.What {
		case StandbySet, StandbyOff, StandbyForeign, StandbyBehind, StandbyLess:
			err = tellWatchers(tx, m, "", &out)
		default:
			err = each(tx, storage.BucketAccounts, "", func(_ string, o *account) error {
				if o.usable() && (hasRole(RoleOperator)(o) || hasRole(RoleSecurity)(o)) {
					m.To = o.Email
					out.mails = append(out.mails, m)
				}
				return nil
			})
		}
		out.detail["told"] = strconv.Itoa(len(out.mails))
		return out, err
	})
}

package account

import (
	"strconv"
	"time"

	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// What happened to the key nodes that work as one, in the Result of a
// MailCluster.
const (
	ClusterLeader  = "leader"  // another key node leads
	ClusterAway    = "away"    // one cannot be reached
	ClusterBehind  = "behind"  // one does not keep up
	ClusterHalted  = "halted"  // one cannot follow any more
	ClusterBack    = "back"    // one is well again
	ClusterJoined  = "joined"  // one came in
	ClusterRemoved = "removed" // one was taken out
	// ClusterPromoted is one that goes on alone since the others are gone.
	ClusterPromoted = "promoted"
)

// ClusterNotice is what people are told about it.
type ClusterNotice struct {
	What      string
	Node      string // the key node it is about
	Before    string // who led before
	Reason    string // why it was promoted
	At, Since time.Time
}

// ClusterEvent mails it: which key nodes there are to those who watch over
// the system, and what is a matter of upkeep to the operators and the
// security administrators.
func (d *Directory) ClusterEvent(a kms.Actor, n ClusterNotice) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	m := Mail{Kind: MailCluster, Account: n.Node, Result: n.What, Reason: n.Reason, At: n.At, Expires: n.Since}
	if n.Before != "" {
		m.By = []string{n.Before}
	}
	return d.change(a, func(tx *storage.Tx) (outcome, error) {
		out := outcome{action: "cluster.mail", target: n.Node, detail: map[string]string{"what": n.What}}
		var err error
		switch n.What {
		case ClusterJoined, ClusterRemoved, ClusterPromoted:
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

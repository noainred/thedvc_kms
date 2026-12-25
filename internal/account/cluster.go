package account

import (
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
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
	ClusterBegun   = "begun"   // one is to be the first of several
	ClusterInvited = "invited" // a code was made that lets one in; Since is until when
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
	Reason    string // why somebody did it
	At, Since time.Time
}

const auxKeyNodes = "keynodes" // the key nodes people were told of, each with its key

// ClusterMembers mails which key nodes came in and which are out since
// people were told last. list has the name and the key of each there is, and
// here is the one that leads. One that comes back with another key is told
// of too: it may be another machine.
func (d *Directory) ClusterMembers(a kms.Actor, here string, list map[string]string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	was := map[string]string{}
	known := true
	if err := d.store.View(func(tx *storage.Tx) error {
		v, err := get[map[string]string](tx, storage.BucketAcctAux, auxKeyNodes)
		if errors.Is(err, ErrNotFound) {
			known = false
			return nil
		}
		if err == nil {
			was = *v
		}
		return err
	}); err != nil {
		return err
	}
	if !known {
		// The first one of a cluster. That it began is told by itself.
		was[here] = list[here]
	}
	var in, out []string
	for name, key := range list {
		if was[name] != key {
			in = append(in, name)
		}
	}
	for name := range was {
		if _, ok := list[name]; !ok {
			out = append(out, name)
		}
	}
	if known && len(in)+len(out) == 0 {
		return nil
	}
	slices.Sort(in)
	slices.Sort(out)
	return d.change(a, func(tx *storage.Tx) (outcome, error) {
		o := outcome{action: "cluster.members", target: strings.Join(slices.Sorted(maps.Keys(list)), ","), detail: map[string]string{}}
		for what, names := range map[string][]string{ClusterJoined: in, ClusterRemoved: out} {
			if len(names) != 0 {
				o.detail[what] = strings.Join(names, ",")
			}
			for _, name := range names {
				if err := tellWatchers(tx, Mail{Kind: MailCluster, Account: name, Result: what, At: d.now().UTC()}, "", &o); err != nil {
					return o, err
				}
			}
		}
		o.detail["told"] = strconv.Itoa(len(o.mails))
		return o, put(tx, storage.BucketAcctAux, auxKeyNodes, list)
	})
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
		case ClusterBegun, ClusterInvited, ClusterPromoted:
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

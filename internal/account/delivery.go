package account

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// Whether a mail arrived at the mail server is kept for the mails that
// belong to a request: the approvers' screen shows it, and a security
// administrator can have a mail that failed sent again.
//
// What is kept is which kind of mail went to whom for which request, and
// how that ended. The text of a mail is never kept, and a code is never
// kept: a mail that carried a code is not sent again, a new code is.

// States of a delivery.
const (
	MailQueued   = "queued"   // handed to the mailer
	MailRetrying = "retrying" // a try failed; another follows
	MailSent     = "sent"     // the mail server took it
	MailFailed   = "failed"   // every try failed, or the key node stopped before it was sent
)

// MailLostAfter is how long a mail may wait or be retried before it is
// taken as lost. The mailer's three tries take well under two minutes;
// what is still waiting after this was in the memory of a key node that
// has stopped since. An assumed value.
const MailLostAfter = 10 * time.Minute

const auxMail = "mail/"

// Delivery is how one mail of a request fared.
type Delivery struct {
	Request string    `json:"request"`
	Kind    string    `json:"kind"`
	To      string    `json:"to"`
	State   string    `json:"state"`
	Tries   int       `json:"tries,omitempty"`
	At      time.Time `json:"at"` // of the last change of State

	// Again says that ResendMail would send it once more. It is worked
	// out when the list is read.
	Again bool `json:"-"`
}

// carriesCode are the kinds of followed mail that hold an activation code.
var carriesCode = map[string]bool{MailApproved: true, MailActivationCode: true, MailMFAReset: true}

// forgetCodes drops what is noted about mails that carried an activation
// code to the address.
func forgetCodes(tx *storage.Tx, to string) error {
	return each(tx, storage.BucketAcctAux, auxMail, func(key string, dl *Delivery) error {
		if dl.To != to || !carriesCode[dl.Kind] {
			return nil
		}
		return tx.Delete(storage.BucketAcctAux, key)
	})
}

// tracked reports whether the delivery of a mail is followed.
func tracked(m Mail) bool {
	return (strings.HasPrefix(m.Request, "R-") || strings.HasPrefix(m.Request, "C-")) && m.Kind != MailUndelivered && m.Kind != MailDecided
}

func mailKey(request, kind, to string) string { return auxMail + request + "/" + kind + "/" + to }

// queue notes, in the transaction that decides a mail is to be sent,
// that it is on its way.
func queue(tx *storage.Tx, mails []Mail, now time.Time) error {
	for _, m := range mails {
		if !tracked(m) {
			continue
		}
		if err := put(tx, storage.BucketAcctAux, mailKey(m.Request, m.Kind, m.To), Delivery{Request: m.Request, Kind: m.Kind, To: m.To, State: MailQueued, At: now}); err != nil {
			return err
		}
	}
	return nil
}

// deliveries reads how the mails of every request fared, by request.
func deliveries(tx *storage.Tx) (map[string][]Delivery, error) {
	out := map[string][]Delivery{}
	err := each(tx, storage.BucketAcctAux, auxMail, func(_ string, dl *Delivery) error {
		if dl.State == MailFailed {
			_, ok, err := again(tx, *dl)
			if err != nil {
				return err
			}
			dl.Again = ok
		}
		out[dl.Request] = append(out[dl.Request], *dl)
		return nil
	})
	for _, list := range out {
		sort.Slice(list, func(i, j int) bool {
			if list[i].Kind != list[j].Kind {
				return list[i].Kind < list[j].Kind
			}
			return list[i].To < list[j].To
		})
	}
	return out, err
}

// MailReport is how the mailer says what became of a mail: MailRetrying
// after a try that failed, MailSent, or MailFailed. The first time a
// mail fails for good, the operators are told by mail which request and
// which kind of mail it was; that mail is not followed in turn.
//
// The mailer writes its own audit records of what it sent and what
// failed. Nothing is recorded again here.
func (d *Directory) MailReport(m Mail, state string, tries int) {
	if !tracked(m) || (state != MailRetrying && state != MailSent && state != MailFailed) {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now().UTC()
	var notices []Mail
	err := d.store.Update(func(tx *storage.Tx) error {
		key := mailKey(m.Request, m.Kind, m.To)
		dl, err := get[Delivery](tx, storage.BucketAcctAux, key)
		if err == ErrNotFound {
			return nil
		} else if err != nil {
			return err
		}
		if state == MailFailed && dl.State != MailFailed {
			if notices, err = undelivered(tx, m.Request, m.Kind, now); err != nil {
				return err
			}
		}
		dl.State, dl.Tries, dl.At = state, tries, now
		return put(tx, storage.BucketAcctAux, key, dl)
	})
	if err != nil {
		// The screen then shows the mail as still on its way until it is
		// taken as lost; the mailer's audit record says what happened.
		return
	}
	for _, n := range notices {
		d.mail.Send(n)
	}
}

// undelivered makes the notices to the operators.
func undelivered(tx *storage.Tx, request, kind string, now time.Time) ([]Mail, error) {
	var out []Mail
	err := each(tx, storage.BucketAccounts, "", func(_ string, o *account) error {
		if o.usable() && hasRole(RoleOperator)(o) {
			out = append(out, Mail{Kind: MailUndelivered, To: o.Email, Request: request, Failed: kind, At: now})
		}
		return nil
	})
	return out, err
}

// again rebuilds a mail of a request from what the store holds, to be
// sent once more. It reports false for a mail that cannot be: one that
// carried a code, or one whose request has moved on.
func again(tx *storage.Tx, dl Delivery) (Mail, bool, error) {
	if strings.HasPrefix(dl.Request, "C-") {
		c, err := get[change](tx, storage.BucketChanges, dl.Request)
		if err == ErrNotFound {
			return Mail{}, false, nil
		} else if err != nil {
			return Mail{}, false, err
		}
		subj, err := get[account](tx, storage.BucketAccounts, c.Subject)
		if err == ErrNotFound {
			return Mail{}, false, nil
		} else if err != nil {
			return Mail{}, false, err
		}
		switch {
		case dl.Kind == MailChangeResult && c.State != ReqPending:
			return c.result(subj, dl.To), true, nil
		case c.State != ReqPending:
			return Mail{}, false, nil
		case dl.Kind == MailChangeReceipt && dl.To == c.By:
			as, err := deciders(tx, c)
			return c.receipt(subj, contacts(as)), true, err
		case dl.Kind == MailChangeRequest:
			return c.ask(subj, dl.To), true, nil
		case dl.Kind == MailChangeNotice && dl.To == c.Subject:
			return c.notice(subj), true, nil
		}
		return Mail{}, false, nil
	}
	r, err := get[request](tx, storage.BucketRequests, dl.Request)
	if err == ErrNotFound {
		return Mail{}, false, nil
	} else if err != nil {
		return Mail{}, false, err
	}
	switch {
	case dl.Kind == MailReceipt && r.State == ReqPending && dl.To == r.Email:
		as, err := approvers(tx)
		return r.receipt(contacts(as)), true, err
	case dl.Kind == MailApprovalRequest && r.State == ReqPending:
		return r.ask(dl.To), true, nil
	case dl.Kind == MailRejected && r.State == ReqRejected && dl.To == r.Email:
		return r.rejected(), true, nil
	case dl.Kind == MailExpired && r.State == ReqExpired:
		return r.expired(dl.To), true, nil
	}
	return Mail{}, false, nil
}

// ResendMail sends again the mails of a request that failed. A security
// administrator does this from the approvals screen. Only a mail that
// failed is sent again, so the step cannot be used to fill someone's
// mailbox, and a mail that carried a code is not: for an account that
// waits for its activation code there is ResendActivation, which makes a
// new one. It reports how many mails were sent again.
func (d *Directory) ResendMail(a kms.Actor, by, request string) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	const action = "account.mail.resend"
	request = strings.TrimSpace(request)
	if len(request) > 16 {
		return 0, invalid("that is not the number of a request")
	}
	by, err := d.admin(a, by, RoleSecurity, action, request)
	if err != nil {
		return 0, err
	}
	n := 0
	err = d.change(as(a, by), func(tx *storage.Tx) (outcome, error) {
		out := outcome{action: action, target: request, detail: map[string]string{}}
		var failed []Delivery
		err := each(tx, storage.BucketAcctAux, auxMail+request+"/", func(_ string, dl *Delivery) error {
			if dl.State == MailFailed {
				failed = append(failed, *dl)
			}
			return nil
		})
		if err != nil {
			return outcome{}, err
		}
		var kinds []string
		for _, dl := range failed {
			m, ok, err := again(tx, dl)
			if err != nil {
				return outcome{}, err
			}
			if ok {
				out.mails = append(out.mails, m)
				kinds = append(kinds, dl.Kind)
			}
		}
		if len(out.mails) == 0 {
			out.result = fmt.Errorf("%w: %s has no mail that failed and can be sent again", ErrState, request)
			return out, nil
		}
		n = len(out.mails)
		out.detail["mails"] = strings.Join(kinds, ",")
		return out, nil
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

package account

import (
	"encoding/base64"
	"errors"
	"strconv"
	"time"

	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// A session is the state of being logged in. The key node makes it at
// the end of a login and is asked about it on every request a person
// makes afterwards: the node that serves the pages holds nothing but the
// token the browser sent, and cannot make a session or keep one alive on
// its own. Locking an account ends its sessions at once, whichever node
// they came in by.
//
// The token is 32 random bytes. The store holds a hash of it, so that
// reading the store does not give anyone a session.

// How long a session lasts. Both are assumed values.
const (
	SessionIdle = 15 * time.Minute // unused for this long, it ends
	SessionMax  = 8 * time.Hour    // and it ends this long after the login, used or not
	// sessionTouch is how exactly "last used" is kept. Writing the store
	// on every request would be a write for every page; a minute's
	// slack only ever lets a session live a minute longer.
	sessionTouch = time.Minute
)

// ErrNoSession is every reason a session is not good: unknown, run out,
// from another address, through another door, the account locked. The
// caller is not told which.
var ErrNoSession = errors.New("account: no such session")

const auxSession = "session/"

type session struct {
	Email   string    `json:"email"`
	Door    string    `json:"door"`
	Source  string    `json:"source"`
	Started time.Time `json:"started"`
	Used    time.Time `json:"used"`
}

func (s *session) ended(now time.Time) (bool, string) {
	switch {
	case !now.Before(s.Started.Add(SessionMax)):
		return true, "longest time reached"
	case !now.Before(s.Used.Add(SessionIdle)):
		return true, "unused too long"
	}
	return false, ""
}

// until is when the session ends if it is not used again.
func (s *session) until() time.Time {
	idle, max := s.Used.Add(SessionIdle), s.Started.Add(SessionMax)
	if max.Before(idle) {
		return max
	}
	return idle
}

// consoleRole reports whether an account has business at the management
// console: any role but that of a device user alone, or the approval
// right.
func consoleRole(a *account) bool {
	if a.Approver {
		return true
	}
	for _, r := range a.Roles {
		if r != RoleUser {
			return true
		}
	}
	return false
}

// newSession stores a session for an account that has just logged in and
// returns its token. An earlier session of the same account at the same
// door ends: one person, one PC, one session.
func (d *Directory) newSession(tx *storage.Tx, acct *account, door, source string, now time.Time, out *outcome) (string, error) {
	raw, err := d.random(32)
	if err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	wipe(raw)
	ended, err := endSessions(tx, func(s *session) bool { return s.Email == acct.Email && s.Door == door })
	if err != nil {
		return "", err
	}
	if ended > 0 {
		out.detail["earlier_sessions_ended"] = strconv.Itoa(ended)
	}
	s := session{Email: acct.Email, Door: door, Source: source, Started: now, Used: now}
	return token, put(tx, storage.BucketAcctAux, auxSession+keyOf(token), s)
}

// endSessions removes the sessions that match and reports how many.
func endSessions(tx *storage.Tx, match func(*session) bool) (int, error) {
	n := 0
	err := each(tx, storage.BucketAcctAux, auxSession, func(key string, s *session) error {
		if !match(s) {
			return nil
		}
		n++
		return tx.Delete(storage.BucketAcctAux, key)
	})
	return n, err
}

// strayEvery is how often a session that keeps coming to the wrong door is
// recorded.
const strayEvery = time.Hour

// stray counts how often a session came to the wrong door since that was
// recorded last.
type stray struct {
	at    time.Time
	times int
}

// astray refuses a session at a door it is not for. The first time is
// recorded, and then once an hour with how often it was in between: whoever
// has a session could otherwise fill the audit log with it, and without
// room for the audit log the key node does nothing.
func (d *Directory) astray(a kms.Actor, key string, s *session, now time.Time) error {
	was := d.strays[key]
	if was != nil && now.Sub(was.at) < strayEvery {
		was.times++
		return ErrNoSession
	}
	for k, v := range d.strays {
		if now.Sub(v.at) > SessionMax {
			delete(d.strays, k)
		}
	}
	d.strays[key] = &stray{at: now}
	return d.change(a, func(*storage.Tx) (outcome, error) {
		out := outcome{action: "account.session", target: s.Email, result: ErrNoSession, detail: map[string]string{"reason": "not through the door of the login"}}
		if was != nil {
			out.detail["times_before"] = strconv.Itoa(was.times)
		}
		return out, nil
	})
}

// dropTickets removes the logins that match and are not finished yet.
func dropTickets(tx *storage.Tx, match func(*ticket) bool) error {
	return each(tx, storage.BucketAcctAux, auxTicket, func(key string, t *ticket) error {
		if !match(t) {
			return nil
		}
		return tx.Delete(storage.BucketAcctAux, key)
	})
}

// Session checks a session and returns who it belongs to, with the roles
// the account has now, not the ones it had at the login. It has to come
// through the door and from the address of the login.
//
// A session that has run out, or that is used from another address, or
// whose account can no longer log in, is removed and the removal is
// recorded. A token nothing is known about is not recorded: browsers
// send stale cookies all day.
func (d *Directory) Session(a kms.Actor, door, token, source string) (Identity, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	const action = "account.session.end"
	if token == "" || len(token) > 128 {
		return Identity{}, ErrNoSession
	}
	key := auxSession + keyOf(token)
	var s *session
	var acct *account
	err := d.store.View(func(tx *storage.Tx) (err error) {
		if s, err = get[session](tx, storage.BucketAcctAux, key); err != nil {
			return err
		}
		acct, err = get[account](tx, storage.BucketAccounts, s.Email)
		if err == ErrNotFound {
			acct, err = nil, nil
		}
		return err
	})
	if err == ErrNotFound {
		return Identity{}, ErrNoSession
	} else if err != nil {
		return Identity{}, err
	}
	now := d.now().UTC()
	why, denied := "", false
	switch over, reason := s.ended(now); {
	case over:
		why = reason
	case s.Door != door:
		// Not removed: the session is good at its own door, and another
		// node asking about it must not be able to end it.
		return Identity{}, d.astray(a, key, s, now)
	case sourceOf(source) != s.Source:
		why, denied = "used from another address: "+sourceOf(source), true
	case acct == nil || !acct.usable():
		why = "the account can no longer log in"
	case door == DoorConsole && s.Source != acct.IP:
		// Changing the IP ends these sessions. It is looked at here all
		// the same: this is the check every page of the console goes by.
		why, denied = "no longer the account's IP", true
	case door == DoorConsole && !consoleRole(acct):
		why = "the account no longer has a role for the console"
	}
	if why != "" {
		err := d.change(as(a, s.Email), func(tx *storage.Tx) (outcome, error) {
			out := outcome{action: action, target: s.Email, denied: denied, detail: map[string]string{"door": s.Door, "from": s.Source, "reason": why}}
			return out, tx.Delete(storage.BucketAcctAux, key)
		})
		if err != nil {
			return Identity{}, err
		}
		return Identity{}, ErrNoSession
	}
	if now.Sub(s.Used) >= sessionTouch {
		// Being used is not an act that needs a record of its own; the
		// login and the end of the session are recorded.
		s.Used = now
		if err := d.store.Update(func(tx *storage.Tx) error { return put(tx, storage.BucketAcctAux, key, s) }); err != nil {
			return Identity{}, err
		}
	}
	return Identity{Door: s.Door, Email: acct.Email, Name: acct.Name, Roles: append([]string{}, acct.Roles...),
		Approver: acct.Approver, IP: acct.IP, Until: s.until()}, nil
}

// Logout ends a session. Ending one that is not there is no error: the
// person is logged out either way.
func (d *Directory) Logout(a kms.Actor, door, token string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if token == "" || len(token) > 128 {
		return nil
	}
	key := auxSession + keyOf(token)
	var s *session
	err := d.store.View(func(tx *storage.Tx) (err error) {
		s, err = get[session](tx, storage.BucketAcctAux, key)
		return err
	})
	if err == ErrNotFound || (err == nil && s.Door != door) {
		return nil
	} else if err != nil {
		return err
	}
	return d.change(as(a, s.Email), func(tx *storage.Tx) (outcome, error) {
		out := outcome{action: "account.logout", target: s.Email, detail: map[string]string{"door": s.Door, "from": s.Source}}
		return out, tx.Delete(storage.BucketAcctAux, key)
	})
}

package account

import (
	"math/bits"
	"net/netip"
	"strconv"
	"time"

	"github.com/noainred/thedvc_kms/internal/storage"
)

// Wrong passwords.
//
// Anyone who can reach a login page can type a wrong password for anyone
// else. If five of them shut the account everywhere, knowing the mail
// addresses of the approvers would be enough to keep all of them out. So
// a wrong password shuts the address it came from, for that account, and
// the owner still logs in at their own PC. What takes the password first,
// a wrong OTP or mail code, counts against the account as a whole: see
// countFailure.
//
// Three counts are kept, and none of them can be told from the answers of
// the key node, which look the same for a right and a wrong password:
//
//   - one address and one account: LoginFailures;
//   - one account and all addresses it is not at home at: StrangeFailures.
//     It bounds guessing spread over many PCs. The address the account
//     was approved with, and those it logged in from in the last month,
//     are not touched by it;
//   - one address and all accounts: SourceLogins logins begun and not
//     finished. Right passwords count until the login is finished, or the
//     count would tell a right password from a wrong one.
//
// NIST SP 800-63B, 5.2.2, asks for a limit and names these ways of
// keeping one from being turned against the owner. The numbers are
// assumed values.
const (
	StrangeFailures = 20
	SourceLogins    = 20
	LockMax         = 24 * time.Hour      // the longest an address is shut
	FamiliarFor     = 30 * 24 * time.Hour // how long an address stays one the account is at home at
	SignupsPerPC    = 20                  // applications begun from one address in a day

	guessQuiet    = 24 * time.Hour // after so long without a wrong try a count starts anew
	familiarSeats = 5              // addresses an account is remembered at
)

const (
	auxGuess        = "guess/"
	auxGuessPair    = auxGuess + "pair/"
	auxGuessStrange = auxGuess + "strange/"
	auxGuessSource  = auxGuess + "source/"
)

// What is shut, in a mail about it.
const (
	ShutAddress = "address" // one address, for one account
	ShutStrange = "strange" // every address an account is not at home at
	ShutSource  = "source"  // one address, for every account
)

// seat is an address an account logged in from.
type seat struct {
	IP string    `json:"ip"`
	At time.Time `json:"at"`
}

// tally counts tries. Email, Door and From say whose they are.
type tally struct {
	Email string    `json:"email,omitempty"`
	Door  string    `json:"door,omitempty"`
	From  string    `json:"from,omitempty"`
	Count int       `json:"count"`
	Since time.Time `json:"since"` // the first one counted
	Last  time.Time `json:"last"`
	Shuts int       `json:"shuts,omitempty"` // how often it was shut
	Until time.Time `json:"until,omitempty"` // shut until then
}

func (t *tally) shut(now time.Time) bool  { return now.Before(t.Until) }
func (t *tally) stale(now time.Time) bool { return !t.shut(now) && now.Sub(t.Last) >= guessQuiet }

// add counts one try and reports whether it was the one that shuts.
func (t *tally) add(now time.Time, limit int, length func(shuts int) time.Duration) bool {
	if t.Count == 0 {
		t.Since = now
	}
	t.Count, t.Last = t.Count+1, now
	if t.Count < limit || t.shut(now) {
		return false
	}
	t.Count = 0
	t.Shuts++
	t.Until = now.Add(length(t.Shuts))
	return true
}

// longer is fifteen minutes the first time, twice as long every time
// after, and a day at the most.
func longer(shuts int) time.Duration {
	for d := LockFor; ; d *= 2 {
		if shuts--; shuts <= 0 || d >= LockMax {
			return min(d, LockMax)
		}
	}
}

func always(int) time.Duration { return LockFor }

// network is what an address is counted as. One PC can hold a whole IPv6
// network, so that is counted as one.
func network(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "none"
	}
	if a.Is6() && !a.Is4In6() {
		if p, err := a.WithZone("").Prefix(64); err == nil {
			return p.Masked().Addr().String()
		}
	}
	return a.Unmap().String()
}

func tallyOf(tx *storage.Tx, key string, now time.Time) (*tally, error) {
	t, err := get[tally](tx, storage.BucketAcctAux, key)
	if err == ErrNotFound || err == nil && t.stale(now) {
		return &tally{}, nil
	}
	return t, err
}

// atHome reports whether the account is known to be used at the address.
// It is the address itself that is known, not the network around it.
func (a *account) atHome(ip string, now time.Time) bool {
	if ip == "" {
		return false
	}
	if ip == a.IP {
		return true
	}
	for _, s := range a.Seats {
		if s.IP == ip && now.Sub(s.At) < FamiliarFor {
			return true
		}
	}
	return false
}

// place is what an address is counted as when somebody there gives the
// name of the account. The account may be nil.
//
// Where the account is at home its address stands for itself: nobody else
// has it, so whatever the neighbours in the same IPv6 network do shuts
// them out and not the owner.
func place(a *account, ip string, now time.Time) string {
	if a != nil && a.atHome(ip, now) {
		return ip
	}
	return network(ip)
}

// The counts are kept apart for each way in. The node a person comes
// through is what says where they come from; one that has been taken over
// can say anything, and must not be able to shut a way in that is not its
// own.
func pairKey(email, door, place string) string {
	return auxGuessPair + email + "/" + door + "/" + place
}
func strangeKey(email, door string) string { return auxGuessStrange + email + "/" + door }
func sourceKey(door, place string) string  { return auxGuessSource + door + "/" + place }

// seen remembers an address the account logged in from.
func (a *account) seen(ip string, now time.Time) {
	seats := []seat{{ip, now}}
	for _, s := range a.Seats {
		if s.IP != ip && now.Sub(s.At) < FamiliarFor && len(seats) < familiarSeats {
			seats = append(seats, s)
		}
	}
	a.Seats = seats
}

// shutTo reports whether the account takes no password from the address
// through the door at the moment.
func (a *account) shutTo(tx *storage.Tx, door, ip string, now time.Time) (bool, error) {
	t, err := tallyOf(tx, pairKey(a.Email, door, place(a, ip, now)), now)
	if err != nil || t.shut(now) {
		return true, err
	}
	if a.atHome(ip, now) {
		return false, nil
	}
	t, err = tallyOf(tx, strangeKey(a.Email, door), now)
	return err != nil || t.shut(now), err
}

// wrongPassword counts a wrong password for an account that is in use.
// The security administrators and the owner are told when it shuts
// something: the owner is the one who knows whether it was them.
func wrongPassword(tx *storage.Tx, email, door, from string, now time.Time, out *outcome) error {
	acct, err := get[account](tx, storage.BucketAccounts, email)
	if err != nil {
		return err
	}
	acct.note(AuthEvent{At: now, What: "account.login", How: "password", From: from})
	if err := put(tx, storage.BucketAccounts, email, acct); err != nil {
		return err
	}
	count := func(key, from string, limit int, what string) error {
		t, err := tallyOf(tx, key, now)
		if err != nil {
			return err
		}
		t.Email, t.Door, t.From = email, door, from
		if t.add(now, limit, longer) {
			out.detail["shut"], out.detail["shut_until"] = what, t.Until.Format(time.RFC3339)
			m := Mail{Kind: MailLocked, Account: email, Shut: what, Door: door, At: now, Expires: t.Until}
			if err := tellSecurity(tx, m, out, email); err != nil {
				return err
			}
			m.To = email
			out.mails = append(out.mails, m)
		} else {
			out.detail["failures"] = strconv.Itoa(t.Count)
		}
		return put(tx, storage.BucketAcctAux, key, t)
	}
	here := place(acct, from, now)
	if err := count(pairKey(email, door, here), here, LoginFailures, ShutAddress); err != nil {
		return err
	}
	if acct.atHome(from, now) {
		return nil
	}
	failures := out.detail["failures"]
	err = count(strangeKey(email, door), "", StrangeFailures, ShutStrange)
	if failures != "" {
		out.detail["failures"] = failures
	}
	return err
}

// tellSecurity sends the mail to every security administrator in use but
// the one named.
func tellSecurity(tx *storage.Tx, m Mail, out *outcome, but string) error {
	return each(tx, storage.BucketAccounts, "", func(_ string, o *account) error {
		if o.usable() && o.Email != but && hasRole(RoleSecurity)(o) {
			m.To = o.Email
			out.mails = append(out.mails, m)
		}
		return nil
	})
}

// begun counts a login begun through a door from a place.
func begun(tx *storage.Tx, door, from string, now time.Time, out *outcome) error {
	key := sourceKey(door, from)
	t, err := tallyOf(tx, key, now)
	if err != nil {
		return err
	}
	if now.Sub(t.Since) >= LockFor {
		t.Count = 0
	}
	t.Door, t.From = door, from
	if t.add(now, SourceLogins, always) {
		out.detail["shut"], out.detail["shut_until"] = ShutSource, t.Until.Format(time.RFC3339)
		// While somebody keeps at it, the first, second, fourth, eighth …
		// time is worth a mail, not every one.
		if bits.OnesCount(uint(t.Shuts)) == 1 {
			if err := tellSecurity(tx, Mail{Kind: MailLocked, Shut: ShutSource, Door: door, At: now, Expires: t.Until}, out, ""); err != nil {
				return err
			}
		}
	}
	return put(tx, storage.BucketAcctAux, key, t)
}

// finished takes a login that went through off the counts: off that of
// its address, and the wrong passwords typed there before it.
func finished(tx *storage.Tx, acct *account, door, from string, now time.Time) error {
	here := place(acct, from, now)
	acct.seen(from, now)
	key := sourceKey(door, here)
	t, err := tallyOf(tx, key, now)
	if err != nil {
		return err
	}
	if t.Count > 0 {
		t.Count--
		if err := put(tx, storage.BucketAcctAux, key, t); err != nil {
			return err
		}
	}
	return tx.Delete(storage.BucketAcctAux, pairKey(acct.Email, door, here))
}

// Shut is an address an account takes no password from for a while, at
// one of the doors. From is empty for all addresses the account is not at
// home at.
type Shut struct {
	Door  string
	From  string
	Until time.Time
}

// shuts lists what is shut now, by account.
func shuts(tx *storage.Tx, now time.Time) (map[string][]Shut, error) {
	out := map[string][]Shut{}
	for _, prefix := range []string{auxGuessPair, auxGuessStrange} {
		err := each(tx, storage.BucketAcctAux, prefix, func(_ string, t *tally) error {
			if t.shut(now) {
				out[t.Email] = append(out[t.Email], Shut{Door: t.Door, From: t.From, Until: t.Until})
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// forgetGuesses drops the counts of wrong passwords of an account and
// reports whether any of them had something shut.
func forgetGuesses(tx *storage.Tx, email string, now time.Time) (bool, error) {
	any := false
	for _, prefix := range []string{auxGuessPair, auxGuessStrange} {
		err := each(tx, storage.BucketAcctAux, prefix+email+"/", func(key string, t *tally) error {
			any = any || t.shut(now)
			return tx.Delete(storage.BucketAcctAux, key)
		})
		if err != nil {
			return false, err
		}
	}
	return any, nil
}

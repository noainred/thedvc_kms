package account

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/kms"
)

const stranger = "198.51.100.7"

// guess types a wrong password for an account n times.
func (r *rig) guess(email, from string, n int) {
	r.t.Helper()
	for i := 0; i < n; i++ {
		if _, err := r.d.LoginStart(portal, DoorPortal, email, "Wrong-password-1!", from); err != nil {
			r.t.Fatalf("wrong password %d from %s: %v", i, from, err)
		}
	}
}

// takes reports whether the right password gets a code from an address.
func (r *rig) takes(email, from string) bool {
	r.t.Helper()
	r.mails = nil
	if _, err := r.d.LoginStart(portal, DoorPortal, email, goodPassword, from); err != nil {
		r.t.Fatal(err)
	}
	for _, m := range r.mails {
		if m.Kind == MailLoginCode {
			return true
		}
	}
	return false
}

func (r *rig) shut(email string) []Shut {
	r.t.Helper()
	for _, a := range mustAccounts(r.t, r) {
		if a.Email == email {
			return a.Shut
		}
	}
	return nil
}

// Knowing somebody's mail address must not be enough to keep them out.
func TestAStrangerCannotShutAnAccount(t *testing.T) {
	r := ready(t)
	r.account()
	r.mails = nil
	r.guess(han, stranger, LoginFailures)
	owner, admin := r.mail(MailLocked, han), r.mail(MailLocked, park)
	if owner.Shut != ShutAddress || admin.Shut != ShutAddress || !admin.Expires.Equal(r.clock.Add(LockFor)) {
		t.Fatalf("the mails: %+v %+v", owner, admin)
	}
	r.noMail(MailLocked, jung)
	if r.takes(han, stranger) {
		t.Fatal("the right password is taken where five wrong ones were typed")
	}
	if !r.takes(han, hanIP) || !r.takes(han, cafe) {
		t.Fatal("the owner is kept out by somebody else's tries")
	}
	if s := r.shut(han); len(s) != 1 || s[0].From != stranger {
		t.Fatalf("what is shut: %+v", s)
	}
	// Twice as long every time.
	for i, wait := range []time.Duration{LockFor, 2 * LockFor, 4 * LockFor} {
		r.tick(wait - time.Second)
		if r.takes(han, stranger) {
			t.Fatalf("time %d: open a second early", i)
		}
		r.tick(time.Second)
		if !r.takes(han, stranger) {
			t.Fatalf("time %d: still shut after %v", i, wait)
		}
		r.guess(han, stranger, LoginFailures)
	}
	// After a day of quiet the count starts anew.
	r.tick(8*LockFor + guessQuiet)
	r.guess(han, stranger, LoginFailures)
	r.tick(LockFor)
	if !r.takes(han, stranger) {
		t.Fatal("the count did not start anew")
	}
	r.audited(`"shut":"address"`, `"reason":"the address is shut after wrong passwords"`)
}

// Guesses spread over many PCs are bounded too, and the places the
// account is used at stay open.
func TestGuessesFromManyAddresses(t *testing.T) {
	r := ready(t)
	r.account()
	r.login(DoorPortal, han, cafe)
	r.tick(time.Minute)
	from := func(i int) string { return fmt.Sprintf("198.51.100.%d", i) }
	for i := 1; i <= StrangeFailures/4; i++ {
		r.guess(han, from(i), 4)
	}
	if m := r.mail(MailLocked, han); m.Shut != ShutStrange {
		t.Fatalf("the mail: %+v", m)
	}
	if r.takes(han, from(99)) {
		t.Fatal("a new address is let in")
	}
	if !r.takes(han, hanIP) || !r.takes(han, cafe) {
		t.Fatal("the account is shut where it is used")
	}
	if s := r.shut(han); len(s) != 1 || s[0].From != "" {
		t.Fatalf("what is shut: %+v", s)
	}
	if !r.takes(kim, from(99)) {
		t.Fatal("another account is shut with it")
	}
	// A place is remembered for a month.
	r.tick(FamiliarFor)
	r.guess(han, from(1), 4)
	for i := 2; i <= StrangeFailures/4; i++ {
		r.guess(han, from(i), 4)
	}
	if r.takes(han, cafe) {
		t.Fatal("a place of a month ago is still at home")
	}
	if !r.takes(han, hanIP) {
		t.Fatal("the approved address is shut")
	}
}

// One PC trying many accounts is turned away, and what turns it away
// does not tell it which of its passwords was right.
func TestOneAddressTryingMany(t *testing.T) {
	r := ready(t)
	r.account()
	r.mails = nil
	begin := func(email, password string) error {
		_, err := r.d.LoginStart(portal, DoorPortal, email, password, stranger)
		return err
	}
	for i := 0; i < SourceLogins; i++ {
		email, password := fmt.Sprintf("nobody%d@corp.example", i), "Wrong-password-1!"
		if i%5 == 0 {
			email, password = han, goodPassword // a right one counts the same
		}
		if err := begin(email, password); err != nil {
			t.Fatalf("login %d: %v", i, err)
		}
	}
	if m := r.mail(MailLocked, park); m.Shut != ShutSource || m.Account != "" {
		t.Fatalf("the mail: %+v", m)
	}
	r.noMail(MailLocked, han)
	want(t, begin(han, goodPassword), ErrTooMany)
	want(t, begin("nobody@corp.example", "x"), ErrTooMany)
	if !r.takes(han, cafe) {
		t.Fatal("another address is turned away")
	}
	r.tick(LockFor)
	if err := begin(han, goodPassword); err != nil {
		t.Fatalf("after fifteen minutes: %v", err)
	}
	// Whoever finishes their logins never gets there.
	for i := 0; i < 2*SourceLogins; i++ {
		r.tick(20 * time.Second)
		r.login(DoorPortal, han, cafe)
	}
	r.audited(`"shut":"source"`, `"reason":"too many logins begun from the address"`)
}

func TestAnApproverOpensWhatWrongPasswordsShut(t *testing.T) {
	r := ready(t)
	r.account()
	r.guess(han, hanIP, LoginFailures)
	if r.takes(han, hanIP) {
		t.Fatal("not shut")
	}
	want(t, r.d.Unlock(portal, han, r.otp(han), han), ErrDenied)
	want(t, r.d.Unlock(portal, park, r.otp(park), kim), ErrState)
	if err := r.d.Unlock(portal, kim, r.otp(kim), han); err != nil {
		t.Fatal(err)
	}
	if !r.takes(han, hanIP) || len(r.shut(han)) != 0 {
		t.Fatal("still shut")
	}
	// Nobody opens their own.
	r.guess(kim, stranger, LoginFailures)
	want(t, r.d.Unlock(portal, kim, r.otp(kim), kim), ErrDenied)
	r.audited(`"locked_for":"wrong tries"`)
}

func TestCountsAreSweptAway(t *testing.T) {
	r := ready(t)
	r.account()
	r.guess(han, stranger, 3)
	r.tick(guessQuiet)
	if n, err := r.d.Sweep(portal); err != nil || n == 0 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	r.guess(han, stranger, LoginFailures-1)
	if !r.takes(han, stranger) {
		t.Fatal("tries of before are still counted")
	}
}

// Each application sends a mail to an address nobody has proved to be
// theirs, so one PC sends only so many.
func TestApplicationsFromOnePC(t *testing.T) {
	r := ready(t)
	at := kms.Actor{Name: portal.Name, Source: portal.Source, From: stranger}
	apply := func(a kms.Actor, i int) error {
		app := hanApplies()
		app.Email = fmt.Sprintf("someone%d@corp.example", i)
		_, err := r.d.Signup(a, app)
		return err
	}
	for i := 0; i < SignupsPerPC; i++ {
		if err := apply(at, i); err != nil {
			t.Fatalf("application %d: %v", i, err)
		}
	}
	r.mails = nil
	want(t, apply(at, 100), ErrTooMany)
	if len(r.mails) != 0 {
		t.Fatal("a mail went out all the same")
	}
	other := at
	other.From = cafe
	// The address refused above was not charged for it.
	for i := 0; i < SignupsPerDay; i++ {
		if err := apply(other, 100); err != nil {
			t.Fatalf("from another PC: %v", err)
		}
	}
	r.tick(24 * time.Hour)
	if err := apply(at, 101); err != nil {
		t.Fatalf("a day later: %v", err)
	}
	r.audited(`"from":"` + stranger + `"`)
}

func TestHowLongAnAddressIsShut(t *testing.T) {
	for shuts, want := range map[int]time.Duration{1: LockFor, 2: 30 * time.Minute, 3: time.Hour, 7: 16 * time.Hour, 8: LockMax, 1000: LockMax} {
		if got := longer(shuts); got != want {
			t.Errorf("time %d: %v, want %v", shuts, got, want)
		}
	}
	for ip, want := range map[string]string{
		"10.20.2.31": "10.20.2.31", "::ffff:10.20.2.31": "10.20.2.31",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::", "2001:db8:1:2::1": "2001:db8:1:2::", "": "none",
	} {
		if got := network(ip); got != want {
			t.Errorf("%q counts as %q, want %q", ip, got, want)
		}
	}
	if errors.Is(ErrTooMany, ErrCode) {
		t.Error("too many tries read like a wrong code")
	}
}

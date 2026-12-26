package account

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const cafe = "203.0.113.9" // the portal is open to any address

func (r *rig) self(id Identity, from string) SelfInfo {
	r.t.Helper()
	s, err := r.d.Self(portal, id.Door, id.Session, from)
	if err != nil {
		r.t.Fatal(err)
	}
	return s
}

func TestSelfShowsOnlyOnesOwn(t *testing.T) {
	r := ready(t)
	r.account()
	// A wrong password from somewhere else, then a login.
	if _, err := r.d.LoginStart(portal, DoorPortal, han, "Wrong-Password-1!", "198.51.100.7"); err != nil {
		t.Fatal(err)
	}
	id := r.login(DoorPortal, han, cafe)
	r.mustAsk(park, Change{Kind: ChangeRoles, Subject: han, Roles: []string{RoleUser}, Reason: "업무 변경"})
	other := r.mustAsk(kim, Change{Kind: ChangeIP, IP: hanIP, Reason: "자리 이동"})
	mine, err := r.d.RequestChange(portal, DoorPortal, han, r.otp(han), Change{Kind: ChangeIP, IP: "10.20.1.15", Reason: "자리 이동"})
	if err != nil {
		t.Fatal(err)
	}
	s := r.self(id, cafe)
	if s.Email != han || s.IP != hanIP || s.OTPSet.IsZero() || s.RecoverySet.IsZero() || s.Recovery != RecoveryCodes {
		t.Fatalf("self: %+v", s)
	}
	if len(s.Changes) != 2 || s.Changes[0].ID != mine.ID {
		t.Fatalf("changes: %+v", s.Changes)
	}
	for _, c := range s.Changes {
		if c.ID == other.ID {
			t.Fatal("someone else's change is shown")
		}
		if len(c.Warnings) != 0 {
			t.Fatalf("the applicant is told that another account uses the address: %v", c.Warnings)
		}
	}
	// Newest first: the change, the login, the wrong password.
	if len(s.Recent) != 3 {
		t.Fatalf("recent: %+v", s.Recent)
	}
	for i, want := range []AuthEvent{
		{What: "account.change.request", About: han, How: "otp", OK: true},
		{What: "account.login", How: "otp+mail", From: cafe, OK: true},
		{What: "account.login", How: "password", From: "198.51.100.7"},
	} {
		got := s.Recent[i]
		got.At = time.Time{}
		if got != want {
			t.Errorf("recent %d: %+v, want %+v", i, got, want)
		}
	}
	// No session, no answer.
	if _, err := r.d.Self(portal, DoorPortal, id.Session, "198.51.100.7"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("a session from elsewhere: %v", err)
	}
	if _, err := r.d.Self(portal, DoorPortal, "nobody-has-this", cafe); !errors.Is(err, ErrNoSession) {
		t.Fatalf("no session: %v", err)
	}
}

func TestOnlySoManyEventsAreKept(t *testing.T) {
	a := &account{}
	for i := 0; i < 25; i++ {
		a.note(AuthEvent{At: time.Unix(int64(i), 0)})
	}
	if len(a.Recent) != recentEvents || a.Recent[recentEvents-1].At.Unix() != 24 {
		t.Fatalf("%d kept, the last from %v", len(a.Recent), a.Recent[len(a.Recent)-1].At)
	}
}

func TestReaders(t *testing.T) {
	r := ready(t)
	r.account()
	for _, who := range []struct {
		email, ip, door string
		ok              bool
	}{
		{jung, "10.20.1.11", DoorConsole, true}, // auditor and approver
		{park, "10.20.1.30", DoorConsole, true}, // security administrator
		{han, hanIP, DoorConsole, false},        // operator
		{park, "10.20.1.30", DoorPortal, false}, // the portal lists nobody
	} {
		id := r.login(who.door, who.email, who.ip)
		_, err := r.d.Reader(portal, who.door, id.Session, who.ip, "accounts")
		if who.ok && err != nil || !who.ok && !errors.Is(err, ErrDenied) {
			t.Errorf("%s at the %s: %v", who.email, who.door, err)
		}
	}
	if _, err := r.d.Reader(portal, DoorConsole, "", "10.20.1.11", "accounts"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("without a session: %v", err)
	}
	r.audited(`"action":"account.read"`)
}

func TestTheOTPIsRegisteredAgain(t *testing.T) {
	r := ready(t)
	r.account()
	console := r.login(DoorConsole, han, hanIP)
	id := r.login(DoorPortal, han, cafe)
	r.mails = nil

	// Not without the OTP in use, and not before it was given.
	if _, err := r.d.OTPStart(portal, DoorPortal, id.Session, cafe, "000000"); !errors.Is(err, ErrCode) {
		t.Fatalf("without the current OTP: %v", err)
	}
	if err := r.d.OTPFinish(portal, DoorPortal, id.Session, cafe, "000000"); !errors.Is(err, ErrState) {
		t.Fatalf("finish before start: %v", err)
	}
	act, err := r.d.OTPStart(portal, DoorPortal, id.Session, cafe, r.otp(han))
	if err != nil {
		t.Fatal(err)
	}
	old := r.seeds[han]
	fresh := seedOf(t, act.URI)
	if string(old) == string(fresh) {
		t.Fatal("the seed is the old one")
	}
	code := func() string { return hotp(fresh, uint64(otpStep(r.clock))) }
	// Another session of the same account cannot finish it.
	if err := r.d.OTPFinish(portal, DoorConsole, console.Session, hanIP, code()); !errors.Is(err, ErrState) {
		t.Fatalf("finished from another session: %v", err)
	}
	// A code of the old app is not one of the new.
	if err := r.d.OTPFinish(portal, DoorPortal, id.Session, cafe, r.otp(han)); !errors.Is(err, ErrCode) {
		t.Fatalf("the old app's code: %v", err)
	}
	r.noMail(MailOTPChanged, han)
	if err := r.d.OTPFinish(portal, DoorPortal, id.Session, cafe, code()); err != nil {
		t.Fatal(err)
	}
	r.mail(MailOTPChanged, han)
	// The session that did it goes on; the other one is over.
	if _, err := r.d.Session(portal, DoorPortal, id.Session, cafe); err != nil {
		t.Fatalf("the session that changed the OTP: %v", err)
	}
	if _, err := r.d.Session(portal, DoorConsole, console.Session, hanIP); !errors.Is(err, ErrNoSession) {
		t.Fatalf("another session: %v", err)
	}
	// The old app is out, the new one is in, and the code that finished
	// the registration does not work a second time.
	if _, err := r.d.NewRecoveryCodes(portal, DoorPortal, id.Session, cafe, code()); !errors.Is(err, ErrCode) {
		t.Fatalf("the code that registered the app, again: %v", err)
	}
	if _, err := r.d.NewRecoveryCodes(portal, DoorPortal, id.Session, cafe, r.otp(han)); !errors.Is(err, ErrCode) {
		t.Fatalf("the old app: %v", err)
	}
	r.seeds[han] = fresh
	if _, err := r.d.NewRecoveryCodes(portal, DoorPortal, id.Session, cafe, r.otp(han)); err != nil {
		t.Fatalf("the new app: %v", err)
	}
	// Five wrong codes discard a new seed; it also runs out.
	if _, err = r.d.OTPStart(portal, DoorPortal, id.Session, cafe, r.otp(han)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < CodeTries; i++ {
		if err := r.d.OTPFinish(portal, DoorPortal, id.Session, cafe, "00000x"); !errors.Is(err, ErrCode) {
			t.Fatalf("wrong code %d: %v", i, err)
		}
	}
	if err := r.d.OTPFinish(portal, DoorPortal, id.Session, cafe, "00000x"); !errors.Is(err, ErrState) {
		t.Fatalf("after five wrong codes: %v", err)
	}
	act, err = r.d.OTPStart(portal, DoorPortal, id.Session, cafe, r.otp(han))
	if err != nil {
		t.Fatal(err)
	}
	fresh = seedOf(t, act.URI)
	r.tick(PendingOTPTTL)
	if err := r.d.OTPFinish(portal, DoorPortal, id.Session, cafe, code()); !errors.Is(err, ErrState) {
		t.Fatalf("after ten minutes: %v", err)
	}
	// Whatever was tried, the account still logs in with what it had.
	r.login(DoorPortal, han, cafe)
	raw, _ := os.ReadFile(filepath.Join(r.dir, "audit.log"))
	if strings.Contains(string(raw), b32.EncodeToString(fresh)) {
		t.Fatal("a seed is in the audit log")
	}
	r.audited(`"action":"account.otp.change"`, `"from":"`+cafe+`"`)
}

func TestNewRecoveryCodes(t *testing.T) {
	r := ready(t)
	r.account()
	id := r.login(DoorPortal, han, cafe)
	r.mails = nil
	if _, err := r.d.NewRecoveryCodes(portal, DoorPortal, id.Session, cafe, "000000"); !errors.Is(err, ErrCode) {
		t.Fatalf("without the OTP: %v", err)
	}
	codes, err := r.d.NewRecoveryCodes(portal, DoorPortal, id.Session, cafe, r.otp(han))
	if err != nil || len(codes) != RecoveryCodes {
		t.Fatalf("new codes: %d %v", len(codes), err)
	}
	r.mail(MailRecoveryNew, han)
	login := func(code string) error {
		r.tick(time.Minute)
		tk, err := r.d.LoginStart(portal, DoorPortal, han, goodPassword, cafe)
		if err != nil {
			t.Fatal(err)
		}
		_, err = r.d.LoginFinish(portal, DoorPortal, tk, r.otp(han), "", code, cafe)
		return err
	}
	if err := login(r.recovery[han][0]); !errors.Is(err, ErrCode) {
		t.Fatalf("an old recovery code: %v", err)
	}
	if err := login(codes[0]); err != nil {
		t.Fatalf("a new recovery code: %v", err)
	}
	if s := r.self(r.login(DoorPortal, han, cafe), cafe); s.Recovery != RecoveryCodes-1 {
		t.Fatalf("left: %d", s.Recovery)
	}
	raw, _ := os.ReadFile(filepath.Join(r.dir, "audit.log"))
	db, _ := os.ReadFile(filepath.Join(r.dir, "kms.db"))
	for _, c := range codes {
		if strings.Contains(string(raw)+string(db), c) || strings.Contains(string(raw)+string(db), tidyCode(c)) {
			t.Fatal("a recovery code is on disk")
		}
	}
}

func TestAnotherPassword(t *testing.T) {
	r := ready(t)
	r.account()
	console := r.login(DoorConsole, han, hanIP)
	id := r.login(DoorPortal, han, cafe)
	const next = "Another-Pass-77?"
	change := func(current, to, otp string) error {
		return r.d.ChangePassword(portal, DoorPortal, id.Session, cafe, current, to, otp)
	}
	r.mails = nil
	otp := r.otp(han)
	if err := change(goodPassword, "short-1", otp); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("a weak one: %v", err)
	}
	if err := change(goodPassword, goodPassword, otp); Reason(err) != "password.same" {
		t.Fatalf("the same one: %v", err)
	}
	if err := change(goodPassword, next, "000000"); !errors.Is(err, ErrCode) {
		t.Fatalf("a wrong OTP: %v", err)
	}
	// A wrong password uses the OTP up, so that one OTP is one guess.
	if err := change(goodPassword+"x", next, otp); !errors.Is(err, ErrCode) {
		t.Fatalf("a wrong password: %v", err)
	}
	if err := change(goodPassword, next, otp); !errors.Is(err, ErrCode) {
		t.Fatalf("the same OTP again: %v", err)
	}
	if err := r.d.ChangePassword(portal, DoorPortal, id.Session, "198.51.100.7", goodPassword, next, r.otp(han)); !errors.Is(err, ErrNoSession) {
		t.Fatalf("from another address: %v", err)
	}
	r.noMail(MailPassword, han)

	id = r.login(DoorPortal, han, cafe)
	console = r.login(DoorConsole, han, hanIP)
	// Someone who has the old password is waiting at the second step.
	tk, err := r.d.LoginStart(portal, DoorPortal, han, goodPassword, "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	code := r.mail(MailLoginCode, han).Code
	if err := change(goodPassword, next, r.otp(han)); err != nil {
		t.Fatal(err)
	}
	r.mail(MailPassword, han)
	if s := r.self(id, cafe); s.PasswordSet != r.clock.UTC() || !s.Recent[0].OK || s.Recent[0].How != "password+otp" {
		t.Fatalf("self afterwards: %v %+v", s.PasswordSet, s.Recent[0])
	}
	if _, err := r.d.Session(portal, DoorConsole, console.Session, hanIP); !errors.Is(err, ErrNoSession) {
		t.Fatalf("another session: %v", err)
	}
	if _, err := r.d.LoginFinish(portal, DoorPortal, tk, r.otp(han), code, "", "198.51.100.7"); err == nil {
		t.Fatal("a login begun with the old password went through")
	}
	in := func(password string) error {
		r.tick(time.Minute)
		r.mails = nil
		tk, err := r.d.LoginStart(portal, DoorPortal, han, password, cafe)
		if err != nil {
			t.Fatal(err)
		}
		code := "000000"
		for _, m := range r.mails {
			if m.Kind == MailLoginCode {
				code = m.Code
			}
		}
		_, err = r.d.LoginFinish(portal, DoorPortal, tk, r.otp(han), code, "", cafe)
		return err
	}
	if err := in(goodPassword); err == nil {
		t.Fatal("the old password still logs in")
	}
	if err := in(next); err != nil {
		t.Fatalf("the new password: %v", err)
	}
	raw, _ := os.ReadFile(filepath.Join(r.dir, "audit.log"))
	if strings.Contains(string(raw), next) || strings.Contains(string(raw), goodPassword) {
		t.Fatal("a password is in the audit log")
	}
	r.audited(`"action":"account.password.change"`, `"reason":"wrong current password"`)
}

// Guessing the password from an open session locks the account like
// guessing it at the login does.
func TestGuessingFromASessionLocks(t *testing.T) {
	r := ready(t)
	r.account()
	id := r.login(DoorPortal, han, cafe)
	r.mails = nil
	for i := 0; i < LoginFailures; i++ {
		if err := r.d.ChangePassword(portal, DoorPortal, id.Session, cafe, "Wrong-Password-1!", "Another-Pass-77?", r.otp(han)); !errors.Is(err, ErrCode) {
			t.Fatalf("guess %d: %v", i, err)
		}
	}
	r.mail(MailLocked, park)
	if err := r.d.ChangePassword(portal, DoorPortal, id.Session, cafe, goodPassword, "Another-Pass-77?", r.otp(han)); !errors.Is(err, ErrCode) {
		t.Fatalf("the right one while locked: %v", err)
	}
}

// Through the portal, open to any address, nobody asks about another
// account, whatever their role.
func TestThePortalTakesOnlyIPChanges(t *testing.T) {
	r := ready(t)
	r.account()
	for _, c := range []Change{
		{Kind: ChangeRoles, Subject: han, Roles: []string{RoleUser}, Reason: "x"},
		{Kind: ChangeApprover, Subject: han, Grant: true, Reason: "x"},
		{Kind: ChangeMFAReset, Subject: han, Reason: "x"},
	} {
		if _, err := r.d.RequestChange(portal, DoorPortal, park, r.otp(park), c); !errors.Is(err, ErrDenied) {
			t.Errorf("%s through the portal: %v", c.Kind, err)
		}
	}
	if list, _ := r.d.Changes(); len(list) != 0 {
		t.Fatalf("filed: %+v", list)
	}
}

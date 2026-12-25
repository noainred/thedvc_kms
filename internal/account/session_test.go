package account

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// login takes an account through both steps of a login and returns who
// the key node says it is, with the session.
func (r *rig) login(door, email, ip string) Identity {
	r.t.Helper()
	r.tick(otpPeriod * time.Second) // an OTP is good once
	tk, err := r.d.LoginStart(portal, door, email, goodPassword, ip)
	if err != nil {
		r.t.Fatal(err)
	}
	id, err := r.d.LoginFinish(portal, door, tk, r.otp(email), r.mail(MailLoginCode, email).Code, "", ip)
	if err != nil {
		r.t.Fatalf("login of %s: %v", email, err)
	}
	return id
}

func TestSession(t *testing.T) {
	r := ready(t)
	r.account()
	id := r.login(DoorConsole, han, hanIP)
	if id.Session == "" || !id.Until.Equal(r.clock.Add(SessionIdle)) {
		t.Fatalf("a login gave no session: %+v", id)
	}
	who, err := r.d.Session(portal, DoorConsole, id.Session, hanIP)
	if err != nil || who.Email != han || who.Session != "" || who.Door != DoorConsole || who.IP != hanIP {
		t.Fatalf("the session of han: %+v %v", who, err)
	}
	// The token is not what is stored, and it is not in the audit log.
	for _, f := range []string{"kms.db", "audit.log"} {
		raw, err := os.ReadFile(filepath.Join(r.dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), id.Session) {
			t.Errorf("%s holds the session token", f)
		}
	}

	// What is not a session, and what is not this session.
	for name, c := range map[string][3]string{
		"no token":      {DoorConsole, "", hanIP},
		"unknown token": {DoorConsole, strings.Repeat("A", 43), hanIP},
		"a long token":  {DoorConsole, strings.Repeat("A", 5000), hanIP},
		"another door":  {DoorPortal, id.Session, hanIP},
	} {
		if _, err := r.d.Session(portal, c[0], c[1], c[2]); err != ErrNoSession {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Asking through the wrong door did not end it.
	if _, err := r.d.Session(portal, DoorConsole, id.Session, hanIP); err != nil {
		t.Fatalf("the session ended when another door asked: %v", err)
	}

	// Used every few minutes it stays, until the longest time.
	start := r.clock
	for r.clock.Sub(start) < SessionMax-SessionIdle {
		r.tick(SessionIdle - time.Minute)
		if _, err := r.d.Session(portal, DoorConsole, id.Session, hanIP); err != nil {
			t.Fatalf("a session in use ended after %v: %v", r.clock.Sub(start), err)
		}
	}
	r.clock = start.Add(SessionMax)
	n := r.records(func() {
		if _, err := r.d.Session(portal, DoorConsole, id.Session, hanIP); err != ErrNoSession {
			t.Fatalf("a session past its longest time: %v", err)
		}
	})
	if n["account.session.end"] != 1 {
		t.Fatalf("the end of the session was not recorded: %v", n)
	}
	r.audited(`"reason":"longest time reached"`)
	// It is gone, not just refused.
	if n := r.records(func() { r.d.Session(portal, DoorConsole, id.Session, hanIP) }); len(n) != 0 {
		t.Fatalf("an ended session was looked at again: %v", n)
	}
}

func TestSessionEndsUnused(t *testing.T) {
	r := ready(t)
	r.account()
	id := r.login(DoorConsole, han, hanIP)
	r.tick(SessionIdle - time.Second)
	if _, err := r.d.Session(portal, DoorConsole, id.Session, hanIP); err != nil {
		t.Fatal(err)
	}
	r.tick(SessionIdle)
	if _, err := r.d.Session(portal, DoorConsole, id.Session, hanIP); err != ErrNoSession {
		t.Fatalf("a session unused for %v: %v", SessionIdle, err)
	}
	r.audited(`"reason":"unused too long"`)
}

func TestSessionFromAnotherAddressEnds(t *testing.T) {
	r := ready(t)
	r.account()
	id := r.login(DoorConsole, han, hanIP)
	n := r.records(func() {
		if _, err := r.d.Session(portal, DoorConsole, id.Session, "10.20.9.9"); err != ErrNoSession {
			t.Fatalf("a session used from another address: %v", err)
		}
	})
	if n["account.session.end"] != 1 {
		t.Fatalf("not recorded: %v", n)
	}
	r.audited(`"outcome":"denied"`, `used from another address: 10.20.9.9`)
	// The token was shown to someone else: it is good for nothing now,
	// from the right address either.
	if _, err := r.d.Session(portal, DoorConsole, id.Session, hanIP); err != ErrNoSession {
		t.Fatalf("the session lived on: %v", err)
	}
}

func TestOneSessionPerDoor(t *testing.T) {
	r := ready(t)
	r.account()
	first := r.login(DoorConsole, han, hanIP)
	atPortal := r.login(DoorPortal, han, "10.20.9.9")
	second := r.login(DoorConsole, han, hanIP)
	if first.Session == second.Session {
		t.Fatal("two logins, one token")
	}
	if _, err := r.d.Session(portal, DoorConsole, first.Session, hanIP); err != ErrNoSession {
		t.Fatalf("the earlier session lived on: %v", err)
	}
	if _, err := r.d.Session(portal, DoorConsole, second.Session, hanIP); err != nil {
		t.Fatal(err)
	}
	if _, err := r.d.Session(portal, DoorPortal, atPortal.Session, "10.20.9.9"); err != nil {
		t.Fatalf("a login at one door ended the session at another: %v", err)
	}
	r.audited(`"earlier_sessions_ended":"1"`)
}

func TestLogout(t *testing.T) {
	r := ready(t)
	r.account()
	id := r.login(DoorConsole, han, hanIP)
	// Another door cannot log this one out.
	if err := r.d.Logout(portal, DoorPortal, id.Session); err != nil {
		t.Fatal(err)
	}
	if _, err := r.d.Session(portal, DoorConsole, id.Session, hanIP); err != nil {
		t.Fatalf("logged out through another door: %v", err)
	}
	n := r.records(func() {
		if err := r.d.Logout(portal, DoorConsole, id.Session); err != nil {
			t.Fatal(err)
		}
	})
	if n["account.logout"] != 1 {
		t.Fatalf("the logout was not recorded: %v", n)
	}
	if _, err := r.d.Session(portal, DoorConsole, id.Session, hanIP); err != ErrNoSession {
		t.Fatalf("logged out and still logged in: %v", err)
	}
	// Twice is the same as once, and writes nothing.
	if n := r.records(func() {
		if err := r.d.Logout(portal, DoorConsole, id.Session); err != nil {
			t.Fatal(err)
		}
	}); len(n) != 0 {
		t.Fatalf("a second logout wrote %v", n)
	}
}

func TestLockEndsSessions(t *testing.T) {
	r := ready(t)
	r.account()
	atConsole := r.login(DoorConsole, han, hanIP)
	atPortal := r.login(DoorPortal, han, "10.20.9.9")
	other := r.login(DoorConsole, kim, "10.20.1.15")
	if err := r.d.Lock(portal, park, han, "부서 이동"); err != nil {
		t.Fatal(err)
	}
	r.audited(`"sessions_ended":"2"`)
	if _, err := r.d.Session(portal, DoorConsole, atConsole.Session, hanIP); err != ErrNoSession {
		t.Fatalf("locked and still logged in at the console: %v", err)
	}
	if _, err := r.d.Session(portal, DoorPortal, atPortal.Session, "10.20.9.9"); err != ErrNoSession {
		t.Fatalf("locked and still logged in at the portal: %v", err)
	}
	if _, err := r.d.Session(portal, DoorConsole, other.Session, "10.20.1.15"); err != nil {
		t.Fatalf("locking han logged kim out: %v", err)
	}
}

// The management console is not for an account that only uses devices.
func TestTheConsoleNeedsARole(t *testing.T) {
	r := ready(t)
	app := hanApplies()
	app.Role = RoleUser
	id := r.receivedFrom(app).ID
	for _, who := range []string{jung, park} {
		if _, err := r.d.Approve(portal, id, who, r.otp(who)); err != nil {
			t.Fatal(err)
		}
	}
	r.activate(han, r.mail(MailApproved, han).Code)
	r.mails = nil
	tk, err := r.d.LoginStart(portal, DoorConsole, han, goodPassword, hanIP)
	if err != nil || tk == "" {
		t.Fatalf("the first step told: %v", err)
	}
	r.noMail(MailLoginCode, han)
	r.audited(`"reason":"no role for the console"`)
	_, err = r.d.LoginFinish(portal, DoorConsole, tk, r.otp(han), "123456", "", hanIP)
	want(t, err, ErrCode)
	// The account pages are open to it.
	if got := r.login(DoorPortal, han, hanIP); got.Email != han {
		t.Fatalf("portal login: %+v", got)
	}
	// An approver with only the device role has business at the console.
	if got := r.login(DoorConsole, kim, "10.20.1.15"); got.Email != kim || !got.Approver {
		t.Fatalf("console login of an approver: %+v", got)
	}
}

// A session that time ended is recorded like one that was ended by a
// request: in the name of its person, with the reason. Most sessions end
// this way, a browser that was closed asks nothing more.
func TestSweepRecordsEachEndedSession(t *testing.T) {
	r := ready(t)
	r.account()
	id := r.login(DoorConsole, han, hanIP)
	other := r.login(DoorConsole, park, "10.20.1.30")
	n := r.records(func() {
		if n, err := r.d.Sweep(kms.System); err != nil || n != 0 {
			t.Fatalf("a sweep with every session alive: %d %v", n, err)
		}
	})
	if len(n) != 0 {
		t.Fatalf("a sweep with nothing to do wrote %v", n)
	}
	r.tick(SessionIdle + time.Minute)
	n = r.records(func() {
		if n, err := r.d.Sweep(kms.System); err != nil || n != 2 {
			t.Fatalf("the sweep: %d %v", n, err)
		}
	})
	if n["account.session.end"] != 2 || len(n) != 1 {
		t.Fatalf("two sessions ran out, and the log got %v", n)
	}
	for _, who := range []string{han, park} {
		r.audited(`"actor":"` + who + `","source":"via system","action":"account.session.end","target":"` + who + `","outcome":"ok"`)
	}
	r.audited(`"reason":"unused too long"`)
	// They are gone, and their end is not recorded twice.
	n = r.records(func() {
		for _, s := range []struct{ token, ip string }{{id.Session, hanIP}, {other.Session, "10.20.1.30"}} {
			if _, err := r.d.Session(portal, DoorConsole, s.token, s.ip); err != ErrNoSession {
				t.Fatalf("the sweep left a session: %v", err)
			}
		}
	})
	if len(n) != 0 {
		t.Fatalf("recorded again: %v", n)
	}
}

// Without the record the session is not removed: the next sweep does it.
func TestSweepWithoutTheAuditLogKeepsSessions(t *testing.T) {
	r := ready(t)
	r.account()
	r.login(DoorConsole, han, hanIP)
	r.tick(SessionIdle + time.Minute)
	r.log.Close()
	if n, err := r.d.Sweep(kms.System); err == nil || n != 0 {
		t.Fatalf("a sweep without a record: %d %v", n, err)
	}
	left := 0
	err := r.store.View(func(tx *storage.Tx) error {
		return each(tx, storage.BucketAcctAux, auxSession, func(string, *session) error { left++; return nil })
	})
	if err != nil || left != 1 {
		t.Fatalf("%d sessions left, %v", left, err)
	}
}

// A sealed key node vouches for nobody: a session from before the seal
// opens nothing until the node is unsealed, and it is not ended either.
func TestASealedKeyNodeKnowsNoSession(t *testing.T) {
	r := ready(t)
	r.account()
	id := r.login(DoorConsole, han, hanIP)
	if err := r.core.Seal(kms.System); err != nil {
		t.Fatal(err)
	}
	n := r.records(func() {
		// From another address too: nothing is decided about a session
		// while the node is sealed.
		for _, ip := range []string{hanIP, "10.20.9.9"} {
			who, err := r.d.Session(portal, DoorConsole, id.Session, ip)
			want(t, err, kms.ErrSealed)
			if who.Email != "" {
				t.Fatalf("a sealed key node named %s", who.Email)
			}
		}
	})
	if len(n) != 0 {
		t.Fatalf("a sealed key node wrote %v", n)
	}
	r.unseal()
	if who, err := r.d.Session(portal, DoorConsole, id.Session, hanIP); err != nil || who.Email != han {
		t.Fatalf("after the unseal: %+v %v", who, err)
	}
	// Logging out closes something. That works sealed as well.
	if err := r.core.Seal(kms.System); err != nil {
		t.Fatal(err)
	}
	if err := r.d.Logout(portal, DoorConsole, id.Session); err != nil {
		t.Fatal(err)
	}
	r.unseal()
	if _, err := r.d.Session(portal, DoorConsole, id.Session, hanIP); err != ErrNoSession {
		t.Fatalf("logged out while sealed and still logged in: %v", err)
	}
}

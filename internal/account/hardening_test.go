package account

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/kms"
)

var console = kms.Actor{Name: "gate-kr-01", Source: "10.20.0.7"}

func (r *rig) mailsOf(kind string) (to []string) {
	for _, m := range r.mails {
		if m.Kind == kind {
			to = append(to, m.To)
		}
	}
	return to
}

// An account locked before it was ever activated, or while it was being
// set up anew, is not lost: it goes back to waiting, with another code.
func TestAnAccountLockedWhileItWaitsForActivation(t *testing.T) {
	r := ready(t)
	id := r.received().ID
	for _, who := range []string{jung, park} {
		if _, err := r.d.Approve(portal, id, who, r.otp(who)); err != nil {
			t.Fatal(err)
		}
	}
	old := r.mail(MailApproved, han).Code
	if err := r.d.Lock(portal, park, han, "신청자 확인 중"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.d.ActivationStart(portal, old); !errors.Is(err, ErrCode) {
		t.Fatalf("the code of a locked account: %v", err)
	}
	want(t, r.d.ResendActivation(portal, park, han), ErrState)
	// Months later it is still there, locked.
	r.tick(3 * ActivationWindow)
	if _, err := r.d.Sweep(kms.System); err != nil {
		t.Fatal(err)
	}
	r.mails = nil
	if err := r.d.Unlock(portal, jung, r.otp(jung), han); err != nil {
		t.Fatal(err)
	}
	if r.state(han) != StateActivating {
		t.Fatalf("after the unlock: %s", r.state(han))
	}
	if _, err := r.d.ActivationStart(portal, old); !errors.Is(err, ErrCode) {
		t.Fatalf("the code from before the lock: %v", err)
	}
	r.activate(han, r.mail(MailActivationCode, han).Code)

	// After an MFA reset, and opened with key shares.
	c := r.mustAsk(park, Change{Kind: ChangeMFAReset, Subject: han, Reason: "단말 분실"})
	r.approveChange(c.ID, jung, kim)
	old = r.mail(MailMFAReset, han).Code
	if err := r.d.Lock(portal, park, han, "초기화 요청이 이상함"); err != nil {
		t.Fatal(err)
	}
	r.mustEmergency(Emergency{Kind: EmergencyUnlock, Subject: han, Reason: "결재자 부재"})
	if _, err := r.d.ActivationStart(portal, old); !errors.Is(err, ErrCode) {
		t.Fatalf("the code from before the lock: %v", err)
	}
	r.activate(han, r.mail(MailActivationCode, han).Code)
	if r.state(han) != StateActivated {
		t.Fatal(r.state(han))
	}
}

// While the first administrators set up their accounts, one of them
// cannot lock the others out for good.
func TestLocksDuringTheFirstSetup(t *testing.T) {
	r := newRig(t)
	if err := r.d.Bootstrap(kms.Actor{Name: "local-admin"}, firstAdmins); err != nil {
		t.Fatal(err)
	}
	r.activate(park, r.mail(MailActivationCode, park).Code)
	if err := r.d.Lock(portal, park, jung, "x"); Reason(err) != "last.auditor" {
		t.Fatalf("the only auditor: %v", err)
	}
	if err := r.d.Lock(portal, park, kim, "x"); err != nil {
		t.Fatal(err)
	}
	r.activate(jung, r.mail(MailActivationCode, jung).Code)
	r.mails = nil
	if err := r.d.Unlock(portal, jung, r.otp(jung), kim); err != nil {
		t.Fatal(err)
	}
	r.activate(kim, r.mail(MailActivationCode, kim).Code)
}

// What the portal says shuts nothing at the console: a portal that was
// taken over can name any address as the one somebody comes from.
func TestThePortalShutsNothingAtTheConsole(t *testing.T) {
	const jungIP = "10.20.1.11"
	r := ready(t)
	for range SourceLogins {
		if _, err := r.d.LoginStart(portal, DoorPortal, "nobody@corp.example", "x", jungIP); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.d.LoginStart(portal, DoorPortal, jung, goodPassword, jungIP); !errors.Is(err, ErrTooMany) {
		t.Fatalf("at the portal: %v", err)
	}
	r.login(DoorConsole, jung, jungIP)

	r = ready(t)
	r.guess(jung, jungIP, LoginFailures)
	for i := range StrangeFailures {
		r.guess(jung, fmt.Sprintf("198.51.100.%d", i), 1)
	}
	if s := r.shut(jung); len(s) != 2 || s[0].Door != DoorPortal || s[1].Door != DoorPortal {
		t.Fatalf("what is shut: %+v", s)
	}
	if r.takes(jung, jungIP) {
		t.Fatal("not shut at the portal")
	}
	r.login(DoorConsole, jung, jungIP)
}

// Over IPv6 a PC picks its own address out of a large network, so
// strangers are counted by network. Those counts must not shut out
// somebody who sits in the same network, at an address known as theirs.
func TestNeighboursDoNotShutEachOther(t *testing.T) {
	const home, bad, other = "2001:db8:1:2::11", "2001:db8:1:2::bad", "2001:db8:1:2::77"
	r := ready(t)
	app := hanApplies()
	app.IP = home
	r.join(app, jung, park)
	r.guess(han, bad, LoginFailures)
	if r.takes(han, "2001:db8:1:2::bad:2") {
		t.Fatal("the guesser goes on from the next address of the network")
	}
	if !r.takes(han, home) {
		t.Fatal("the owner is shut out by a neighbour's guesses")
	}
	for range SourceLogins {
		if _, err := r.d.LoginStart(portal, DoorPortal, "nobody@corp.example", "x", bad); err != nil {
			break
		}
	}
	if _, err := r.d.LoginStart(portal, DoorPortal, kim, goodPassword, other); !errors.Is(err, ErrTooMany) {
		t.Fatalf("a stranger from the network of many logins: %v", err)
	}
	r.login(DoorPortal, han, home)
	r.login(DoorConsole, han, home)
	// Its own wrong passwords shut the known address, too.
	r.guess(han, home, LoginFailures)
	if r.takes(han, home) {
		t.Fatal("the known address may guess for ever")
	}
}

// An approval is worth what its approver is worth when it takes effect.
func TestApprovalsOfWhoIsLockedAreWithdrawn(t *testing.T) {
	r := ready(t)
	id := r.received().ID
	if _, err := r.d.Approve(portal, id, kim, r.otp(kim)); err != nil {
		t.Fatal(err)
	}
	if err := r.d.Lock(portal, park, kim, "계정 도용 의심"); err != nil {
		t.Fatal(err)
	}
	info, err := r.d.Approve(portal, id, jung, r.otp(jung))
	if err != nil {
		t.Fatal(err)
	}
	if info.State != ReqPending || len(info.Approvals) != 1 || info.Approvals[0].By != jung {
		t.Fatalf("after one approval that counts: %+v", info)
	}
	r.audited(`"approvals_withdrawn":"` + id + `"`)
	// Opened again, kim approves again: the earlier approval stays gone.
	if err := r.d.Unlock(portal, jung, r.otp(jung), kim); err != nil {
		t.Fatal(err)
	}
	if info, err = r.d.Approve(portal, id, kim, r.otp(kim)); err != nil || info.State != ReqApproved {
		t.Fatalf("%+v %v", info, err)
	}
	r.activate(han, r.mail(MailApproved, han).Code)

	// The same for changes, when the approver's MFA is reset or the right
	// is taken away.
	r.join(yoonApplies(), jung, park)
	grant := r.mustAsk(park, Change{Kind: ChangeApprover, Subject: han, Grant: true, Reason: "교대"})
	r.approveChange(grant.ID, jung, kim)
	role := r.mustAsk(park, Change{Kind: ChangeRoles, Subject: yoon, Roles: []string{RoleUser}, Reason: "이동"})
	r.approveChange(role.ID, kim)
	reset := r.mustAsk(park, Change{Kind: ChangeMFAReset, Subject: kim, Reason: "단말 분실"})
	r.approveChange(reset.ID, jung, han)
	if c := r.change(role.ID); len(c.Approvals) != 0 {
		t.Fatalf("approved before the reset: %+v", c.Approvals)
	}
	r.approveChange(role.ID, han)
	if c := r.change(role.ID); c.State != ReqPending || len(c.Approvals) != 1 {
		t.Fatalf("%+v", c)
	}
}

// What was asked for by somebody who could no longer ask is not approved.
func TestAChangeAskedForByWhoIsLocked(t *testing.T) {
	r := ready(t)
	r.account()
	c := r.mustAsk(park, Change{Kind: ChangeRoles, Subject: han, Roles: []string{RoleSecurity}, Reason: "x"})
	if err := r.d.Lock(portal, park, park, "PC 도난"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.d.ApproveChange(portal, c.ID, jung, r.otp(jung)); Reason(err) != "requester" {
		t.Fatalf("approved: %v", err)
	}
	if _, err := r.d.RejectChange(portal, c.ID, jung, r.otp(jung), "요청자 잠김"); err != nil {
		t.Fatalf("it can still be closed: %v", err)
	}
	if got := r.info(han).Roles; len(got) != 1 || got[0] != RoleOperator {
		t.Fatalf("roles: %v", got)
	}
}

// Nothing goes on at a PC the account was moved away from.
func TestNothingIsFinishedAtTheOldAddress(t *testing.T) {
	r := ready(t)
	r.account()
	r.tick(30 * time.Second)
	tk, err := r.d.LoginStart(console, DoorConsole, han, goodPassword, hanIP)
	if err != nil {
		t.Fatal(err)
	}
	code := r.mail(MailLoginCode, han).Code
	r.mustEmergency(Emergency{Kind: ChangeIP, Subject: han, IP: "10.20.9.9", Reason: "PC 도난"})
	if _, err := r.d.LoginFinish(console, DoorConsole, tk, r.otp(han), code, "", hanIP); !errors.Is(err, ErrCode) {
		t.Fatalf("a console login finished at the old address: %v", err)
	}
	r.login(DoorConsole, han, "10.20.9.9")
}

// Somebody has to be left who sees what is done, and who can undo it.
func TestTheOnlyAuditor(t *testing.T) {
	r := ready(t)
	if err := r.d.Lock(portal, park, jung, "x"); Reason(err) != "last.auditor" {
		t.Fatalf("locked: %v", err)
	}
	r.join(yoonApplies(), jung, park)
	if err := r.d.Lock(portal, park, yoon, "x"); err != nil {
		t.Fatal(err)
	}
	// jung is the only one in use; the locked one does not make up for it.
	if _, err := r.ask(park, Change{Kind: ChangeRoles, Subject: jung, Roles: []string{RoleUser}, Reason: "x"}); Reason(err) != "last.auditor" {
		t.Fatalf("the role is taken away: %v", err)
	}
	if err := r.d.Unlock(portal, jung, r.otp(jung), yoon); err != nil {
		t.Fatal(err)
	}
	if err := r.d.Lock(portal, park, jung, "x"); err != nil {
		t.Fatal(err)
	}
	// And a locked one's role is not taken away while it is needed.
	if err := r.d.Lock(portal, park, yoon, "x"); Reason(err) != "last.auditor" {
		t.Fatalf("both auditors locked: %v", err)
	}
}

func TestEverybodyWhoWatchesHearsOfALock(t *testing.T) {
	r := ready(t)
	r.account()
	r.join(yoonApplies(), jung, park)
	r.mails = nil
	if err := r.d.Lock(portal, park, han, "부서 이동"); err != nil {
		t.Fatal(err)
	}
	if got := r.mailsOf(MailShut); len(got) != 5 { // han, jung, kim, park, yoon
		t.Fatalf("told: %v", got)
	}
	if m := r.mail(MailShut, han); m.Reason != "부서 이동" || len(m.By) != 1 || m.By[0] != park {
		t.Fatalf("%+v", m)
	}
	r.mails = nil
	if err := r.d.Unlock(portal, jung, r.otp(jung), han); err != nil {
		t.Fatal(err)
	}
	if got := r.mailsOf(MailOpened); len(got) != 5 {
		t.Fatalf("told: %v", got)
	}
	r.mails = nil
	want(t, r.d.Unlock(portal, jung, r.otp(jung), han), ErrState)
	if len(r.mails) != 0 {
		t.Fatalf("mails about nothing: %v", r.mails)
	}
}

// The approver is told by the key node itself what their OTP went to: the
// screen in between could have shown something else.
func TestAnApproverIsToldWhatWasApproved(t *testing.T) {
	r := ready(t)
	id := r.received().ID
	r.mails = nil
	if _, err := r.d.Approve(console, id, jung, r.otp(jung)); err != nil {
		t.Fatal(err)
	}
	if m := r.mail(MailDecided, jung); m.Request != id || m.Account != han || m.Role != RoleOperator || m.Result != DecidedApprove {
		t.Fatalf("%+v", m)
	}
	if e := r.recent(jung)[0]; e.About != id || e.What != "account.request.approve" {
		t.Fatalf("the history says %+v", e)
	}
	r.noMail(MailDecided, park)
	if _, err := r.d.Reject(console, id, park, r.otp(park), "담당이 아님"); err != nil {
		t.Fatal(err)
	}
	if m := r.mail(MailDecided, park); m.Result != DecidedReject {
		t.Fatalf("%+v", m)
	}
	r.account()
	c := r.mustAsk(park, Change{Kind: ChangeRoles, Subject: han, Roles: []string{RoleUser}, Reason: "x"})
	r.mails = nil
	r.approveChange(c.ID, kim)
	if m := r.mail(MailDecided, kim); m.Request != c.ID || m.Change != ChangeRoles || m.Role != RoleUser || m.Account != han {
		t.Fatalf("%+v", m)
	}
	// A refusal is no decision.
	r.mails = nil
	if _, err := r.d.ApproveChange(console, c.ID, kim, r.otp(kim)); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	r.noMail(MailDecided, kim)
}

func (r *rig) recent(email string) []AuthEvent {
	r.t.Helper()
	door, ip := DoorConsole, r.info(email).IP
	id := r.login(door, email, ip)
	s, err := r.d.Self(console, door, id.Session, ip)
	if err != nil {
		r.t.Fatal(err)
	}
	return s.Recent[1:] // without the login just made
}

func TestWhatIsRecordedIsBounded(t *testing.T) {
	r := ready(t)
	size := func() int64 {
		fi, err := os.Stat(filepath.Join(r.dir, "audit.log"))
		if err != nil {
			t.Fatal(err)
		}
		return fi.Size()
	}
	before := size()
	long := strings.Repeat("x", 1<<20)
	want(t, r.d.Lock(portal, kim, long, "r"), ErrInvalid)
	want(t, r.d.Unlock(portal, kim, r.otp(kim), long), ErrInvalid)
	want(t, r.d.ResendActivation(portal, park, long), ErrInvalid)
	_, err := r.d.Approve(portal, long, jung, r.otp(jung))
	want(t, err, ErrNotFound)
	if grown := size() - before; grown > 10_000 {
		t.Errorf("the audit log grew by %d bytes", grown)
	}
}

// Somebody's browser sending its session to the wrong door all day does
// not fill the audit log.
func TestAStraySessionIsRecordedOnceAnHour(t *testing.T) {
	r := ready(t)
	id := r.login(DoorConsole, park, "10.20.1.30")
	const why = "not through the door of the login"
	for range 200 {
		if _, err := r.d.Session(portal, DoorPortal, id.Session, "10.20.1.30"); !errors.Is(err, ErrNoSession) {
			t.Fatal(err)
		}
	}
	if n := r.denied(why); n != 1 {
		t.Fatalf("%d records", n)
	}
	for range 6 { // the session is used at its own door meanwhile
		r.tick(strayEvery / 6)
		if _, err := r.d.Session(console, DoorConsole, id.Session, "10.20.1.30"); err != nil {
			t.Fatal(err)
		}
	}
	r.d.Session(portal, DoorPortal, id.Session, "10.20.1.30")
	if n := r.denied(why); n != 2 {
		t.Fatalf("%d records an hour later", n)
	}
	r.audited(`"times_before":"199"`)
}

// Applying in another's name does not keep them from applying.
func TestApplyingInAnothersName(t *testing.T) {
	r := ready(t)
	apply := func(from string) error {
		_, err := r.d.Signup(kms.Actor{Name: "portal", From: from}, hanApplies())
		return err
	}
	for range SignupsPerDay {
		if err := apply(stranger); err != nil {
			t.Fatal(err)
		}
	}
	want(t, apply(stranger), ErrTooMany)
	if err := apply(hanIP); err != nil {
		t.Fatalf("the owner of the address, at their own PC: %v", err)
	}
	// The address is not flooded with mails all the same.
	sent := SignupsPerDay + 1
	for i := 0; ; i++ {
		if err := apply(fmt.Sprintf("198.51.100.%d", 50+i)); err != nil {
			break
		}
		sent++
	}
	if sent != SignupsToOne {
		t.Fatalf("%d mails to one address in a day", sent)
	}
}

func TestWhatALineMayHold(t *testing.T) {
	for _, s := range []string{"a\u202eb", "a\u009b2Kb", "a\u0085b", "a\u2028b", "a\u200bb", "a\nb", "a\xffb", "a\ue000b",
		"사유는 https://evil.example/login 참고", "HTTP://x", "www.evil.example 참고", "mailto:x@evil.example"} {
		if out, err := text("the reason", s, 500, true); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q became %q (%v)", s, out, err)
		}
	}
	for _, s := range []string{"DR 센터(2층) 노드 운영 · stg-01.corp.example 점검, 20:00~22:00", "김○○/스토리지", "Zoë O’Brien", strings.Repeat("가", 500)} {
		if out, err := text("the reason", s, 500, true); err != nil || out != s {
			t.Errorf("%q: %v", s, err)
		}
	}
	if _, err := text("the reason", strings.Repeat("가", 501), 500, true); Reason(err) != "reason.long" {
		t.Error(err)
	}
	// What the mail server or our own mailer would not take is refused at
	// the start, not found out later.
	for _, s := range []string{"a..b@corp.example", ".a@corp.example", "a.@corp.example", strings.Repeat("a", 65) + "@corp.example"} {
		if _, _, err := normEmail(s); err == nil {
			t.Errorf("%q is taken as an address", s)
		}
	}
	for _, s := range []string{"a+1@corp.example", "_a-b@corp.example", "a.b.c@corp.example"} {
		if _, _, err := normEmail(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
}

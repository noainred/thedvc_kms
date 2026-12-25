package account

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

const (
	goodPassword = "Correct-horse-42!"
	jung         = "jung.ciso@corp.example"
	park         = "park.sec@corp.example"
	kim          = "kim.storage@corp.example"
	han          = "han.dr@corp.example"
	hanIP        = "10.20.2.31"
)

var portal = kms.Actor{Name: "portal", Source: "10.20.0.5"}

// rig is a directory on a real store, a real audit log and an unsealed
// key node, with a clock that moves only when told and a mailer that
// keeps what it is given.
type rig struct {
	t        *testing.T
	dir      string
	store    *storage.Store
	log      *audit.Log
	core     *kms.Core
	d        *Directory
	clock    time.Time
	mails    []Mail
	seeds    map[string][]byte
	recovery map[string][]string
	shares   [][]byte // the key node's
}

func (r *rig) Send(m Mail) { r.mails = append(r.mails, m) }

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, dir: t.TempDir(), clock: time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC),
		seeds: map[string][]byte{}, recovery: map[string][]string{}}
	now := func() time.Time { return r.clock }
	var err error
	if r.store, err = storage.Open(filepath.Join(r.dir, "kms.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.store.Close() })
	if r.log, err = audit.Open(filepath.Join(r.dir, "audit.log")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.log.Close() })
	r.log.SetClock(now)
	if r.core, err = kms.New(kms.Config{Store: r.store, Audit: r.log, Region: "kr", Now: now}); err != nil {
		t.Fatal(err)
	}
	shares, err := r.core.Init(kms.System, 5, 3)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range shares[:3] {
		if _, err := r.core.Unseal(kms.System, s); err != nil {
			t.Fatal(err)
		}
	}
	r.shares = shares
	r.d, err = New(Config{Store: r.store, Audit: r.log, Keys: r.core, Mail: r, Domains: []string{"corp.example"},
		ManagementNets: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	// Argon2id at its real cost would make the tests take minutes. The
	// stand-in keeps what matters here: salted, and wrong for a wrong
	// password.
	r.d.kdf = func(pw, salt []byte) []byte {
		sum := sha256.Sum256(append(append([]byte{}, salt...), pw...))
		return sum[:]
	}
	return r
}

func (r *rig) tick(d time.Duration) { r.clock = r.clock.Add(d) }

// otp moves the clock into a new step and gives the account's code for it.
func (r *rig) otp(email string) string {
	r.tick(otpPeriod * time.Second)
	return hotp(r.seeds[email], uint64(otpStep(r.clock)))
}

// mail takes the newest mail of a kind to an address out of the box.
func (r *rig) mail(kind, to string) Mail {
	r.t.Helper()
	for i := len(r.mails) - 1; i >= 0; i-- {
		if m := r.mails[i]; m.Kind == kind && m.To == to {
			r.mails = append(r.mails[:i], r.mails[i+1:]...)
			return m
		}
	}
	r.t.Fatalf("no %s mail to %s among %v", kind, to, r.mails)
	return Mail{}
}

func (r *rig) noMail(kind, to string) {
	r.t.Helper()
	for _, m := range r.mails {
		if m.Kind == kind && m.To == to {
			r.t.Fatalf("a %s mail went to %s", kind, to)
		}
	}
}

func seedOf(t *testing.T, uri string) []byte {
	t.Helper()
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := b32.DecodeString(u.Query().Get("secret"))
	if err != nil || len(seed) != seedBytes {
		t.Fatalf("no seed in %q", uri)
	}
	return seed
}

// activate takes an account through the activation screen.
func (r *rig) activate(email, code string) {
	r.t.Helper()
	act, err := r.d.ActivationStart(portal, code)
	if err != nil {
		r.t.Fatalf("activation of %s: %v", email, err)
	}
	if act.Email != email {
		r.t.Fatalf("the code of %s opened %s", email, act.Email)
	}
	r.seeds[email] = seedOf(r.t, act.URI)
	rc, err := r.d.ActivationFinish(portal, code, goodPassword, r.otp(email))
	if err != nil {
		r.t.Fatalf("activation of %s: %v", email, err)
	}
	r.recovery[email] = rc
}

var firstAdmins = []Admin{
	{Name: "정○○", Email: jung, Phone: "02-555-0101", IP: "10.20.1.11", Roles: []string{RoleAuditor}, Approver: true},
	{Name: "박○○", Email: park, Phone: "02-555-0102", IP: "10.20.1.30", Roles: []string{RoleSecurity, RoleKeyAdmin}, Approver: true},
	{Name: "김○○", Email: kim, Phone: "02-555-0103", IP: "10.20.1.15", Roles: []string{RoleUser, RoleOperator}, Approver: true},
}

// ready is a rig with the three first administrators registered and
// activated.
func ready(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	if err := r.d.Bootstrap(kms.Actor{Name: "local-admin"}, firstAdmins); err != nil {
		t.Fatal(err)
	}
	for _, ad := range firstAdmins {
		r.activate(ad.Email, r.mail(MailActivationCode, ad.Email).Code)
	}
	return r
}

func hanApplies() Application {
	return Application{Name: "한○○", Email: "Han.DR@corp.example", Dept: "스토리지운영팀", Phone: "02-555-0131",
		IP: hanIP, Role: RoleOperator, Reason: "DR 센터 노드 운영 담당 배정"}
}

// received takes han's application as far as the approvers.
func (r *rig) received() Receipt {
	r.t.Helper()
	return r.receivedFrom(hanApplies())
}

func (r *rig) receivedFrom(app Application) Receipt {
	r.t.Helper()
	h, err := r.d.Signup(portal, app)
	if err != nil {
		r.t.Fatal(err)
	}
	rcpt, err := r.d.VerifyEmail(portal, h, r.mail(MailSignupCode, strings.ToLower(app.Email)).Code)
	if err != nil {
		r.t.Fatal(err)
	}
	return rcpt
}

const yoon = "yoon.audit@corp.example"

func yoonApplies() Application {
	return Application{Name: "윤○○", Email: yoon, Dept: "정보보호팀", Phone: "02-555-0141",
		IP: "10.20.3.7", Role: RoleAuditor, Reason: "분기 감사"}
}

// account takes han all the way to an activated account.
func (r *rig) account() {
	r.t.Helper()
	r.join(hanApplies(), jung, park)
}

// join takes an application all the way to an activated account.
func (r *rig) join(app Application, approvers ...string) {
	r.t.Helper()
	id := r.receivedFrom(app).ID
	for _, who := range approvers {
		if _, err := r.d.Approve(portal, id, who, r.otp(who)); err != nil {
			r.t.Fatal(err)
		}
	}
	email := strings.ToLower(app.Email)
	r.activate(email, r.mail(MailApproved, email).Code)
}

func (r *rig) state(email string) string {
	r.t.Helper()
	as, err := r.d.Accounts()
	if err != nil {
		r.t.Fatal(err)
	}
	for _, a := range as {
		if a.Email == email {
			return a.State
		}
	}
	return ""
}

func (r *rig) allowed(ip string) bool {
	r.t.Helper()
	l, err := r.d.Doors()
	if err != nil {
		r.t.Fatal(err)
	}
	for _, x := range append(append([]string{}, l.Console...), l.Devices...) {
		if x == ip {
			return true
		}
	}
	return false
}

func want(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("got %v, want %v", err, target)
	}
}

func TestRFC6238Vectors(t *testing.T) {
	seed := []byte("12345678901234567890")
	for at, code := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got := hotp(seed, uint64(at/otpPeriod)); got != code {
			t.Errorf("at %d: got %s, want %s", at, got, code)
		}
	}
	at := time.Unix(1111111109, 0)
	step, ok := matchOTP(seed, "081804", at, 0)
	if !ok || step != otpStep(at) {
		t.Fatal("the code of this step was refused")
	}
	if _, ok := matchOTP(seed, "081804", at, step); ok {
		t.Fatal("a code was accepted a second time")
	}
	if _, ok := matchOTP(seed, "081804", at.Add(2*otpPeriod*time.Second), 0); ok {
		t.Fatal("a code two steps old was accepted")
	}
	for _, bad := range []string{"", "81804", "0818040", "08180a"} {
		if _, ok := matchOTP(seed, bad, at, 0); ok {
			t.Fatalf("%q was accepted", bad)
		}
	}
}

func TestCheckRoles(t *testing.T) {
	for _, ok := range [][]string{{RoleUser}, {RoleAuditor}, {RoleSecurity, RoleKeyAdmin}, {RoleUser, RoleOperator}, {RoleUser, RoleSecurity, RoleOperator}} {
		if err := CheckRoles(ok); err != nil {
			t.Errorf("%v: %v", ok, err)
		}
	}
	for _, bad := range [][]string{nil, {"root"}, {RoleUser, RoleUser}, {RoleAuditor, RoleUser}, {RoleKeyAdmin, RoleOperator}, {"user,operator"}} {
		want(t, CheckRoles(bad), ErrInvalid)
	}
}

func TestCheckPassword(t *testing.T) {
	if err := CheckPassword(goodPassword); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "Short-1!", "alllettersnodigits!", "12345678901234!", "NoSymbolsHere123", "Tab\tinside-pass-1!", strings.Repeat("Aa1!", 40)} {
		want(t, CheckPassword(bad), ErrWeakPassword)
	}
}

func TestBootstrap(t *testing.T) {
	local := kms.Actor{Name: "local-admin"}
	change := func(fn func([]Admin) []Admin) []Admin {
		return fn(append([]Admin{}, firstAdmins...))
	}
	for name, admins := range map[string][]Admin{
		"two approvers":  change(func(a []Admin) []Admin { a[2].Approver = false; return a }),
		"no auditor":     change(func(a []Admin) []Admin { a[0].Roles = []string{RoleUser}; return a }),
		"no security":    change(func(a []Admin) []Admin { a[1].Roles = []string{RoleKeyAdmin}; return a }),
		"auditor plus":   change(func(a []Admin) []Admin { a[0].Roles = []string{RoleAuditor, RoleUser}; return a }),
		"foreign domain": change(func(a []Admin) []Admin { a[1].Email = "park@elsewhere.example"; return a }),
		"listed twice":   change(func(a []Admin) []Admin { return append(a, a[0]) }),
		"bad ip":         change(func(a []Admin) []Admin { a[1].IP = "10.20.1.0/24"; return a }),
		"nobody":         nil,
	} {
		r := newRig(t)
		want(t, r.d.Bootstrap(local, admins), ErrInvalid)
		if as, _ := r.d.Accounts(); len(as) != 0 || len(r.mails) != 0 {
			t.Fatalf("%s: something was registered", name)
		}
	}

	r := newRig(t)
	if err := r.d.Bootstrap(local, firstAdmins); err != nil {
		t.Fatal(err)
	}
	if done, _ := r.d.SetupDone(); !done {
		t.Fatal("setup is not marked done")
	}
	// They are registered, not let in: each has to activate first.
	if r.state(jung) != StateActivating || r.allowed("10.20.1.11") {
		t.Fatal("a first administrator can act before activating")
	}
	if as, _ := r.d.Approvers(); len(as) != 0 {
		t.Fatal("someone who has not activated counts as an approver")
	}
	want(t, r.d.Bootstrap(local, firstAdmins), ErrState)
	for _, ad := range firstAdmins {
		r.activate(ad.Email, r.mail(MailActivationCode, ad.Email).Code)
	}
	if as, _ := r.d.Approvers(); len(as) != 3 || as[0].Phone == "" {
		t.Fatalf("approvers: %+v", as)
	}
	want(t, r.d.Bootstrap(local, firstAdmins), ErrState)
}

func TestSignupToFirstLogin(t *testing.T) {
	r := ready(t)
	rcpt := r.received()
	if rcpt.ID != "R-0001" || rcpt.Need != 2 || len(rcpt.Approvers) != 3 || rcpt.IP != hanIP {
		t.Fatalf("receipt: %+v", rcpt)
	}
	// The receipt mail names every approver with name, address and phone.
	m := r.mail(MailReceipt, han)
	if len(m.Approvers) != 3 || m.Approvers[0].Name == "" || m.Approvers[0].Phone == "" || m.Code != "" {
		t.Fatalf("receipt mail: %+v", m.Approvers)
	}
	for _, ap := range []string{jung, park, kim} {
		if am := r.mail(MailApprovalRequest, ap); am.Request != rcpt.ID || am.Code != "" {
			t.Fatalf("approval request to %s: %v", ap, am)
		}
	}
	info, err := r.d.Approve(portal, rcpt.ID, jung, r.otp(jung))
	if err != nil || info.State != ReqPending || len(info.Approvals) != 1 {
		t.Fatalf("first approval: %+v %v", info, err)
	}
	if r.state(han) != "" {
		t.Fatal("one approval made an account")
	}
	// The same approver cannot be the second one.
	_, err = r.d.Approve(portal, rcpt.ID, jung, r.otp(jung))
	want(t, err, ErrDenied)
	info, err = r.d.Approve(portal, rcpt.ID, kim, r.otp(kim))
	if err != nil || info.State != ReqApproved {
		t.Fatalf("second approval: %+v %v", info, err)
	}
	if r.state(han) != StateActivating || r.allowed(hanIP) {
		t.Fatal("approved, not yet activated: the account must wait and its IP must stay shut")
	}
	am := r.mail(MailApproved, han)
	if len(am.By) != 2 || am.Role != RoleOperator || am.Code == "" {
		t.Fatalf("approval mail: %v %v", am, am.By)
	}
	r.activate(han, am.Code)
	if r.state(han) != StateActivated || !r.allowed(hanIP) || len(r.recovery[han]) != RecoveryCodes {
		t.Fatal("activation did not open the account")
	}
	r.mail(MailActivated, han)
	r.mail(MailActivated, jung)
	r.mail(MailActivated, kim)

	tk, err := r.d.LoginStart(portal, DoorConsole, "HAN.dr@corp.example", goodPassword, hanIP)
	if err != nil {
		t.Fatal(err)
	}
	id, err := r.d.LoginFinish(portal, DoorConsole, tk, r.otp(han), r.mail(MailLoginCode, han).Code, "", hanIP)
	if err != nil {
		t.Fatal(err)
	}
	if id.Email != han || !id.FirstLogin || id.Approver || len(id.Roles) != 1 || id.Roles[0] != RoleOperator {
		t.Fatalf("identity: %+v", id)
	}
	if r.state(han) != StateActive {
		t.Fatal("the first login did not make the account active")
	}
	// A ticket is good for one login.
	_, err = r.d.LoginFinish(portal, DoorConsole, tk, r.otp(han), "123456", "", hanIP)
	want(t, err, ErrCode)
}

func TestSignupRefusals(t *testing.T) {
	r := ready(t)
	r.mails = nil
	for name, change := range map[string]func(*Application){
		"foreign domain": func(a *Application) { a.Email = "han@elsewhere.example" },
		"not an address": func(a *Application) { a.Email = "han" },
		"a network":      func(a *Application) { a.IP = "10.20.2.0/24" },
		"loopback":       func(a *Application) { a.IP = "127.0.0.1" },
		"two roles":      func(a *Application) { a.Role = "user,operator" },
		"no role":        func(a *Application) { a.Role = "" },
		"no reason":      func(a *Application) { a.Reason = " " },
		"no name":        func(a *Application) { a.Name = "" },
		"no phone":       func(a *Application) { a.Phone = "call me" },
		"control chars":  func(a *Application) { a.Reason = "line one\nline two" },
	} {
		app := hanApplies()
		change(&app)
		if _, err := r.d.Signup(portal, app); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(r.mails) != 0 {
		t.Fatal("a refused application sent mail")
	}

	// Wrong codes: the fifth discards the application.
	h, _ := r.d.Signup(portal, hanApplies())
	code := r.mail(MailSignupCode, han).Code
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	for i := 0; i < CodeTries; i++ {
		_, err := r.d.VerifyEmail(portal, h, wrong)
		want(t, err, ErrCode)
	}
	_, err := r.d.VerifyEmail(portal, h, code)
	want(t, err, ErrCode)

	// A code is good for ten minutes, and a new one ends the old one.
	h, _ = r.d.Signup(portal, hanApplies())
	code = r.mail(MailSignupCode, han).Code
	r.tick(MailCodeTTL)
	_, err = r.d.VerifyEmail(portal, h, code)
	want(t, err, ErrCode)
	if err := r.d.ResendSignupCode(portal, h); err != nil {
		t.Fatal(err)
	}
	next := r.mail(MailSignupCode, han).Code
	if next != code {
		_, err = r.d.VerifyEmail(portal, h, code)
		want(t, err, ErrCode)
	}
	if err := r.d.ResendSignupCode(portal, h); err != nil {
		t.Fatal(err)
	}
	want(t, r.d.ResendSignupCode(portal, h), ErrTooMany)
	want(t, r.d.ResendSignupCode(portal, "no-such-handle"), ErrCode)
	_, err = r.d.VerifyEmail(portal, "no-such-handle", "123456")
	want(t, err, ErrCode)

	// Three applications a day for one address.
	if _, err := r.d.Signup(portal, hanApplies()); err != nil {
		t.Fatal(err)
	}
	_, err = r.d.Signup(portal, hanApplies())
	want(t, err, ErrTooMany)
	r.tick(24 * time.Hour)
	if _, err := r.d.Signup(portal, hanApplies()); err != nil {
		t.Fatal(err)
	}

	// The approvers see only how many are unconfirmed.
	list, unverified, err := r.d.Requests()
	if err != nil || len(list) != 0 || unverified == 0 {
		t.Fatalf("requests: %v %d %v", list, unverified, err)
	}
}

func TestAnAddressWithAnAccountLooksTheSame(t *testing.T) {
	r := ready(t)
	app := hanApplies()
	app.Email = park
	h, err := r.d.Signup(portal, app)
	if err != nil || h == "" {
		t.Fatalf("the caller could tell: %v", err)
	}
	if m := r.mail(MailExists, park); m.Code != "" {
		t.Fatal("the notice carries a code")
	}
	r.noMail(MailSignupCode, park)
	_, err = r.d.VerifyEmail(portal, h, "123456")
	want(t, err, ErrCode)
	if err := r.d.ResendSignupCode(portal, h); err != nil {
		t.Fatal(err)
	}
	r.noMail(MailSignupCode, park)
	if list, unverified, _ := r.d.Requests(); len(list) != 0 || unverified != 0 {
		t.Fatal("an application was taken for an address that has an account")
	}

	// A second application while one is waiting is not received either.
	r.received()
	h, _ = r.d.Signup(portal, hanApplies())
	_, err = r.d.VerifyEmail(portal, h, r.mail(MailSignupCode, han).Code)
	want(t, err, ErrInvalid)
}

func TestApprovalRules(t *testing.T) {
	r := ready(t)
	r.account() // han: an operator without the approval right
	r.mails = nil

	app := hanApplies()
	app.Email, app.IP, app.Role = "yoon.audit@corp.example", "192.168.7.7", RoleAuditor
	h, _ := r.d.Signup(portal, app)
	rcpt, err := r.d.VerifyEmail(portal, h, r.mail(MailSignupCode, "yoon.audit@corp.example").Code)
	if err != nil {
		t.Fatal(err)
	}
	list, _, _ := r.d.Requests()
	if len(list) != 2 || list[0].ID != rcpt.ID || len(list[0].Warnings) != 1 || list[0].Warnings[0] != WarnIPOutside {
		t.Fatalf("requests: %+v", list)
	}
	// Without management networks nothing was checked, and the list
	// says so: it does not read as "inside".
	nets := r.d.nets
	r.d.nets = nil
	list, _, _ = r.d.Requests()
	r.d.nets = nets
	if len(list[0].Warnings) != 1 || list[0].Warnings[0] != WarnNetsUnset {
		t.Fatalf("requests without management networks: %+v", list[0].Warnings)
	}

	// Only someone with the approval right, and only with a fresh OTP.
	_, err = r.d.Approve(portal, rcpt.ID, han, r.otp(han))
	want(t, err, ErrDenied)
	_, err = r.d.Approve(portal, rcpt.ID, "nobody@corp.example", "123456")
	want(t, err, ErrDenied)
	r.tick(time.Minute)
	_, err = r.d.Approve(portal, rcpt.ID, jung, "000000")
	want(t, err, ErrCode)
	_, err = r.d.Approve(portal, "R-9999", jung, r.otp(jung))
	want(t, err, ErrNotFound)
	_, err = r.d.Approve(portal, "h/anything", jung, r.otp(jung))
	want(t, err, ErrNotFound)

	// An OTP works once: the code that approved cannot also reject.
	code := r.otp(jung)
	if _, err := r.d.Approve(portal, rcpt.ID, jung, code); err != nil {
		t.Fatal(err)
	}
	_, err = r.d.Reject(portal, rcpt.ID, jung, code, "다시 생각함")
	want(t, err, ErrCode)

	// Rejecting needs a reason, takes one approver, and ends it.
	_, err = r.d.Reject(portal, rcpt.ID, park, r.otp(park), "  ")
	want(t, err, ErrInvalid)
	info, err := r.d.Reject(portal, rcpt.ID, park, r.otp(park), "감사자는 정보보호팀에서만 맡습니다")
	if err != nil || info.State != ReqRejected || info.RejectedBy != park {
		t.Fatalf("reject: %+v %v", info, err)
	}
	if m := r.mail(MailRejected, "yoon.audit@corp.example"); m.Reason == "" || m.Code != "" {
		t.Fatalf("rejection mail: %v", m)
	}
	_, err = r.d.Approve(portal, rcpt.ID, kim, r.otp(kim))
	want(t, err, ErrState)
	if r.state("yoon.audit@corp.example") != "" {
		t.Fatal("a rejected application made an account")
	}
}

func TestRequestsExpire(t *testing.T) {
	r := ready(t)
	id := r.received().ID
	if _, err := r.d.Approve(portal, id, jung, r.otp(jung)); err != nil {
		t.Fatal(err)
	}
	r.mails = nil
	r.tick(RequestTTL)
	_, err := r.d.Approve(portal, id, park, r.otp(park))
	want(t, err, ErrState)
	if n, err := r.d.Sweep(kms.System); err != nil || n == 0 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	list, _, _ := r.d.Requests()
	if len(list) != 1 || list[0].State != ReqExpired {
		t.Fatalf("requests: %+v", list)
	}
	r.mail(MailExpired, han)
	r.mail(MailExpired, jung)

	// With nothing due, a sweep writes nothing.
	seq, _ := r.log.Head()
	if n, err := r.d.Sweep(kms.System); err != nil || n != 0 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	if after, _ := r.log.Head(); after != seq {
		t.Fatal("an idle sweep wrote to the audit log")
	}

	// An application nobody confirmed goes after a day; an account nobody
	// activated goes after thirty.
	if _, err := r.d.Signup(portal, hanApplies()); err != nil {
		t.Fatal(err)
	}
	r.tick(UnverifiedTTL)
	r.d.Sweep(kms.System)
	if _, unverified, _ := r.d.Requests(); unverified != 0 {
		t.Fatal("an unconfirmed application outlived its day")
	}
	id = r.received().ID
	r.d.Approve(portal, id, jung, r.otp(jung))
	r.d.Approve(portal, id, park, r.otp(park))
	code := r.mail(MailApproved, han).Code
	r.tick(ActivationWindow)
	r.d.Sweep(kms.System)
	if r.state(han) != "" {
		t.Fatal("an account nobody activated outlived its thirty days")
	}
	_, err = r.d.ActivationStart(portal, code)
	want(t, err, ErrCode)
}

func TestActivationRefusals(t *testing.T) {
	r := ready(t)
	id := r.received().ID
	r.d.Approve(portal, id, jung, r.otp(jung))
	r.d.Approve(portal, id, park, r.otp(park))
	code := r.mail(MailApproved, han).Code

	// Not started: there is no OTP to finish with.
	_, err := r.d.ActivationFinish(portal, code, goodPassword, "123456")
	want(t, err, ErrState)
	act, err := r.d.ActivationStart(portal, strings.ToLower(strings.ReplaceAll(code, "-", " ")))
	if err != nil {
		t.Fatalf("a code typed in lower case without dashes: %v", err)
	}
	r.seeds[han] = seedOf(t, act.URI)
	_, err = r.d.ActivationFinish(portal, code, "Too-short1!", r.otp(han))
	want(t, err, ErrWeakPassword)
	_, err = r.d.ActivationFinish(portal, code, goodPassword, "000000")
	want(t, err, ErrCode)
	if r.state(han) != StateActivating {
		t.Fatal("a refused activation changed the account")
	}

	// A new code from a security administrator ends the old one.
	want(t, r.d.ResendActivation(portal, kim, han), ErrDenied)
	want(t, r.d.ResendActivation(portal, park, "nobody@corp.example"), ErrNotFound)
	if err := r.d.ResendActivation(portal, park, han); err != nil {
		t.Fatal(err)
	}
	_, err = r.d.ActivationStart(portal, code)
	want(t, err, ErrCode)
	code = r.mail(MailActivationCode, han).Code

	// Five wrong secrets under the right first group discard the code.
	wrong := code[:6] + "AAAAA-AAAAA-AAAAA-AAAAA"
	for i := 0; i < CodeTries; i++ {
		_, err = r.d.ActivationStart(portal, wrong)
		want(t, err, ErrCode)
	}
	_, err = r.d.ActivationStart(portal, code)
	want(t, err, ErrCode)

	// A code is good for a day.
	r.d.ResendActivation(portal, park, han)
	code = r.mail(MailActivationCode, han).Code
	r.tick(ActivationTTL)
	_, err = r.d.ActivationStart(portal, code)
	want(t, err, ErrCode)

	// And for one activation.
	r.d.ResendActivation(portal, park, han)
	code = r.mail(MailActivationCode, han).Code
	r.activate(han, code)
	_, err = r.d.ActivationStart(portal, code)
	want(t, err, ErrCode)
	_, err = r.d.ActivationFinish(portal, code, goodPassword, r.otp(han))
	want(t, err, ErrCode)
	want(t, r.d.ResendActivation(portal, park, han), ErrState)
	for _, junk := range []string{"", "ABCDE", strings.Repeat("A", 25), strings.Repeat("A", 4000)} {
		_, err = r.d.ActivationStart(portal, junk)
		want(t, err, ErrCode)
	}
}

func TestLoginRefusals(t *testing.T) {
	r := ready(t)
	r.account()
	r.mails = nil
	// finish gives the outcome of the second step for a first step that
	// should have led nowhere.
	nowhere := func(name, email, password, source string) {
		t.Helper()
		tk, err := r.d.LoginStart(portal, DoorConsole, email, password, source)
		if err != nil || tk == "" {
			t.Fatalf("%s: the first step told: %v", name, err)
		}
		r.noMail(MailLoginCode, han)
		_, err = r.d.LoginFinish(portal, DoorConsole, tk, r.otp(han), "123456", "", source)
		want(t, err, ErrCode)
		if source != "" {
			want(t, r.d.LoginResend(portal, tk, source), nil)
		}
		r.noMail(MailLoginCode, han)
	}
	nowhere("unknown address", "nobody@corp.example", goodPassword, hanIP)
	nowhere("not an address", strings.Repeat("x", 5000), goodPassword, hanIP)
	nowhere("wrong password", han, goodPassword+"x", hanIP)
	nowhere("another PC", han, goodPassword, "10.20.1.30")
	nowhere("no source", han, goodPassword, "")

	login := func() (string, string) {
		t.Helper()
		tk, err := r.d.LoginStart(portal, DoorConsole, han, goodPassword, hanIP)
		if err != nil {
			t.Fatal(err)
		}
		return tk, r.mail(MailLoginCode, han).Code
	}
	other := func(code string) string {
		if code == "000000" {
			return "111111"
		}
		return "000000"
	}
	// One half right is not enough, whichever half it is, and the answer
	// is the same.
	tk, code := login()
	_, err1 := r.d.LoginFinish(portal, DoorConsole, tk, r.otp(han), other(code), "", hanIP)
	r.tick(otpPeriod * time.Second)
	_, err2 := r.d.LoginFinish(portal, DoorConsole, tk, other(hotp(r.seeds[han], uint64(otpStep(r.clock)))), code, "", hanIP)
	if err1 != ErrCode || err2 != ErrCode {
		t.Fatalf("got %v and %v", err1, err2)
	}
	_, err := r.d.LoginFinish(portal, DoorConsole, tk, r.otp(han), code, "ABCDE-FGHJK", hanIP)
	want(t, err, ErrInvalid)
	_, err = r.d.LoginFinish(portal, DoorConsole, tk, r.otp(han), "", "", hanIP)
	want(t, err, ErrInvalid)
	// The ticket survives wrong tries; the right pair still gets in.
	if _, err := r.d.LoginFinish(portal, DoorConsole, tk, r.otp(han), code, "", hanIP); err != nil {
		t.Fatal(err)
	}

	// An OTP that logged in does not log in again.
	tk, code = login()
	otp := r.otp(han)
	if _, err := r.d.LoginFinish(portal, DoorConsole, tk, otp, code, "", hanIP); err != nil {
		t.Fatal(err)
	}
	tk, code = login()
	_, err = r.d.LoginFinish(portal, DoorConsole, tk, otp, code, "", hanIP)
	want(t, err, ErrCode)

	// A mail code is good for five minutes; a new one can be asked for
	// twice.
	tk, code = login()
	r.tick(LoginCodeTTL)
	_, err = r.d.LoginFinish(portal, DoorConsole, tk, r.otp(han), code, "", hanIP)
	want(t, err, ErrCode)
	tk, _ = login()
	want(t, r.d.LoginResend(portal, tk, hanIP), nil)
	code = r.mail(MailLoginCode, han).Code
	want(t, r.d.LoginResend(portal, tk, hanIP), nil)
	want(t, r.d.LoginResend(portal, tk, hanIP), ErrTooMany)
	if _, err := r.d.LoginFinish(portal, DoorConsole, tk, r.otp(han), r.mail(MailLoginCode, han).Code, "", hanIP); err != nil {
		t.Fatal(err)
	}
	_ = code

	// A recovery code stands in for the mail code, once.
	tk, _ = login()
	rc := r.recovery[han][2]
	if _, err := r.d.LoginFinish(portal, DoorConsole, tk, r.otp(han), "", strings.ToLower(rc), hanIP); err != nil {
		t.Fatal(err)
	}
	tk, _ = login()
	_, err = r.d.LoginFinish(portal, DoorConsole, tk, r.otp(han), "", rc, hanIP)
	want(t, err, ErrCode)
	for _, a := range mustAccounts(t, r) {
		if a.Email == han && a.Recovery != RecoveryCodes-1 {
			t.Fatalf("recovery codes left: %d", a.Recovery)
		}
	}
	// The other five still work, each once.
	for i, rc := range r.recovery[han] {
		tk, _ = login()
		_, err := r.d.LoginFinish(portal, DoorConsole, tk, r.otp(han), "", rc, hanIP)
		if (i == 2) != (err != nil) {
			t.Fatalf("recovery code %d: %v", i, err)
		}
	}
	tk, _ = login()
	_, err = r.d.LoginFinish(portal, DoorConsole, tk, r.otp(han), "", r.recovery[han][0], hanIP)
	want(t, err, ErrCode)
}

func TestDoors(t *testing.T) {
	r := ready(t)
	r.account()
	r.mails = nil
	_, err := r.d.LoginStart(portal, "back", han, goodPassword, hanIP)
	want(t, err, ErrInvalid)

	// The account pages are open from any address; device access only
	// from the account's own.
	elsewhere := "10.20.9.9"
	tk, err := r.d.LoginStart(portal, DoorConsole, han, goodPassword, elsewhere)
	if err != nil {
		t.Fatal(err)
	}
	r.noMail(MailLoginCode, han)
	_, err = r.d.LoginFinish(portal, DoorConsole, tk, r.otp(han), "123456", "", elsewhere)
	want(t, err, ErrCode)

	tk, err = r.d.LoginStart(portal, DoorPortal, han, goodPassword, elsewhere)
	if err != nil {
		t.Fatal(err)
	}
	code := r.mail(MailLoginCode, han).Code
	// The second step has to come from where the first came from.
	_, err = r.d.LoginFinish(portal, DoorPortal, tk, r.otp(han), code, "", hanIP)
	want(t, err, ErrCode)
	want(t, r.d.LoginResend(portal, tk, hanIP), ErrCode)
	// Nor does a ticket from the account pages open device access.
	_, err = r.d.LoginFinish(portal, DoorConsole, tk, r.otp(han), code, "", elsewhere)
	want(t, err, ErrCode)
	id, err := r.d.LoginFinish(portal, DoorPortal, tk, r.otp(han), code, "", "::ffff:"+elsewhere)
	if err != nil || id.Door != DoorPortal || id.IP != hanIP {
		t.Fatalf("portal login from elsewhere: %+v %v", id, err)
	}
}

// audited fails unless the audit log holds each of the given pieces.
func (r *rig) audited(want ...string) {
	r.t.Helper()
	raw, err := os.ReadFile(filepath.Join(r.dir, "audit.log"))
	if err != nil {
		r.t.Fatal(err)
	}
	for _, w := range want {
		if !strings.Contains(string(raw), w) {
			r.t.Errorf("the audit log lacks %s", w)
		}
	}
}

// records counts the audit records written while fn runs, by action.
func (r *rig) records(fn func()) map[string]int {
	r.t.Helper()
	before, err := os.ReadFile(filepath.Join(r.dir, "audit.log"))
	if err != nil {
		r.t.Fatal(err)
	}
	fn()
	after, err := os.ReadFile(filepath.Join(r.dir, "audit.log"))
	if err != nil {
		r.t.Fatal(err)
	}
	n := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(string(after[len(before):])), "\n") {
		if line == "" {
			continue // nothing was written
		}
		var ev struct {
			Action string `json:"action"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			r.t.Fatalf("audit line %q: %v", line, err)
		}
		n[ev.Action]++
	}
	return n
}

// Whether the address has an account, and whether the password was
// right, must not show in how much work an answer takes: the same key
// uses and the same writes, whatever was typed.
func TestEveryAnswerTakesTheSameSteps(t *testing.T) {
	r := ready(t)
	r.account()
	same := func(what string, a, b map[string]int) {
		t.Helper()
		if fmt.Sprint(a) != fmt.Sprint(b) {
			t.Errorf("%s: %v against %v", what, a, b)
		}
	}
	var real, decoy string
	right := r.records(func() { real, _ = r.d.LoginStart(portal, DoorConsole, han, goodPassword, hanIP) })
	wrong := r.records(func() { decoy, _ = r.d.LoginStart(portal, DoorConsole, han, goodPassword+"x", hanIP) })
	nobody := r.records(func() { r.d.LoginStart(portal, DoorConsole, "nobody@corp.example", goodPassword, hanIP) })
	junk := r.records(func() { r.d.LoginStart(portal, DoorConsole, goodPassword, goodPassword, hanIP) })
	same("right and wrong password", right, wrong)
	same("an account and none", right, nobody)
	same("an address and none", right, junk)
	if right["key.decrypt"] != 1 || right["account.login.password"] != 1 {
		t.Fatalf("steps of the first step: %v", right)
	}

	r.tick(time.Minute)
	second := r.records(func() { r.d.LoginFinish(portal, DoorConsole, real, "000000", "000000", "", hanIP) })
	nothing := r.records(func() { r.d.LoginFinish(portal, DoorConsole, decoy, "000000", "000000", "", hanIP) })
	byRecovery := r.records(func() { r.d.LoginFinish(portal, DoorConsole, real, "000000", "", "AAAAA-AAAAA", hanIP) })
	same("a ticket and a decoy", second, nothing)
	same("mail code and recovery code", second, byRecovery)

	// The same for an application from an address that has an account.
	var h1, h2 string
	fresh := r.records(func() { h1, _ = r.d.Signup(portal, yoonApplies()) })
	app := yoonApplies()
	app.Email = han
	taken := r.records(func() { h2, _ = r.d.Signup(portal, app) })
	same("a new address and a taken one", fresh, taken)
	same("their codes", r.records(func() { r.d.VerifyEmail(portal, h1, "00000x") }), r.records(func() { r.d.VerifyEmail(portal, h2, "00000x") }))
}

func TestWhatIsTypedAsTheAddressIsNotRecorded(t *testing.T) {
	r := ready(t)
	// A password typed into the address box.
	if _, err := r.d.LoginStart(portal, DoorPortal, "My-Secret-Pass-77!", "x", hanIP); err != nil {
		t.Fatal(err)
	}
	r.log.Close()
	raw, err := os.ReadFile(filepath.Join(r.dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(raw)), "my-secret-pass") {
		t.Fatal("the audit log holds what was typed into the address box")
	}
}

func mustAccounts(t *testing.T, r *rig) []AccountInfo {
	t.Helper()
	as, err := r.d.Accounts()
	if err != nil {
		t.Fatal(err)
	}
	return as
}

func TestFiveFailuresLockForFifteenMinutes(t *testing.T) {
	r := ready(t)
	r.account()
	r.mails = nil
	for i := 0; i < LoginFailures; i++ {
		if _, err := r.d.LoginStart(portal, DoorConsole, han, "Wrong-password-1!", hanIP); err != nil {
			t.Fatal(err)
		}
	}
	// The security administrator is told; the others are not.
	if m := r.mail(MailLocked, park); m.Account != han {
		t.Fatalf("lock notice: %v", m)
	}
	r.noMail(MailLocked, jung)
	// Locked: the right password gets no code now.
	tk, err := r.d.LoginStart(portal, DoorConsole, han, goodPassword, hanIP)
	if err != nil || tk == "" {
		t.Fatal(err)
	}
	r.noMail(MailLoginCode, han)
	r.tick(LockFor)
	tk, _ = r.d.LoginStart(portal, DoorConsole, han, goodPassword, hanIP)
	if _, err := r.d.LoginFinish(portal, DoorConsole, tk, r.otp(han), r.mail(MailLoginCode, han).Code, "", hanIP); err != nil {
		t.Fatalf("after the fifteen minutes: %v", err)
	}

	// Wrong OTPs at the second step count the same way, and so do wrong
	// OTPs given with an approval.
	tk, _ = r.d.LoginStart(portal, DoorConsole, han, goodPassword, hanIP)
	code := r.mail(MailLoginCode, han).Code
	for i := 0; i < LoginFailures; i++ {
		_, err := r.d.LoginFinish(portal, DoorConsole, tk, "00000x", code, "", hanIP)
		want(t, err, ErrCode)
	}
	_, err = r.d.LoginFinish(portal, DoorConsole, tk, r.otp(han), code, "", hanIP)
	want(t, err, ErrCode)
	id := "R-0001"
	for i := 0; i < LoginFailures; i++ {
		_, err := r.d.Approve(portal, id, kim, "00000x")
		want(t, err, ErrCode)
	}
	_, err = r.d.Approve(portal, id, kim, r.otp(kim))
	want(t, err, ErrCode)
}

func TestLockShutsAnAccount(t *testing.T) {
	r := ready(t)
	r.account()
	want(t, r.d.Lock(portal, kim, han, "부서 이동"), ErrDenied) // not a security administrator
	want(t, r.d.Lock(portal, han, han, "부서 이동"), ErrDenied)
	want(t, r.d.Lock(portal, park, han, ""), ErrInvalid)
	want(t, r.d.Lock(portal, park, "nobody@corp.example", "부서 이동"), ErrNotFound)
	if err := r.d.Lock(portal, park, han, "부서 이동"); err != nil {
		t.Fatal(err)
	}
	want(t, r.d.Lock(portal, park, han, "부서 이동"), ErrState)
	if r.state(han) != StateLocked || r.allowed(hanIP) {
		t.Fatal("a locked account is still let in")
	}
	r.mails = nil
	tk, _ := r.d.LoginStart(portal, DoorConsole, han, goodPassword, hanIP)
	r.noMail(MailLoginCode, han)
	_, err := r.d.LoginFinish(portal, DoorConsole, tk, r.otp(han), "123456", "", hanIP)
	want(t, err, ErrCode)

	// A locked approver approves nothing, and is no longer listed as one.
	if err := r.d.Lock(portal, park, kim, "퇴사"); err != nil {
		t.Fatal(err)
	}
	app := hanApplies()
	app.Email = "yoon.audit@corp.example"
	h, _ := r.d.Signup(portal, app)
	rcpt, err := r.d.VerifyEmail(portal, h, r.mail(MailSignupCode, app.Email).Code)
	if err != nil || len(rcpt.Approvers) != 2 {
		t.Fatalf("receipt: %+v %v", rcpt, err)
	}
	_, err = r.d.Approve(portal, rcpt.ID, kim, r.otp(kim))
	want(t, err, ErrDenied)
}

func TestUnlockTakesAnApprover(t *testing.T) {
	r := ready(t)
	r.account()
	want(t, r.d.Unlock(portal, jung, r.otp(jung), han), ErrState) // not locked
	if err := r.d.Lock(portal, park, han, "부서 이동"); err != nil {
		t.Fatal(err)
	}
	if err := r.d.Lock(portal, park, kim, "휴직"); err != nil {
		t.Fatal(err)
	}
	// Who may not: someone who is no approver, a locked approver (also
	// for their own account), an approver without the OTP, and the same
	// OTP twice.
	want(t, r.d.Unlock(portal, han, r.otp(han), han), ErrDenied)
	want(t, r.d.Unlock(portal, kim, r.otp(kim), kim), ErrDenied)
	want(t, r.d.Unlock(portal, kim, r.otp(kim), han), ErrDenied)
	want(t, r.d.Unlock(portal, jung, "000000", han), ErrCode)
	want(t, r.d.Unlock(portal, jung, r.otp(jung), "nobody@corp.example"), ErrNotFound)
	if r.state(han) != StateLocked || r.allowed(hanIP) {
		t.Fatal("a refused unlock opened the account")
	}
	code := r.otp(jung)
	if err := r.d.Unlock(portal, jung, code, han); err != nil {
		t.Fatal(err)
	}
	want(t, r.d.Unlock(portal, jung, code, kim), ErrCode)
	if r.state(kim) != StateLocked {
		t.Fatal("a used OTP unlocked an account")
	}
	// The account is back as it was, and its owner logs in again.
	if r.state(han) != StateActivated || !r.allowed(hanIP) {
		t.Fatalf("after the unlock: %s", r.state(han))
	}
	r.mails = nil
	tk, _ := r.d.LoginStart(portal, DoorConsole, han, goodPassword, hanIP)
	if _, err := r.d.LoginFinish(portal, DoorConsole, tk, r.otp(han), r.mail(MailLoginCode, han).Code, "", hanIP); err != nil {
		t.Fatalf("login after the unlock: %v", err)
	}
	if r.state(han) != StateActive {
		t.Fatalf("after the first login: %s", r.state(han))
	}
	// The record names who approved it.
	r.audited(`"action":"account.unlock"`, `"by":"`+jung+`"`, `"locked_for":"부서 이동"`)
}

func TestNothingSecretIsStored(t *testing.T) {
	r := ready(t)
	secrets := map[string]string{}
	keep := func(what, v string) {
		secrets[what] = v
		secrets[what+" (as typed)"] = tidyCode(v)
	}
	h, _ := r.d.Signup(portal, hanApplies())
	m := r.mail(MailSignupCode, han)
	keep("signup code", m.Code)
	if s := fmt.Sprintf("%v %+v %#v %s", m, m, m, m); strings.Contains(s, m.Code) {
		t.Fatalf("a printed mail shows its code: %s", s)
	}
	rcpt, _ := r.d.VerifyEmail(portal, h, m.Code)
	r.d.Approve(portal, rcpt.ID, jung, r.otp(jung))
	r.d.Approve(portal, rcpt.ID, park, r.otp(park))
	code := r.mail(MailApproved, han).Code
	keep("activation code", code)
	keep("activation secret", code[6:])
	r.activate(han, code)
	keep("password", goodPassword)
	keep("seed", b32.EncodeToString(r.seeds[han]))
	secrets["seed (raw)"] = string(r.seeds[han])
	for i, rc := range r.recovery[han] {
		keep(fmt.Sprintf("recovery code %d", i), rc)
	}
	tk, _ := r.d.LoginStart(portal, DoorConsole, han, goodPassword, hanIP)
	lm := r.mail(MailLoginCode, han)
	otp := r.otp(han)
	if _, err := r.d.LoginFinish(portal, DoorConsole, tk, otp, lm.Code, "", hanIP); err != nil {
		t.Fatal(err)
	}
	secrets["login ticket"] = tk
	secrets["signup handle"] = h
	// Six digits turn up by chance in a megabyte of bytes; the codes are
	// looked for where they would be written, as JSON strings.
	for _, c := range []string{m.Code, lm.Code} {
		secrets["code "+c] = `"` + c + `"`
	}
	r.store.Close()
	r.log.Close()
	for _, f := range []string{"kms.db", "audit.log"} {
		raw, err := os.ReadFile(filepath.Join(r.dir, f))
		if err != nil {
			t.Fatal(err)
		}
		for what, v := range secrets {
			if v != "" && strings.Contains(string(raw), v) {
				t.Errorf("%s holds the %s", f, what)
			}
		}
	}
}

func TestASealedKeyNodeStopsEverything(t *testing.T) {
	r := ready(t)
	r.account()
	id := r.receivedFrom(yoonApplies()).ID
	r.mails = nil
	if err := r.core.Seal(kms.System); err != nil {
		t.Fatal(err)
	}
	_, err := r.d.Signup(portal, hanApplies())
	want(t, err, kms.ErrSealed)
	_, err = r.d.LoginStart(portal, DoorConsole, han, goodPassword, hanIP)
	want(t, err, kms.ErrSealed)
	_, err = r.d.Approve(portal, id, jung, r.otp(jung))
	want(t, err, kms.ErrSealed)
	want(t, r.d.ResendActivation(portal, park, han), kms.ErrSealed)
	if len(r.mails) != 0 {
		t.Fatal("mail went out from a sealed key node")
	}
	// What time closes still closes while the keys are away: running
	// out needs no key, and it is recorded like everything else.
	r.tick(RequestTTL + time.Hour)
	if n, err := r.d.Sweep(kms.System); n == 0 || err != nil {
		t.Fatalf("a sweep on a sealed key node: %d %v", n, err)
	}
	r.audited(`"action":"account.sweep"`)
}

func TestWithoutTheAuditLogNothingChanges(t *testing.T) {
	r := ready(t)
	r.account()
	r.mails = nil
	r.log.Close()
	if _, err := r.d.Signup(portal, hanApplies()); err == nil {
		t.Fatal("an application was taken without a record")
	}
	if err := r.d.Lock(portal, park, han, "부서 이동"); err == nil {
		t.Fatal("an account was locked without a record")
	}
	if _, err := r.d.LoginStart(portal, DoorConsole, han, goodPassword, hanIP); err == nil {
		t.Fatal("a login went on without a record")
	}
	if _, unverified, _ := r.d.Requests(); unverified != 0 || r.state(han) != StateActivated || len(r.mails) != 0 {
		t.Fatal("something changed, or mail went out, without a record")
	}
}

func TestConfigIsChecked(t *testing.T) {
	r := newRig(t)
	base := Config{Store: r.store, Audit: r.log, Keys: r.core, Mail: r, Domains: []string{"corp.example"}}
	for name, change := range map[string]func(*Config){
		"no store":   func(c *Config) { c.Store = nil },
		"no mailer":  func(c *Config) { c.Mail = nil },
		"no keys":    func(c *Config) { c.Keys = nil },
		"no domain":  func(c *Config) { c.Domains = nil },
		"bad domain": func(c *Config) { c.Domains = []string{"*"} },
	} {
		c := base
		change(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The rig swaps Argon2id for something fast. This is the real one.
func TestPasswordHash(t *testing.T) {
	r := newRig(t)
	r.d.kdf = argon
	stored, err := r.d.hashPassword(goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	var h passwordHash
	if err := json.Unmarshal(stored, &h); err != nil || h.KDF != "argon2id-3-65536-4" || len(h.Salt) != kdfSalt || len(h.Hash) != kdfOut {
		t.Fatalf("stored hash: %+v %v", h, err)
	}
	if strings.Contains(string(stored), goodPassword) {
		t.Fatal("the stored hash holds the password")
	}
	again, _ := r.d.hashPassword(goodPassword)
	if string(again) == string(stored) {
		t.Fatal("the same password hashed the same twice: no salt")
	}
	if !r.d.checkPassword(stored, goodPassword) {
		t.Fatal("the right password was refused")
	}
	for name, c := range map[string]struct {
		stored []byte
		pw     string
	}{
		"wrong password":  {stored, goodPassword + " "},
		"empty password":  {stored, ""},
		"no stored hash":  {nil, goodPassword},
		"unreadable hash": {[]byte("{"), goodPassword},
		"unknown scheme":  {[]byte(strings.Replace(string(stored), "argon2id-3-65536-4", "plain", 1)), goodPassword},
		"empty hash":      {[]byte(`{"kdf":"argon2id-3-65536-4","salt":"","hash":""}`), goodPassword},
	} {
		if r.d.checkPassword(c.stored, c.pw) {
			t.Errorf("%s: accepted", name)
		}
	}
}

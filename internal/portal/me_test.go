package portal

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/kmstest"
)

const (
	cookieSession = "__Host-dvc-portal"

	han, hanIP  = "han.dr@" + kmstest.Domain, "10.20.2.31"
	hanPassword = "Han-Pass-2026!x"
	jung        = "jung.ciso@" + kmstest.Domain
	park        = "park.sec@" + kmstest.Domain
	loginCodeRE = `로그인에 쓸 인증번호입니다[\s\S]*?인증번호 · (\d{6})`
)

var recoveryRE = regexp.MustCompile(`<span class="mono">([A-Z2-9]{5}-[A-Z2-9]{5})</span>`)

// newMember is a rig with an ordinary user whose account is in use.
func newMember(t *testing.T) *rig {
	t.Helper()
	r := newRig(t, "portal-kr-01")
	r.node.Approvers()
	id := r.node.Apply(account.Application{Name: "한사용", Email: han, Dept: "스토리지운영팀", Phone: "02-555-0131", IP: hanIP, Role: account.RoleUser, Reason: "DR 센터 장비 점검"})
	r.node.Approve(id, jung)
	r.node.Approve(id, park)
	r.node.Activate(han, hanPassword)
	return r
}

// login goes through both steps and returns the page it leads to.
func (r *rig) login(email string) string {
	r.t.Helper()
	r.browser()
	if status, page, _ := r.post("/login", url.Values{"email": {email}, "password": {r.node.Password(email)}}); status != 200 || !strings.Contains(page, "2단계 인증") {
		r.t.Fatalf("the first step of %s: %d", email, status)
	}
	code := r.node.WaitMail(email, loginCodeRE)
	status, page, _ := r.post("/login/code", url.Values{"action": {"finish"}, "otp": {r.node.NextOTP(email)}, "code": {code}})
	if status != 200 || !strings.Contains(page, "내 보안 설정") {
		r.t.Fatalf("the login of %s: %d\n%s", email, status, page)
	}
	return page
}

func TestOwnSettings(t *testing.T) {
	t.Parallel()
	r := newMember(t)
	// Without a login there is nothing to see or do.
	for _, path := range []string{"/me", "/me/otp", "/me/password", "/me/recovery", "/me/ip"} {
		if _, page, _ := r.get(path); !strings.Contains(page, "<h1>로그인</h1>") {
			t.Errorf("%s without a login is not the login page", path)
		}
		if path == "/me" {
			continue // read only
		}
		if _, page, _ := r.post(path, url.Values{"action": {"start"}, "otp": {"123456"}}); !strings.Contains(page, "<h1>로그인</h1>") {
			t.Errorf("a form to %s without a login is not the login page", path)
		}
	}
	_, page, _ := r.get("/login")
	keep(t, "login", page)
	clean(t, "login", page)
	has(t, "login", page, "포털 · 8443", `href="/activate"`, `href="/signup"`, "내 보안 설정을 보고 바꾸는 데만")

	// A user of devices logs in from anywhere on the network.
	page = r.login(han)
	keep(t, "me", page)
	clean(t, "me", page)
	has(t, "own settings", page, "han.dr", hanIP, "비밀번호", "OTP 앱 (TOTP)", "6개 남음", "보관 중", "OTP 앱 · 이메일", "127.0.0.1", "접속 IP 변경 신청", contact)
	lacks(t, "own settings", page, "내 변경 요청", "jung.ciso", "FIDO2 보안키", "방화벽 적용됨")

	// Out, and the session is no longer good for anybody who kept it.
	u, _ := url.Parse(r.web.URL)
	old := ""
	for _, c := range r.client.Jar.Cookies(u) {
		if c.Name == cookieSession {
			old = c.Value
		}
	}
	_, page, _ = r.post("/logout", nil)
	has(t, "after the logout", page, "로그아웃했습니다")
	r.client.Jar.SetCookies(u, []*http.Cookie{{Name: cookieSession, Value: old, Path: "/", Secure: true}})
	_, page, _ = r.get("/me")
	has(t, "with the session of before", page, "로그인 시간이 끝났습니다")
	if old == "" || strings.Contains(r.logText()+r.node.Audit(), old) {
		t.Error("the session's token is in a log, or there was none")
	}
}

func TestAnotherAuthenticatorApp(t *testing.T) {
	t.Parallel()
	r := newMember(t)
	r.login(han)
	other := r.client.Jar // a login in another browser
	oldURI := ""
	r.login(park)
	parkJar := r.client.Jar
	r.login(han)

	_, page, _ := r.get("/me/otp")
	keep(t, "otp-confirm", page)
	clean(t, "otp-confirm", page)
	has(t, "the first page", page, "OTP 재등록", "MFA 초기화를 요청하세요")
	lacks(t, "the first page", page, "<svg xmlns")
	status, page, _ := r.post("/me/otp", url.Values{"action": {"start"}, "otp": {"000000"}})
	if status != http.StatusUnprocessableEntity || !strings.Contains(page, "OTP가 맞지 않습니다") || r.keys.uri != oldURI {
		t.Fatalf("a wrong current OTP: %d", status)
	}
	if _, page, _ = r.post("/me/otp", url.Values{"action": {"finish"}, "otp": {"123456"}}); !strings.Contains(page, "처음부터 다시") {
		t.Error("a second step without the first was not refused")
	}
	_, page, _ = r.post("/me/otp", url.Values{"action": {"start"}, "otp": {r.node.NextOTP(han)}})
	keep(t, "otp-new", page)
	clean(t, "otp-new", page)
	has(t, "the QR code", page, "<svg xmlns", "QR 코드를 스캔하세요")
	seed := regexp.MustCompile(`secret=([A-Z2-7]+)`).FindStringSubmatch(r.keys.uri)[1]
	lacks(t, "the QR code", page, seed) // as a picture only

	// The state is of this login: another person at the same browser is
	// not shown the QR code.
	u, _ := url.Parse(r.web.URL)
	mine := r.client.Jar
	for _, c := range mine.Cookies(u) {
		if c.Name == cookieOTP {
			parkJar.SetCookies(u, []*http.Cookie{{Name: c.Name, Value: c.Value, Path: "/", Secure: true}})
		}
	}
	r.client.Jar = parkJar
	if _, page, _ = r.get("/me/otp"); strings.Contains(page, "<svg xmlns") {
		t.Fatal("another login is shown the QR code")
	}
	r.client.Jar = mine

	status, page, _ = r.post("/me/otp", url.Values{"action": {"finish"}, "otp": {wrongOTP(kmstest.OTP(t, r.keys.uri, r.node.Now()))}})
	if status != http.StatusUnprocessableEntity || !strings.Contains(page, "새 앱의 번호가 맞지 않습니다") || !strings.Contains(page, "<svg xmlns") {
		t.Fatalf("a wrong code of the new app: %d", status)
	}
	_, page, _ = r.post("/me/otp", url.Values{"action": {"finish"}, "otp": {kmstest.OTP(t, r.keys.uri, r.node.Now())}})
	keep(t, "otp-done", page)
	has(t, "after it", page, "새 인증 앱을 등록했습니다", "새 OTP 등록", "코드 불일치", "재인증 · OTP 재등록")
	r.node.WaitMail(han, `OTP`)

	// The login in the other browser is over; the old app is of no use,
	// the new one is.
	r.client.Jar = other
	_, page, _ = r.get("/me")
	has(t, "the other browser", page, "로그인 시간이 끝났습니다")
	r.client.Jar = mine
	status, _, _ = r.post("/me/recovery", url.Values{"otp": {r.node.NextOTP(han)}})
	if status != http.StatusUnprocessableEntity {
		t.Errorf("an OTP of the old app: %d", status)
	}
	r.node.UseOTP(han, r.keys.uri)
	r.login(han)
	for where, text := range map[string]string{"the portal's log": r.logText(), "the audit log": r.node.Audit()} {
		if strings.Contains(text, seed) {
			t.Errorf("%s holds the new seed", where)
		}
	}

	// Five wrong codes throw the new seed away; the app in use stays.
	r.post("/me/otp", url.Values{"action": {"start"}, "otp": {r.node.NextOTP(han)}})
	for i := 0; i < account.CodeTries; i++ {
		r.post("/me/otp", url.Values{"action": {"finish"}, "otp": {wrongOTP(kmstest.OTP(t, r.keys.uri, r.node.Now()))}})
	}
	_, page, _ = r.post("/me/otp", url.Values{"action": {"finish"}, "otp": {kmstest.OTP(t, r.keys.uri, r.node.Now())}})
	has(t, "after five wrong codes", page, "새 등록을 버렸습니다")
	lacks(t, "after five wrong codes", page, "<svg xmlns")
	r.post("/me/otp", url.Values{"action": {"start"}, "otp": {r.node.NextOTP(han)}})
	if _, page, _ = r.post("/me/otp", url.Values{"action": {"cancel"}}); !strings.Contains(page, "<h1>내 보안 설정</h1>") {
		t.Error("giving up does not lead back")
	}
	if _, page, _ = r.get("/me/otp"); strings.Contains(page, "<svg xmlns") {
		t.Error("the QR code is still shown after giving up")
	}
}

func TestAnotherPassword(t *testing.T) {
	t.Parallel()
	r := newMember(t)
	r.login(han)
	other := r.client.Jar
	r.login(han)
	_, page, _ := r.get("/me/password")
	keep(t, "password", page)
	clean(t, "password", page)
	const next = "Another-Pass-77?"
	change := func(current, a, b, otp string) (int, string) {
		status, page, _ := r.post("/me/password", url.Values{"current": {current}, "password": {a}, "password2": {b}, "otp": {otp}})
		for _, typed := range []string{current, a} {
			if strings.Contains(page, typed) {
				t.Errorf("the page gives back a password")
			}
		}
		return status, page
	}
	for _, c := range []struct{ what, current, a, b, otp, want string }{
		{"two that differ", hanPassword, next, next + "x", r.node.NextOTP(han), "서로 다릅니다"},
		{"a weak one", hanPassword, "short-1", "short-1", r.node.NextOTP(han), "12자 이상이고"},
		{"the same one", hanPassword, hanPassword, hanPassword, r.node.NextOTP(han), "다르게 정해 주세요"},
		{"a wrong OTP", hanPassword, next, next, "000000", "지금 비밀번호나 OTP가 맞지 않습니다"},
		{"a wrong password", hanPassword + "x", next, next, r.node.NextOTP(han), "지금 비밀번호나 OTP가 맞지 않습니다"},
	} {
		if status, page := change(c.current, c.a, c.b, c.otp); status != http.StatusUnprocessableEntity || !strings.Contains(page, c.want) {
			t.Errorf("%s: %d", c.what, status)
		}
	}
	_, page = change(hanPassword, next, next, r.node.NextOTP(han))
	has(t, "after the change", page, "비밀번호를 바꿨습니다", "비밀번호 변경", "비밀번호 · OTP 앱")
	r.node.WaitMail(han, `비밀번호가 바뀌었습니다`)
	mine := r.client.Jar
	r.client.Jar = other
	_, page, _ = r.get("/me")
	has(t, "the other browser", page, "로그인 시간이 끝났습니다")
	r.client.Jar = mine
	if text := r.logText() + r.node.Audit(); strings.Contains(text, next) || strings.Contains(text, hanPassword) {
		t.Error("a log holds a password")
	}
}

func TestNewRecoveryCodes(t *testing.T) {
	t.Parallel()
	r := newMember(t)
	r.login(han)
	_, page, _ := r.get("/me/recovery")
	keep(t, "recovery-confirm", page)
	has(t, "the confirmation", page, "복구 코드 재발급", "모두 쓸 수 없게 됩니다")
	if status, page, _ := r.post("/me/recovery", url.Values{"otp": {"000000"}}); status != http.StatusUnprocessableEntity || recoveryRE.MatchString(page) {
		t.Fatalf("a wrong OTP: %d", status)
	}
	_, page, _ = r.post("/me/recovery", url.Values{"otp": {r.node.NextOTP(han)}})
	keep(t, "recovery-new", page)
	clean(t, "recovery-new", page)
	codes := recoveryRE.FindAllStringSubmatch(page, -1)
	if len(codes) != account.RecoveryCodes {
		t.Fatalf("%d codes are shown", len(codes))
	}
	has(t, "the new codes", page, "새 복구 코드", "확인하고 내 보안 설정으로")
	_, page, _ = r.post("/me/recovery/done", url.Values{"noted": {"yes"}})
	has(t, "after them", page, "새 복구 코드로 바꿨습니다")
	lacks(t, "after them", page, codes[0][1])

	// One of them logs in in place of the mail code, once.
	use := func() string {
		r.browser()
		r.post("/login", url.Values{"email": {han}, "password": {hanPassword}})
		r.node.WaitMail(han, loginCodeRE)
		_, page, _ := r.post("/login/code", url.Values{"action": {"finish"}, "with": {"recovery"}, "otp": {r.node.NextOTP(han)}, "recovery": {codes[0][1]}})
		return page
	}
	page = use()
	has(t, "a login with a recovery code", page, "<h1>내 보안 설정</h1>", "5개 남음", "OTP 앱 · 복구 코드")
	has(t, "the same code again", use(), "입력한 값이 맞지 않습니다")
	if text := r.logText() + r.node.Audit(); strings.Contains(text, codes[0][1]) || strings.Contains(text, strings.ReplaceAll(codes[1][1], "-", "")) {
		t.Error("a log holds a recovery code")
	}
}

func TestAskingForAnotherIP(t *testing.T) {
	t.Parallel()
	r := newMember(t)
	r.login(han)
	_, page, _ := r.get("/me/ip")
	keep(t, "ip", page)
	clean(t, "ip", page)
	has(t, "the form", page, "접속 IP 변경 신청", hanIP)
	ask := func(ip, reason, otp string) (int, string) {
		status, page, _ := r.post("/me/ip", url.Values{"ip": {ip}, "reason": {reason}, "otp": {otp}})
		return status, page
	}
	for what, c := range map[string]struct {
		ip, reason, otp string
		status          int
		want            string
	}{
		"a range":     {"10.20.2.0/24", "자리 이동", r.node.NextOTP(han), 422, "고정 IP 주소 1개"},
		"no reason":   {"10.20.2.77", "", r.node.NextOTP(han), 422, "사유를 입력해"},
		"a wrong OTP": {"10.20.2.77", "자리 이동", "000000", 422, "OTP가 맞지 않습니다"},
		"the same IP": {hanIP, "자리 이동", r.node.NextOTP(han), 409, "지금 쓰는 IP와 같거나"},
	} {
		if status, page := ask(c.ip, c.reason, c.otp); status != c.status || !strings.Contains(page, c.want) {
			t.Errorf("%s: %d", what, status)
		}
	}
	status, page := ask("10.20.2.77", "자리 이동", r.node.NextOTP(han))
	keep(t, "ip-asked", page)
	clean(t, "ip-asked", page)
	if status != 200 {
		t.Fatalf("the request: %d\n%s", status, page)
	}
	has(t, "the receipt", page, "신청이 접수됐습니다", "C-0001", "10.20.2.77", jung, "이 중 1명")
	r.node.WaitMail(han, `C-0001`)
	_, page, _ = r.get("/me")
	keep(t, "me-pending", page)
	has(t, "while it waits", page, "C-0001 · 결재를 기다리는 중", "결재 대기 · 0 / 1", hanIP+" → 10.20.2.77")
	lacks(t, "while it waits", page, `href="/me/ip"`)
	if status, _ := ask("10.20.2.78", "또", r.node.NextOTP(han)); status != http.StatusConflict {
		t.Errorf("a second request: %d", status)
	}
	if _, err := r.node.Directory.RejectChange(kmstest.Admin, "C-0001", jung, r.node.NextOTP(jung), "자리 이동 확인이 필요합니다"); err != nil {
		t.Fatal(err)
	}
	_, page, _ = r.get("/me")
	has(t, "after the rejection", page, "자리 이동 확인이 필요합니다", hanIP, `href="/me/ip"`)

	// What a user may not ask for goes nowhere: the page has no field
	// for it, and what is added by hand is not read.
	_, page, _ = r.post("/me/ip", url.Values{"ip": {"10.20.2.79"}, "reason": {"x"}, "otp": {r.node.NextOTP(han)}, "subject": {jung}, "kind": {"roles"}, "roles": {"security"}})
	has(t, "a form with more in it", page, "10.20.2.79")
	list, err := r.node.Directory.Changes()
	if err != nil || len(list) != 2 || list[0].Kind != account.ChangeIP || list[0].Subject != han {
		t.Errorf("what was filed: %+v %v", list, err)
	}
}

package console

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/keyclient"
	"github.com/noainred/thedvc_kms/internal/kmstest"
)

// The cookies a browser gets from the console.
const (
	cookieSession = "__Host-dvc-console"
	cookieLogin   = "__Host-dvc-console-login"
)

const (
	portalURL = "https://portal.corp.example:8443"

	jung, jungPC = "jung.ciso@" + kmstest.Domain, "10.20.1.11"   // auditor, approver
	park, parkPC = "park.sec@" + kmstest.Domain, "10.20.1.12"    // security administrator, approver
	kim, kimPC   = "kim.storage@" + kmstest.Domain, "10.20.1.13" // operator, approver
	han, hanPC   = "han.dr@" + kmstest.Domain, "10.20.2.31"      // the applicant
	loginCodeRE  = `로그인에 쓸 인증번호입니다[\s\S]*?인증번호 · (\d{6})`
	hanPassword  = "Han-Pass-2026!x"
	rejectReason = "담당 업무 확인이 필요합니다"
)

type rig struct {
	t       *testing.T
	node    *kmstest.Node
	console *Console
	web     *httptest.Server
	client  *http.Client

	mu    sync.Mutex
	clock time.Time
	logs  []string
	pc    string // the address of the PC the browser is on
}

func (r *rig) now() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.clock
}

func (r *rig) logf(format string, args ...any) {
	r.mu.Lock()
	r.logs = append(r.logs, fmt.Sprintf(format, args...))
	r.mu.Unlock()
}

func (r *rig) logText() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.logs, "\n")
}

// at moves the browser to another PC.
func (r *rig) at(pc string) {
	r.mu.Lock()
	r.pc = pc
	r.mu.Unlock()
}

// newRig runs a key node with the three approvers of an installation, a
// console that asks it, and a browser with a cookie jar.
func newRig(t *testing.T, more ...api.Client) *rig {
	t.Helper()
	return newRigOf(t, kmstest.Start, more...)
}

// newRigOf is newRig for a key node that start makes.
func newRigOf(t *testing.T, start func(*testing.T, ...api.Client) *kmstest.Node, more ...api.Client) *rig {
	t.Helper()
	r := &rig{t: t, clock: time.Now(), pc: jungPC}
	r.node = start(t, append(more, api.Client{Name: "gate-kr-01", Door: account.DoorConsole,
		Allow: []string{api.PermAccountsLogin, api.PermAccountsRead, api.PermAccountsSelf, api.PermAccountsDecide, api.PermAccountsManage}})...)
	r.node.Approvers()
	ask := keyclient.Config{Address: r.node.Addr}
	if r.node.Nodes != nil {
		ask.Identity = r.node.Enroll("gate-kr-01")
	} else {
		ask.CAFile = r.node.CAFile
		ask.CertFile, ask.KeyFile = r.node.ClientCert("gate-kr-01")
	}
	kc, err := keyclient.New(ask)
	if err != nil {
		t.Fatal(err)
	}
	r.console, err = New(Config{Keys: kc, PortalURL: portalURL, MailDomain: kmstest.Domain, Port: "9444",
		Location: time.UTC, Now: r.now, Logf: r.logf})
	if err != nil {
		t.Fatal(err)
	}
	h := r.console.Handler()
	// The test's browser is on this machine; the console sees it at the
	// address of the PC the test says it is on.
	r.web = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		req.RemoteAddr = r.pc + ":50000"
		r.mu.Unlock()
		h.ServeHTTP(w, req)
	}))
	r.web.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	r.web.StartTLS()
	t.Cleanup(r.web.Close)
	r.client = r.web.Client()
	r.browser()
	return r
}

// browser gives the rig a browser that has no cookies yet.
func (r *rig) browser() {
	jar, err := cookiejar.New(nil)
	if err != nil {
		r.t.Fatal(err)
	}
	r.client.Jar = jar
	r.client.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		if !strings.HasPrefix(req.URL.String(), r.web.URL) {
			return http.ErrUseLastResponse
		}
		return nil
	}
}

// page is an answer: the status, the text and the address it ended at.
type page struct {
	status int
	text   string
	path   string
}

func (r *rig) do(req *http.Request) page {
	r.t.Helper()
	res, err := r.client.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.Header.Get("Content-Security-Policy") == "" {
		r.t.Errorf("%s %s: an answer without the headers", req.Method, req.URL.Path)
	}
	return page{res.StatusCode, string(body), res.Request.URL.Path}
}

func (r *rig) get(path string) page {
	r.t.Helper()
	req, err := http.NewRequest("GET", r.web.URL+path, nil)
	if err != nil {
		r.t.Fatal(err)
	}
	return r.do(req)
}

func (r *rig) post(path string, form url.Values) page {
	r.t.Helper()
	req, err := http.NewRequest("POST", r.web.URL+path, strings.NewReader(form.Encode()))
	if err != nil {
		r.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// As a browser sends a form from the console's own page.
	req.Header.Set("Origin", r.web.URL)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	return r.do(req)
}

// login goes through both steps as a person at their own PC does.
func (r *rig) login(email, pc string) page {
	r.t.Helper()
	r.browser()
	r.at(pc)
	p := r.post("/login", url.Values{"email": {email}, "password": {r.node.Password(email)}})
	if p.status != 200 || p.path != "/login/code" {
		r.t.Fatalf("the first step of %s: %d at %s", email, p.status, p.path)
	}
	code := r.node.WaitMail(email, loginCodeRE)
	p = r.post("/login/code", url.Values{"action": {"finish"}, "otp": {r.node.NextOTP(email)}, "code": {code}})
	if p.path != "/requests" {
		r.t.Fatalf("the login of %s: %d at %s\n%s", email, p.status, p.path, p.text)
	}
	return p
}

func (r *rig) session() string {
	u, _ := url.Parse(r.web.URL)
	for _, c := range r.client.Jar.Cookies(u) {
		if c.Name == cookieSession {
			return c.Value
		}
	}
	return ""
}

func (r *rig) apply() string {
	r.t.Helper()
	return r.node.Apply(account.Application{Name: "한사용", Email: han, Dept: "스토리지운영팀", Phone: "02-555-0131",
		IP: hanPC, Role: account.RoleOperator, Reason: "DR 센터 노드 운영"})
}

// keep writes a page to the directory DVC_CONSOLE_PAGES names, if it is
// set, so that the pages can be looked at next to the boards they follow.
func keep(t *testing.T, name string, p page) {
	t.Helper()
	dir := os.Getenv("DVC_CONSOLE_PAGES")
	if dir == "" {
		return
	}
	if err := os.WriteFile(filepath.Join(dir, name+".html"), []byte(p.text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func has(t *testing.T, what string, p page, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(p.text, w) {
			t.Errorf("%s: the page lacks %q", what, w)
		}
	}
}

func lacks(t *testing.T, what string, p page, nots ...string) {
	t.Helper()
	for _, n := range nots {
		if strings.Contains(p.text, n) {
			t.Errorf("%s: the page holds %q", what, n)
		}
	}
}

var (
	quotedRE  = regexp.MustCompile(`"[^"]*"`)
	inlineRE  = regexp.MustCompile(`(?i)<script|<[^>]*\s(style|on[a-z]+)=|<[^>]*javascript:`)
	foreignRE = regexp.MustCompile(`(?i)(src|href|action)="(https?:)?//[^"]*`)
)

func inline(text string) string {
	return inlineRE.FindString(quotedRE.ReplaceAllString(text, `""`))
}

// clean checks what every page must hold to: no scripts, no inline
// styles, and nothing loaded from another server.
func clean(t *testing.T, what string, p page) {
	t.Helper()
	if m := inline(p.text); m != "" {
		t.Errorf("%s: the page holds %q", what, m)
	}
	for _, m := range foreignRE.FindAllString(p.text, -1) {
		if !strings.Contains(m, `href="`+portalURL) {
			t.Errorf("%s: the page points at another server: %s", what, m)
		}
	}
}

// The whole way an application goes at the console, against a real key
// node and a real mail exchange: two approvers log in from their own
// PCs and approve with an OTP each, and the account waits for its
// activation.
func TestFromLoginToApproval(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	id := r.apply()

	p := r.get("/")
	if p.path != "/login" {
		t.Fatalf("without a login the console showed %s", p.path)
	}
	keep(t, "login", p)
	clean(t, "login", p)
	has(t, "login", p, "관리 콘솔 · 9444", `href="`+portalURL+`/signup"`, `href="`+portalURL+`/activate"`, "name@"+kmstest.Domain)

	r.at(jungPC)
	p = r.post("/login", url.Values{"email": {jung}, "password": {r.node.Password(jung)}})
	keep(t, "login2", p)
	clean(t, "login2", p)
	has(t, "second step", p, "2단계 인증", "이메일 인증번호 6자리", "복구 코드로 로그인", "인증번호 다시 받기")
	first := r.node.WaitMail(jung, loginCodeRE)
	p = r.post("/login/code", url.Values{"action": {"resend"}})
	has(t, "after a resend", p, "인증번호를 다시 보냈습니다")
	code := r.node.WaitMail(jung, loginCodeRE)
	p = r.post("/login/code", url.Values{"action": {"finish"}, "otp": {r.node.NextOTP(jung)}, "code": {first}})
	if p.status != http.StatusUnprocessableEntity || !strings.Contains(p.text, "입력한 값이 맞지 않습니다") {
		t.Fatalf("the code of the first mail after a resend: %d", p.status)
	}
	p = r.get("/login/code?with=recovery")
	keep(t, "login-recovery", p)
	has(t, "recovery variant", p, "복구 코드", `name="recovery"`, "이메일 인증번호로 로그인")
	lacks(t, "recovery variant", p, `name="code"`)
	p = r.post("/login/code", url.Values{"action": {"finish"}, "otp": {r.node.NextOTP(jung)}, "code": {code}})
	if p.path != "/requests" || p.status != 200 {
		t.Fatalf("the login ended at %s with %d", p.path, p.status)
	}
	jungSession := r.session()
	if jungSession == "" {
		t.Fatal("no session cookie after the login")
	}

	// The approvals screen.
	keep(t, "requests", p)
	clean(t, "requests", p)
	has(t, "requests", p, "계정 · 권한 결재", `<a class="who" href="`+portalURL+`/me" title="포털의 내 보안 설정">jung.ciso</a>`, "로그아웃", `href="/requests?id=`+id+`#detail"`,
		`href="/requests/`+id+`/approve"`, `href="/requests/`+id+`/reject"`, "han.dr", "운영자", "스토리지운영팀", hanPC, "0 / 2",
		"신청 상세 · "+id, "DR 센터 노드 운영", "02-555-0131", "관리 대역 설정 없음", "아직 없음", "사유를 적고 거부",
		"지금 결재 권한 보유자는 3명입니다", "처리한 신청이 없습니다")
	// Every menu of the board is there; only the built one is a link.
	for _, m := range menu {
		has(t, "menu", p, m.Label)
	}
	for _, a := range areas {
		has(t, "areas", p, a.Label)
	}
	if n := strings.Count(p.text, `aria-disabled="true"`); n != 8 {
		t.Errorf("%d menus are shown as not built, not 8", n)
	}
	has(t, "requests", p, "그 밖의 계정 · 권한 결재", "대기 중인 요청이 없습니다", `<div class="l">메일 발송 실패</div><div class="n">0</div><div class="s">없음</div>`)
	lacks(t, "requests", p, "메일 재발송", "인사 정보")

	// Approving: a page that says what is approved, and takes the OTP.
	p = r.get("/requests/" + id + "/approve")
	keep(t, "approve", p)
	clean(t, "approve", p)
	has(t, "confirmation", p, "승인 확인", id, "한사용 · 스토리지운영팀", han, hanPC, "0 / 2", "jung.ciso", `name="otp"`)
	lacks(t, "confirmation", p, "거부 사유")
	otp := r.node.NextOTP(jung)
	p = r.post("/requests/"+id+"/approve", url.Values{"confirm": {"1"}, "otp": {wrongOTP(otp)}})
	if p.status != http.StatusUnprocessableEntity || !strings.Contains(p.text, "OTP가 맞지 않습니다") {
		t.Fatalf("an approval with a wrong OTP: %d", p.status)
	}
	p = r.post("/requests/"+id+"/approve", url.Values{"confirm": {"1"}, "otp": {otp}})
	if p.path != "/requests" {
		t.Fatalf("after the approval: %s %d", p.path, p.status)
	}
	keep(t, "requests-one", p)
	has(t, "after one approval", p, id+" 신청을 승인했습니다", "1 / 2 · jung.ciso", "내가 승인함", `class="chip g">jung.ciso · `)
	lacks(t, "after one approval", p, `href="/requests/`+id+`/approve"`, "사유를 적고 거부")
	if p = r.get("/requests"); strings.Contains(p.text, "신청을 승인했습니다") {
		t.Error("the line about the approval is shown twice")
	}
	// The same approver cannot give the second approval, with whatever
	// request: the key node refuses.
	p = r.post("/requests/"+id+"/approve", url.Values{"confirm": {"1"}, "otp": {r.node.NextOTP(jung)}})
	has(t, "a second approval by the same approver", p, "이 계정으로 결재할 수 없습니다")
	has(t, "still one approval", p, "1 / 2 · jung.ciso")

	p = r.post("/logout", nil)
	if p.path != "/login" || !strings.Contains(p.text, "로그아웃했습니다") {
		t.Fatalf("the logout ended at %s", p.path)
	}
	if p = r.get("/requests"); p.path != "/login" {
		t.Fatal("the console is open after the logout")
	}

	// The second approver, from another PC.
	p = r.login(park, parkPC)
	has(t, "park's list", p, `<a class="who" href="`+portalURL+`/me" title="포털의 내 보안 설정">park.sec</a>`, `class="abtn fill" href="/requests/`+id+`/approve"`)
	p = r.post("/requests/"+id+"/approve", url.Values{"confirm": {"1"}, "otp": {r.node.NextOTP(park)}})
	keep(t, "requests-done", p)
	has(t, "after the second approval", p, id+" 신청을 승인했습니다", "대기 중인 신청이 없습니다", "jung.ciso · park.sec", "활성화 코드 재발송",
		`<div class="l">활성화 대기</div><div class="n">1</div>`)
	lacks(t, "after the second approval", p, "신청 상세 · ")
	activation := r.node.WaitMail(han, kmstest.ActivationCodeRE)

	// A security administrator sends the activation code again; the
	// first one is then worth nothing.
	p = r.post("/requests/"+id+"/resend", nil)
	has(t, "after the resend", p, "han.dr 계정으로 새 활성화 코드를 보냈습니다")
	if again := r.node.WaitMail(han, kmstest.ActivationCodeRE); again == activation {
		t.Error("the same activation code was mailed again")
	}
	if _, err := r.node.Directory.ActivationStart(kmstest.Admin, activation); err == nil {
		t.Error("the first activation code is good after a new one was sent")
	}

	// Who did what is in the audit log under the person's own name, and
	// nothing secret was written down here or at the key node.
	has(t, "the audit log", page{text: r.node.Audit()}, `"actor":"gate-kr-01"`, `"action":"account.request.approve"`, `"by":"`+jung+`"`, `"by":"`+park+`"`,
		`"action":"account.logout"`)
	secrets := map[string]string{"password": r.node.Password(jung), "mail code": code, "OTP": otp, "session": jungSession, "session of park": r.session(),
		"activation code": activation}
	for where, text := range map[string]string{"the console's log": r.logText(), "the audit log": r.node.Audit()} {
		for what, s := range secrets {
			if strings.Contains(text, s) {
				t.Errorf("%s holds the %s", where, what)
			}
		}
	}
	has(t, "the console's log", page{text: r.logText()}, "POST /login 303", "GET /requests 200", jungPC, parkPC)
}

func wrongOTP(right string) string {
	if right == "000000" {
		return "000001"
	}
	return "000000"
}

func TestRejection(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	id := r.apply()
	r.login(kim, kimPC)

	// From the detail panel: the reason is written first, the
	// confirmation page shows it and asks for the OTP.
	p := r.post("/requests/"+id+"/reject", url.Values{"reason": {rejectReason}})
	keep(t, "reject", p)
	clean(t, "reject", p)
	has(t, "confirmation", p, "거부 확인", id, han, rejectReason, `name="otp"`, `class="btn danger"`)
	if strings.Contains(r.node.Audit(), `"action":"account.request.reject"`) {
		t.Fatal("the application was rejected without an OTP")
	}
	p = r.post("/requests/"+id+"/reject", url.Values{"confirm": {"1"}, "otp": {r.node.NextOTP(kim)}, "reason": {"  "}})
	if p.status != http.StatusUnprocessableEntity || !strings.Contains(p.text, "거부 사유를 적어 주세요") {
		t.Fatalf("a rejection without a reason: %d", p.status)
	}
	p = r.post("/requests/"+id+"/reject", url.Values{"confirm": {"1"}, "otp": {"12"}, "reason": {rejectReason}})
	if p.status != http.StatusUnprocessableEntity || !strings.Contains(p.text, rejectReason) {
		t.Fatalf("a rejection with half an OTP: %d", p.status)
	}
	// What a person types is shown as text.
	p = r.post("/requests/"+id+"/reject", url.Values{"reason": {`"><script>alert(1)</script>`}})
	clean(t, "a reason with markup", p)
	lacks(t, "a reason with markup", p, "<script>alert")

	p = r.post("/requests/"+id+"/reject", url.Values{"confirm": {"1"}, "otp": {r.node.NextOTP(kim)}, "reason": {rejectReason}})
	keep(t, "requests-rejected", p)
	has(t, "after the rejection", p, id+" 신청을 거부했습니다", "대기 중인 신청이 없습니다", `class="chip r">거부`, "kim.storage")
	lacks(t, "after the rejection", p, "활성화 코드 재발송")
	if got := r.node.WaitMail(han, `사유: (.*)`); strings.TrimSpace(got) != rejectReason {
		t.Errorf("the applicant was told %q", got)
	}
	// Decided is decided.
	p = r.get("/requests/" + id + "/approve")
	has(t, "an approval after the rejection", p, id+" 신청은 이미 처리됐습니다")
	p = r.post("/requests/"+id+"/approve", url.Values{"confirm": {"1"}, "otp": {r.node.NextOTP(kim)}})
	has(t, "an approval after the rejection", p, id+" 신청은 이미 처리됐습니다")
	p = r.get("/requests/R-9999/approve")
	has(t, "an application that is not there", p, "그 신청을 찾을 수 없습니다")
	if p = r.get("/requests/" + id + "/delete"); p.status != http.StatusNotFound {
		t.Errorf("an act that is not there: %d", p.status)
	}
}

func TestWhoMayDoWhat(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	// An auditor without the approval right, and a device user.
	audit := "yoon.audit@" + kmstest.Domain
	for _, app := range []account.Application{
		{Name: "윤감사", Email: audit, Dept: "정보보호팀", Phone: "02-555-0121", IP: "10.20.1.21", Role: account.RoleAuditor, Reason: "정기 감사"},
		{Name: "한사용", Email: han, Dept: "스토리지운영팀", Phone: "02-555-0131", IP: hanPC, Role: account.RoleUser, Reason: "장비 점검"},
		{Name: "오운영", Email: "oh.san@" + kmstest.Domain, Dept: "스토리지운영팀", Phone: "02-555-0141", IP: "10.20.1.22", Role: account.RoleOperator, Reason: "SAN 운영"},
	} {
		id := r.node.Apply(app)
		r.node.Approve(id, jung)
		r.node.Approve(id, park)
		r.node.Activate(app.Email, hanPassword)
	}
	id := r.node.Apply(account.Application{Name: "남운영", Email: "nam.ops@" + kmstest.Domain, Dept: "운영팀", Phone: "02-555-0151",
		IP: "10.20.1.23", Role: account.RoleOperator, Reason: "야간 운영"})

	// The auditor sees the applications and decides none.
	p := r.login(audit, "10.20.1.21")
	keep(t, "requests-auditor", p)
	has(t, "the auditor's list", p, id, "nam.ops", "신청 상세")
	lacks(t, "the auditor's list", p, `/approve"`, `/reject"`, "사유를 적고 거부", "활성화 코드 재발송")
	p = r.get("/requests/" + id + "/approve")
	has(t, "the auditor at the confirmation page", p, "결재 권한이 있는 사람만")
	p = r.post("/requests/"+id+"/approve", url.Values{"confirm": {"1"}, "otp": {r.node.NextOTP(audit)}})
	has(t, "an approval by the auditor", p, "결재 권한이 있는 사람만", "0 / 2")
	p = r.post("/requests/"+id+"/resend", nil)
	has(t, "a resend by the auditor", p, "보안 관리자만 다시 보낼 수 있습니다")

	// An operator has a role for the console and none for this screen.
	p = r.login("oh.san@"+kmstest.Domain, "10.20.1.22")
	if p.status != http.StatusForbidden {
		t.Errorf("the operator got the approvals screen with %d", p.status)
	}
	keep(t, "requests-operator", p)
	has(t, "the operator's page", p, "결재 권한이 있는 사람, 보안 관리자, 감사자만", `<a class="who" href="`+portalURL+`/me" title="포털의 내 보안 설정">oh.san</a>`)
	lacks(t, "the operator's page", p, "nam.ops", id)
	for _, act := range []string{"approve", "reject", "resend"} {
		if p = r.get("/requests/" + id + "/" + act); act != "resend" && (p.status != http.StatusForbidden || strings.Contains(p.text, "nam.ops")) {
			t.Errorf("the operator got the %s page: %d", act, p.status)
		}
		p = r.post("/requests/"+id+"/"+act, url.Values{"confirm": {"1"}, "otp": {r.node.NextOTP("oh.san@" + kmstest.Domain)}, "reason": {rejectReason}})
		if p.status != http.StatusForbidden || strings.Contains(p.text, "nam.ops") {
			t.Errorf("the operator's %s: %d", act, p.status)
		}
	}
	has(t, "the application after the operator", page{text: fmt.Sprint(r.node.Directory.Requests())}, "pending")

	// A device user does not get in: right password, right OTP, right
	// code, own PC. The page says no more than for a wrong code.
	r.browser()
	r.at(hanPC)
	r.post("/login", url.Values{"email": {han}, "password": {hanPassword}})
	p = r.post("/login/code", url.Values{"action": {"finish"}, "otp": {r.node.NextOTP(han)}, "code": {"123456"}})
	if p.status != http.StatusUnprocessableEntity || !strings.Contains(p.text, "입력한 값이 맞지 않습니다") || r.session() != "" {
		t.Fatalf("a device user at the console: %d", p.status)
	}
	has(t, "the audit log", page{text: r.node.Audit()}, `"reason":"no role for the console"`)

	// An approver from a PC that is not theirs does not get in either.
	r.browser()
	r.at(parkPC)
	r.post("/login", url.Values{"email": {jung}, "password": {r.node.Password(jung)}})
	p = r.post("/login/code", url.Values{"action": {"finish"}, "otp": {r.node.NextOTP(jung)}, "code": {"123456"}})
	if p.status != http.StatusUnprocessableEntity || r.session() != "" {
		t.Fatalf("a login from another PC: %d", p.status)
	}
}

func TestSessions(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	id := r.apply()

	// Without a session, and with one that was made up.
	for _, path := range []string{"/requests", "/requests/" + id + "/approve"} {
		if p := r.get(path); p.path != "/login" {
			t.Errorf("%s without a login: %s", path, p.path)
		}
	}
	u, _ := url.Parse(r.web.URL)
	r.client.Jar.SetCookies(u, []*http.Cookie{{Name: cookieSession, Value: "dGhpcyBpcyBub3QgYSBzZXNzaW9uIHRva2VuIGF0IGFsbCE", Path: "/", Secure: true}})
	p := r.get("/requests")
	if p.path != "/login" || !strings.Contains(p.text, "다시 로그인해 주세요") || r.session() != "" {
		t.Errorf("a made-up session: %s", p.path)
	}
	p = r.post("/requests/"+id+"/approve", url.Values{"confirm": {"1"}, "otp": {"123456"}})
	if p.path != "/login" {
		t.Errorf("an approval without a login: %s", p.path)
	}

	// A session taken to another PC ends there, for both.
	r.login(jung, jungPC)
	stolen := r.session()
	r.at(parkPC)
	if p = r.get("/requests"); p.path != "/login" {
		t.Fatalf("a session from another PC: %s", p.path)
	}
	r.at(jungPC)
	r.client.Jar.SetCookies(u, []*http.Cookie{{Name: cookieSession, Value: stolen, Path: "/", Secure: true}})
	if p = r.get("/requests"); p.path != "/login" {
		t.Error("the session is good after it was used from another PC")
	}

	// Unused for a quarter of an hour.
	r.login(jung, jungPC)
	r.node.Advance(account.SessionIdle - time.Minute)
	if p = r.get("/requests"); p.path != "/requests" {
		t.Fatal("the session ended early")
	}
	r.node.Advance(account.SessionIdle + time.Second)
	if p = r.get("/requests"); p.path != "/login" || !strings.Contains(p.text, "로그인 시간이 끝났습니다") {
		t.Error("the session did not end unused")
	}

	// A locked account is out at once.
	r.login(kim, kimPC)
	if err := r.node.Directory.Lock(kmstest.Admin, park, kim, "퇴사"); err != nil {
		t.Fatal(err)
	}
	if p = r.get("/requests"); p.path != "/login" {
		t.Error("a locked account is still in")
	}

	// A logout ends the session at the key node, not only in the browser.
	r.login(park, parkPC)
	old := r.session()
	r.post("/logout", nil)
	r.client.Jar.SetCookies(u, []*http.Cookie{{Name: cookieSession, Value: old, Path: "/", Secure: true}})
	if p = r.get("/requests"); p.path != "/login" {
		t.Error("the session is good after the logout")
	}

	// The second step without the first, and a form from another site.
	r.browser()
	if p = r.get("/login/code"); p.path != "/login" {
		t.Errorf("the second step without the first: %s", p.path)
	}
	p = r.post("/login/code", url.Values{"action": {"finish"}, "otp": {"123456"}, "code": {"123456"}})
	if p.path != "/login" || !strings.Contains(p.text, "처음부터 다시") {
		t.Errorf("codes without the first step: %s", p.path)
	}
	r.login(park, parkPC)
	req, _ := http.NewRequest("POST", r.web.URL+"/requests/"+id+"/approve", strings.NewReader(url.Values{"confirm": {"1"}, "otp": {r.node.NextOTP(park)}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	if p = r.do(req); p.status != http.StatusForbidden {
		t.Errorf("a form from another site: %d", p.status)
	}
	req, _ = http.NewRequest("POST", r.web.URL+"/logout", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	if p = r.do(req); p.status != http.StatusForbidden || r.session() == "" {
		t.Errorf("a logout from another site: %d", p.status)
	}
	if strings.Contains(r.node.Audit(), `"action":"account.request.approve"`) {
		t.Error("something was approved in a test that approves nothing")
	}

	// The session cookie is kept from scripts and other sites.
	r.browser()
	r.at(jungPC)
	r.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	// jung's last session ended unused; a login makes a new one.
	r.post("/login", url.Values{"email": {jung}, "password": {r.node.Password(jung)}})
	code := r.node.WaitMail(jung, loginCodeRE)
	form := url.Values{"action": {"finish"}, "otp": {r.node.NextOTP(jung)}, "code": {code}}
	req, _ = http.NewRequest("POST", r.web.URL+"/login/code", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	res, err := r.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	found := false
	for _, c := range res.Cookies() {
		if c.Name == cookieSession {
			found = true
			if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
				t.Errorf("the session cookie: %+v", c)
			}
		}
	}
	if !found || res.StatusCode != http.StatusSeeOther {
		t.Errorf("the login gave no session cookie: %d", res.StatusCode)
	}
}

// down is a key node that does not answer.
type down struct{ Keys }

func (down) LoginStart(context.Context, string, string, string) (string, error) {
	return "", keyclient.ErrUnreachable
}
func (down) Session(context.Context, keyclient.Person) (keyclient.Identity, error) {
	return keyclient.Identity{}, keyclient.ErrUnreachable
}

func TestWhenTheKeyNodeDoesNotServe(t *testing.T) {
	t.Parallel()
	c, err := New(Config{Keys: down{}, PortalURL: portalURL, MailDomain: kmstest.Domain, Port: "9444", Logf: func(string, ...any) {}})
	if err != nil {
		t.Fatal(err)
	}
	h := c.Handler()
	for _, req := range []*http.Request{
		httptest.NewRequest("POST", "https://gate.corp.example:9444/login", strings.NewReader("email=a%40corp.example&password=x")),
		httptest.NewRequest("GET", "https://gate.corp.example:9444/requests", nil),
	} {
		req.RemoteAddr = jungPC + ":50000"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.AddCookie(&http.Cookie{Name: cookieSession, Value: strings.Repeat("A", 43)})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "지금은 처리할 수 없습니다") {
			t.Errorf("%s %s with the key node down: %d", req.Method, req.URL.Path, w.Code)
		}
		// Nobody is logged out because the key node was away.
		if strings.Contains(w.Header().Get("Set-Cookie"), cookieSession) {
			t.Errorf("%s %s: the session cookie was touched", req.Method, req.URL.Path)
		}
	}
	// The key node is not asked about what cannot be a session.
	for _, junk := range []string{"x", strings.Repeat("A", 42), strings.Repeat("A", 200), "-- drop"} {
		req := httptest.NewRequest("GET", "https://gate.corp.example:9444/requests", nil)
		req.RemoteAddr = jungPC + ":50000"
		req.AddCookie(&http.Cookie{Name: cookieSession, Value: junk})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
			t.Errorf("the cookie %q: %d", junk, w.Code)
		}
	}
}

func TestConfigIsChecked(t *testing.T) {
	t.Parallel()
	good := Config{Keys: down{}, PortalURL: portalURL, MailDomain: kmstest.Domain, Port: "9444"}
	if _, err := New(good); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Config){
		"no key node":           func(c *Config) { c.Keys = nil },
		"a portal without TLS":  func(c *Config) { c.PortalURL = "http://portal.corp.example:8443" },
		"a portal with a path":  func(c *Config) { c.PortalURL = portalURL + "/signup" },
		"a portal with a login": func(c *Config) { c.PortalURL = "https://a:b@portal.corp.example" },
		"a script for a portal": func(c *Config) { c.PortalURL = "javascript:alert(1)" },
		"no mail domain":        func(c *Config) { c.MailDomain = " " },
		"no port":               func(c *Config) { c.Port = "" },
	} {
		cfg := good
		change(&cfg)
		if _, err := New(cfg); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestKeyShareColumn(t *testing.T) {
	for want, a := range map[string]keyclient.Account{
		"기록 없음":  {KeyShare: -1, State: "active"},
		"없음":     {KeyShare: 0, State: "locked"},
		"보유":     {KeyShare: 3, State: "active"},
		"재분배 필요": {KeyShare: 3, State: "locked"},
	} {
		if got := keyShare(a); got != want {
			t.Errorf("%+v: %q, want %q", a, got, want)
		}
	}
}

package portal

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/keyclient"
	"github.com/noainred/thedvc_kms/internal/kmstest"
)

const (
	loginURL = "https://gate.corp.example:9443/"
	contact  = "보안팀(내선 1234)"
)

// spy passes everything on to the key node and notes what a test cannot
// see from the outside: how often the key node was asked, and the OTP
// address, which a person would read off the QR code with a phone.
type spy struct {
	Keys
	mu    sync.Mutex
	asked int
	uri   string
}

func (s *spy) note() {
	s.mu.Lock()
	s.asked++
	s.mu.Unlock()
}

func (s *spy) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.asked
}

func (s *spy) Signup(ctx context.Context, app keyclient.Application) (string, error) {
	s.note()
	return s.Keys.Signup(ctx, app)
}

func (s *spy) ActivationStart(ctx context.Context, code string) (keyclient.Activation, error) {
	s.note()
	act, err := s.Keys.ActivationStart(ctx, code)
	s.mu.Lock()
	s.uri = act.OTPURI
	s.mu.Unlock()
	return act, err
}

type rig struct {
	t      *testing.T
	node   *kmstest.Node
	keys   *spy
	portal *Portal
	web    *httptest.Server
	client *http.Client

	mu    sync.Mutex
	clock time.Time
	logs  []string
}

func (r *rig) now() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.clock
}

func (r *rig) advance(d time.Duration) {
	r.mu.Lock()
	r.clock = r.clock.Add(d)
	r.mu.Unlock()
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

// newRig runs a key node, a portal that asks it under the name of the
// given caller, and a browser with a cookie jar.
func newRig(t *testing.T, caller string) *rig {
	t.Helper()
	r := &rig{t: t, clock: time.Now()}
	r.node = kmstest.Start(t,
		api.Client{Name: "portal-kr-01", Allow: []string{api.PermAccountsApply}},
		api.Client{Name: "gate-kr-01", Allow: []string{api.PermAccountsLogin}, Door: "console"})
	cert, key := r.node.ClientCert(caller)
	kc, err := keyclient.New(keyclient.Config{Address: r.node.Addr, CAFile: r.node.CAFile, CertFile: cert, KeyFile: key})
	if err != nil {
		t.Fatal(err)
	}
	r.keys = &spy{Keys: kc}
	r.portal, err = New(Config{Keys: r.keys, LoginURL: loginURL, Contact: contact, MailDomain: kmstest.Domain, Port: "8443",
		Location: time.UTC, Now: r.now, Logf: r.logf})
	if err != nil {
		t.Fatal(err)
	}
	r.web = httptest.NewUnstartedServer(r.portal.Handler())
	r.web.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	r.web.StartTLS()
	t.Cleanup(r.web.Close)
	r.client = r.web.Client()
	r.browser()
	return r
}

// browser gives the rig a browser that has no cookies yet. It follows
// the portal's own redirects and stops at one that leaves the portal.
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

func (r *rig) get(path string) (int, string, http.Header) {
	r.t.Helper()
	res, err := r.client.Get(r.web.URL + path)
	if err != nil {
		r.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body), res.Header
}

func (r *rig) post(path string, form url.Values) (int, string, http.Header) {
	r.t.Helper()
	req, err := http.NewRequest("POST", r.web.URL+path, strings.NewReader(form.Encode()))
	if err != nil {
		r.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// As a browser sends a form from the portal's own page.
	req.Header.Set("Origin", r.web.URL)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	res, err := r.client.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body), res.Header
}

// keep writes a page to the directory DVC_PORTAL_PAGES names, if it is
// set, so that the pages can be looked at next to the boards they follow:
//
//	DVC_PORTAL_PAGES=/tmp/pages go test -run FromApplication ./internal/portal
//
// The pages of a test run hold test accounts only.
func keep(t *testing.T, name, page string) {
	t.Helper()
	dir := os.Getenv("DVC_PORTAL_PAGES")
	if dir == "" {
		return
	}
	if err := os.WriteFile(filepath.Join(dir, name+".html"), []byte(page), 0o600); err != nil {
		t.Fatal(err)
	}
}

func has(t *testing.T, what, page string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(page, w) {
			t.Errorf("%s: the page lacks %q", what, w)
		}
	}
}

func lacks(t *testing.T, what, page string, nots ...string) {
	t.Helper()
	for _, n := range nots {
		if strings.Contains(page, n) {
			t.Errorf("%s: the page holds %q", what, n)
		}
	}
}

var (
	quotedRE  = regexp.MustCompile(`"[^"]*"`)
	inlineRE  = regexp.MustCompile(`(?i)<script|<[^>]*\s(style|on[a-z]+)=|<[^>]*javascript:`)
	foreignRE = regexp.MustCompile(`(?i)(src|href|action)="(https?:)?//[^"]*`)
)

// inline finds a script, an inline style or an event handler in the
// markup of a page. What a person typed comes back only as text or
// inside a quoted value, with its own quotes and brackets escaped, so
// the values are left out before looking.
func inline(page string) string {
	return inlineRE.FindString(quotedRE.ReplaceAllString(page, `""`))
}

// clean checks what every page must hold to: no scripts, no inline
// styles, and nothing loaded from another server.
func clean(t *testing.T, what, page string) {
	t.Helper()
	if m := inline(page); m != "" {
		t.Errorf("%s: the page holds %q", what, m)
	}
	for _, m := range foreignRE.FindAllString(page, -1) {
		if !strings.Contains(m, `href="https://gate.corp.example`) {
			t.Errorf("%s: the page points at another server: %s", what, m)
		}
	}
}

func application(email string) url.Values {
	return url.Values{"name": {"한사용"}, "email": {email}, "dept": {"스토리지운영팀"}, "phone": {"02-555-0131"},
		"ip": {"10.20.2.31"}, "role": {"user"}, "reason": {"스토리지 장비 점검"}}
}

// The whole way a person goes, against a real key node and a real mail
// exchange: apply, prove the address, get approved, activate, and get
// the recovery codes.
func TestFromApplicationToRecoveryCodes(t *testing.T) {
	r := newRig(t, "portal-kr-01")
	approvers := r.node.Approvers()
	const email = "han.user@" + kmstest.Domain
	const password = "Portal-Pass-2026!"

	status, page, head := r.get("/")
	if status != 200 {
		t.Fatalf("the first page: %d", status)
	}
	has(t, "signup", page, "<h1>계정 신청</h1>", `name="email"`, `placeholder="name@corp.example"`, "포털 · 8443", `href="`+loginURL+`"`, "인증번호 받기")
	clean(t, "signup", page)
	keep(t, "signup", page)
	for k, want := range map[string]string{
		"Content-Security-Policy":   "default-src 'none'; style-src 'self'; font-src 'self'; form-action 'self' https://gate.corp.example:9443; frame-ancestors 'none'; base-uri 'none'",
		"Strict-Transport-Security": "max-age=31536000",
		"X-Content-Type-Options":    "nosniff",
		"X-Frame-Options":           "DENY",
		"Referrer-Policy":           "no-referrer",
		"Cache-Control":             "no-store",
	} {
		if got := head.Get(k); got != want {
			t.Errorf("%s: %q", k, got)
		}
	}

	// The application. A mistake comes back with what was typed.
	bad := application("han.user@elsewhere.example")
	bad.Set("name", `<b>한사용</b>`)
	status, page, _ = r.post("/signup", bad)
	if status != http.StatusUnprocessableEntity {
		t.Fatalf("an address of another company: %d", status)
	}
	has(t, "signup refused", page, "회사 메일 주소만 받습니다.", `role="alert"`, `value="han.user@elsewhere.example"`, `aria-invalid="true"`, "&lt;b&gt;한사용&lt;/b&gt;")
	lacks(t, "signup refused", page, "<b>한사용")
	keep(t, "signup-refused", page)
	for field, want := range map[string]string{"ip": "고정 IP 주소 1개", "phone": "전화번호를 숫자로", "reason": "신청 사유를 입력", "role": "신청 역할을 골라"} {
		f := application(email)
		f.Set(field, map[string]string{"ip": "10.20.2.0/24", "phone": "전화", "reason": " ", "role": "root"}[field])
		if status, page, _ = r.post("/signup", f); status != http.StatusUnprocessableEntity || !strings.Contains(page, want) {
			t.Errorf("a bad %s: %d, lacking %q", field, status, want)
		}
	}
	status, page, _ = r.post("/signup", application(email))
	if status != 200 {
		t.Fatalf("the application: %d", status)
	}
	has(t, "code", page, "<h1>이메일 인증</h1>", "신청 접수", "인증번호 다시 받기")
	clean(t, "code", page)
	keep(t, "code", page)
	mailCode := r.node.WaitMail(email, `인증번호 · (\d{6})`)

	status, page, _ = r.post("/signup/code", url.Values{"action": {"verify"}, "code": {"000000"}})
	if mailCode == "000000" {
		t.Skip("the mail code happens to be the wrong code of this test")
	}
	if status != http.StatusUnprocessableEntity || !strings.Contains(page, "인증번호가 맞지 않거나") {
		t.Fatalf("a wrong mail code: %d", status)
	}
	status, page, _ = r.post("/signup/code", url.Values{"action": {"resend"}})
	if status != 200 || !strings.Contains(page, "인증번호를 다시 보냈습니다") {
		t.Fatalf("asking for the code again: %d", status)
	}
	mailCode = r.node.WaitMail(email, `인증번호 · (\d{6})`)
	status, page, _ = r.post("/signup/code", url.Values{"action": {"verify"}, "code": {mailCode}})
	if status != 200 {
		t.Fatalf("the mail code: %d\n%s", status, page)
	}
	has(t, "receipt", page, "신청이 접수됐습니다", "R-0001", "10.20.2.31", "승인 대기 · 0 / 2", "이 중 2명이 승인해야 합니다",
		"정감사 · 감사자", "박보안 · 보안 관리자 · 키 관리자", "김운영 · 장비 사용자 · 운영자", "park.sec@corp.example · 02-555-0102", "7일 뒤 (", contact)
	clean(t, "receipt", page)
	keep(t, "receipt", page)
	// The receipt ends the flow: the code page is gone.
	if _, page, _ = r.get("/signup/code"); !strings.Contains(page, "<h1>계정 신청</h1>") {
		t.Error("the code page is still there after the receipt")
	}

	r.node.Approve("R-0001", approvers[0])
	r.node.Approve("R-0001", approvers[1])
	code := r.node.WaitMail(email, kmstest.ActivationCodeRE)

	// Activation, on one page that opens in order.
	if status, page, _ = r.get("/activate"); status != 200 {
		t.Fatalf("the activation page: %d", status)
	}
	has(t, "activate, closed", page, "<h1>계정 활성화</h1>", "코드 확인", "<fieldset", "disabled", "코드를 확인하면")
	lacks(t, "activate, closed", page, "<svg xmlns", `name="password"`, `name="otp"`)
	clean(t, "activate, closed", page)
	keep(t, "activate-closed", page)
	if status, page, _ = r.post("/activate", url.Values{"action": {"finish"}, "password": {password}, "password2": {password}, "otp": {"123456"}}); status != http.StatusUnprocessableEntity || !strings.Contains(page, "코드 확인부터") {
		t.Fatalf("the last step before the code was confirmed: %d", status)
	}
	wrong := "AAAAA" + code[5:]
	if status, page, _ = r.post("/activate", url.Values{"action": {"check"}, "code": {wrong}}); status != http.StatusUnprocessableEntity || !strings.Contains(page, "코드가 맞지 않거나") {
		t.Fatalf("a wrong activation code: %d", status)
	}
	lacks(t, "activate, wrong code", page, "<svg xmlns", wrong)
	status, page, _ = r.post("/activate", url.Values{"action": {"check"}, "code": {strings.ToLower(code)}})
	if status != 200 {
		t.Fatalf("the activation code: %d", status)
	}
	uri := r.keys.uri
	svg, err := qrSVG(uri)
	if err != nil {
		t.Fatal(err)
	}
	has(t, "activate, open", page, string(svg), `name="password"`, `name="otp"`, "확인됨", code[:5]+"-•••••", "활성화하기")
	lacks(t, "activate, open", page, code, strings.ToLower(code), uri, "secret=")
	clean(t, "activate, open", page)
	keep(t, "activate-open", page)
	seed := regexp.MustCompile(`secret=([A-Z2-7]+)`).FindStringSubmatch(uri)[1]

	// Mistakes at the last step leave the same QR code in place.
	finish := func(pw, pw2, otp string) (int, string) {
		s, p, _ := r.post("/activate", url.Values{"action": {"finish"}, "password": {pw}, "password2": {pw2}, "otp": {otp}})
		return s, p
	}
	otp := func() string { return kmstest.OTP(t, uri, r.node.Now()) }
	for what, try := range map[string][3]string{
		"새 비밀번호와 확인이 같지 않습니다": {password, password + "x", otp()},
		"비밀번호는 12자 이상":        {"short-1!", "short-1!", otp()},
		"OTP 6자리가 맞지 않습니다":    {password, password, wrongOTP(otp())},
	} {
		status, page := finish(try[0], try[1], try[2])
		if status != http.StatusUnprocessableEntity || !strings.Contains(page, what) || !strings.Contains(page, string(svg)) {
			t.Errorf("%s: %d, same QR code: %v", what, status, strings.Contains(page, string(svg)))
		}
		lacks(t, what, page, try[0], password)
	}
	status, page = finish(password, password, otp())
	if status != 200 {
		t.Fatalf("the activation: %d\n%s", status, page)
	}
	has(t, "recovery codes", page, "계정이 활성화됐습니다", "복구 코드 6개", "복구 코드를 적어 두었습니다", `action="/activate/done"`, "required")
	clean(t, "recovery codes", page)
	keep(t, "recovery", page)
	codes := regexp.MustCompile(`<span class="mono">([A-Z0-9]{5}-[A-Z0-9]{5})</span>`).FindAllStringSubmatch(page, -1)
	if len(codes) != 6 {
		t.Fatalf("%d recovery codes on the page", len(codes))
	}

	// They are shown once: the page is gone, and the flow with it.
	if _, page, _ = r.get("/activate"); strings.Contains(page, "<svg xmlns") || strings.Contains(page, codes[0][1]) {
		t.Error("the activation page is still open after the activation")
	}
	if status, _ := finish(password, password, otp()); status != http.StatusUnprocessableEntity {
		t.Errorf("the last step a second time: %d", status)
	}
	status, _, head = r.post("/activate/done", url.Values{"noted": {"yes"}})
	if status != http.StatusSeeOther || head.Get("Location") != loginURL {
		t.Errorf("leaving the recovery codes: %d to %q", status, head.Get("Location"))
	}

	// The account is the one the key node now knows, with the password
	// set through the portal: a login starts with it and with no other.
	accts, err := r.node.Directory.Accounts()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range accts {
		if a.Email == email {
			found = a.State == "activated"
		}
	}
	if !found {
		t.Errorf("the key node does not hold %s as activated: %+v", email, accts)
	}
	// A login start answers the same either way; what tells them apart
	// is the record, and the mail code that goes out only for the right
	// password.
	if _, err := r.node.Directory.LoginStart(kmstest.Admin, "console", email, "Not-The-Pass-2026!", "10.20.2.31"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.node.Audit(), `"reason":"wrong password"`) {
		t.Error("another password was not refused")
	}
	if _, err := r.node.Directory.LoginStart(kmstest.Admin, "console", email, password, "10.20.2.31"); err != nil {
		t.Fatal(err)
	}
	r.node.WaitMail(email, `로그인 인증번호`)

	// Nothing secret was written down, here or at the key node.
	secrets := map[string]string{"password": password, "mail code": mailCode, "activation code": code, "activation code, secret part": code[6:],
		"OTP seed": seed, "recovery code": codes[0][1], "recovery code, without the dash": strings.ReplaceAll(codes[0][1], "-", "")}
	for where, text := range map[string]string{"the portal's log": r.logText(), "the audit log": r.node.Audit()} {
		for what, s := range secrets {
			if strings.Contains(text, s) {
				t.Errorf("%s holds the %s", where, what)
			}
		}
	}
	has(t, "the portal's log", r.logText(), "POST /signup 303", "POST /activate 200", "127.0.0.1")
	has(t, "the audit log", r.node.Audit(), `"actor":"portal-kr-01"`, `"action":"account.activate"`)
}

func wrongOTP(right string) string {
	if right == "000000" {
		return "000001"
	}
	return "000000"
}

// What the portal refuses, and that it refuses before the key node is
// asked anything.
func TestWhatIsRefused(t *testing.T) {
	r := newRig(t, "portal-kr-01")
	send := func(method, path, ctype, body string, hdr map[string]string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, r.web.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		res, err := r.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(raw)
	}
	const form = "application/x-www-form-urlencoded"
	body := application("han.user@" + kmstest.Domain).Encode()
	for what, c := range map[string]struct {
		method, path, ctype, body string
		hdr                       map[string]string
		want                      int
	}{
		"a form from another site":          {"POST", "/signup", form, body, map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
		"a form with another site's origin": {"POST", "/signup", form, body, map[string]string{"Origin": "https://evil.example"}, 403},
		"a body that is not a form":         {"POST", "/signup", "application/json", `{"name":"x"}`, nil, 415},
		"a form with no content type":       {"POST", "/signup", "", body, nil, 415},
		"a form that is too long":           {"POST", "/signup", form, "name=" + strings.Repeat("x", maxForm), nil, 400},
		"another method":                    {"PUT", "/signup", form, body, nil, 405},
		"DELETE":                            {"DELETE", "/activate", "", "", nil, 405},
		"a page that does not exist":        {"GET", "/admin", "", "", nil, 404},
		"a posted page that does not exist": {"POST", "/login", form, "email=x", nil, 404},
		"a listing of the static files":     {"GET", "/static/", "", "", nil, 404},
		"a listing of the fonts":            {"GET", "/static/fonts/", "", "", nil, 404},
		"a file next to the static files":   {"GET", "/static/fonts/build.sh", "", "", nil, 404},
		"a template":                        {"GET", "/static/%2e%2e/templates/layout.html", "", "", nil, 404},
		"an unknown button":                 {"POST", "/activate", form, "action=reset", nil, 400},
	} {
		if status, _ := send(c.method, c.path, c.ctype, c.body, c.hdr); status != c.want {
			t.Errorf("%s: %d, want %d", what, status, c.want)
		}
	}
	if n := r.keys.count(); n != 0 {
		t.Errorf("the key node was asked %d times by requests that were refused", n)
	}
	for path, ctype := range map[string]string{"/static/portal.css": "text/css", "/static/fonts/NotoSansKR.woff2": "font/woff2", "/static/fonts/JetBrainsMono.woff2": "font/woff2"} {
		status, _, head := r.get(path)
		if status != 200 || !strings.HasPrefix(head.Get("Content-Type"), ctype) || head.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: %d %q", path, status, head.Get("Content-Type"))
		}
	}
	_, css, _ := r.get("/static/portal.css")
	if strings.Contains(css, "http") || strings.Contains(css, "@import") {
		t.Error("the style sheet loads something from elsewhere")
	}

	// One address may send only so many forms.
	refused := 0
	for i := 0; i < limitBurst+5; i++ {
		if status, _ := send("POST", "/activate", form, "action=reset", nil); status == http.StatusTooManyRequests {
			refused++
		}
	}
	if refused < 5 {
		t.Errorf("%d of %d forms in a row were refused", refused, limitBurst+5)
	}
	if status, _, _ := r.get("/signup"); status != 200 {
		t.Errorf("reading a page while the forms are limited: %d", status)
	}
	r.advance(limitRefill)
	if status, _ := send("POST", "/activate", form, "action=reset", nil); status != 400 {
		t.Errorf("a form after waiting: %d", status)
	}
}

// The state of a flow is good only as this portal gave it: unchanged,
// under its own name, from the same address, and for a while.
func TestFlowState(t *testing.T) {
	r := newRig(t, "portal-kr-01")
	h := r.portal.Handler()
	ask := func(from string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/signup/code", nil)
		req.RemoteAddr = from
		for _, c := range cookies {
			req.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	give := func(p *Portal, name string, v any) *http.Cookie {
		t.Helper()
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "10.20.2.31:50000"
		w := httptest.NewRecorder()
		if err := p.setFlow(w, req, name, v, signupFlowTime); err != nil {
			t.Fatal(err)
		}
		c := w.Result().Cookies()[0]
		if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || !strings.HasPrefix(c.Name, "__Host-") {
			t.Errorf("the cookie is not closed off: %+v", c)
		}
		if strings.Contains(c.Value, "handle-1") {
			t.Error("the cookie can be read")
		}
		return c
	}
	good := give(r.portal, cookieSignup, signupState{Handle: "handle-1"})
	if w := ask("10.20.2.31:50001", good); w.Code != 200 {
		t.Fatalf("the state as given: %d", w.Code)
	}

	changed := *good
	changed.Value = good.Value[:len(good.Value)-2] + "AA"
	renamed := *give(r.portal, cookieActivate, signupState{Handle: "handle-1"})
	renamed.Name = cookieSignup
	other, err := New(Config{Keys: r.keys, LoginURL: loginURL, Contact: contact, MailDomain: kmstest.Domain, Port: "8443", Logf: r.logf})
	if err != nil {
		t.Fatal(err)
	}
	for what, w := range map[string]*httptest.ResponseRecorder{
		"no state":                        ask("10.20.2.31:50001"),
		"a changed state":                 ask("10.20.2.31:50001", &changed),
		"the state of another flow":       ask("10.20.2.31:50001", &renamed),
		"a state another portal gave":     ask("10.20.2.31:50001", give(other, cookieSignup, signupState{Handle: "handle-1"})),
		"the state, from another address": ask("10.20.2.99:50001", good),
		"something that is not a state":   ask("10.20.2.31:50001", &http.Cookie{Name: cookieSignup, Value: "x"}),
	} {
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/signup" {
			t.Errorf("%s: %d", what, w.Code)
		}
	}
	r.advance(signupFlowTime)
	if w := ask("10.20.2.31:50001", good); w.Code != http.StatusSeeOther {
		t.Errorf("the state after its time: %d", w.Code)
	}

	// A request whose source cannot be told is not served.
	req := httptest.NewRequest("GET", "/signup", nil)
	req.RemoteAddr = "somewhere"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Errorf("a request with no source address: %d", w.Code)
	}
}

// When the key node cannot or will not answer, the page says so and
// says nothing else.
func TestWhenTheKeyNodeDoesNotServe(t *testing.T) {
	r := newRig(t, "portal-kr-01")
	if err := r.node.Core.Seal(kmstest.Admin); err != nil {
		t.Fatal(err)
	}
	status, page, _ := r.post("/signup", application("han.user@"+kmstest.Domain))
	if status != http.StatusServiceUnavailable {
		t.Fatalf("an application while the key node is sealed: %d", status)
	}
	has(t, "sealed", page, "지금은 처리할 수 없습니다", contact, `value="han.user@corp.example"`)
	lacks(t, "sealed", page, "sealed", "kms", r.node.Addr)
	if status, page, _ = r.post("/activate", url.Values{"action": {"check"}, "code": {"AAAAA-BBBBB-CCCCC-DDDDD-EEEEE"}}); status == 200 || strings.Contains(page, "<svg xmlns") {
		t.Errorf("an activation code while the key node is sealed: %d", status)
	}
	if !strings.Contains(r.logText(), "portal: /signup: ") {
		t.Error("the log does not say why")
	}

	// A node the key node did not give the right to take applications
	// gets the same page, not "the code did not match".
	gate := newRig(t, "gate-kr-01")
	status, page, _ = gate.post("/activate", url.Values{"action": {"check"}, "code": {"AAAAA-BBBBB-CCCCC-DDDDD-EEEEE"}})
	if status != http.StatusServiceUnavailable || strings.Contains(page, "코드가 맞지 않거나") {
		t.Errorf("a node without the right: %d", status)
	}
	// And one the key node does not list at all.
	if status, _, _ = newRig(t, "portal-kr-99").post("/signup", application("han.user@"+kmstest.Domain)); status != http.StatusServiceUnavailable {
		t.Errorf("a node the key node does not list: %d", status)
	}
}

func TestConfigIsChecked(t *testing.T) {
	r := newRig(t, "portal-kr-01")
	good := Config{Keys: r.keys, LoginURL: loginURL, Contact: contact, MailDomain: kmstest.Domain, Port: "8443"}
	if _, err := New(good); err != nil {
		t.Fatal(err)
	}
	for what, change := range map[string]func(*Config){
		"no key node":                  func(c *Config) { c.Keys = nil },
		"a login address without TLS":  func(c *Config) { c.LoginURL = "http://gate.corp.example:9443/" },
		"a login address with a login": func(c *Config) { c.LoginURL = "https://user:pw@gate.corp.example/" },
		"no login address":             func(c *Config) { c.LoginURL = "" },
		"a script as login address":    func(c *Config) { c.LoginURL = "javascript:alert(1)" },
		"no contact":                   func(c *Config) { c.Contact = " " },
		"no mail domain":               func(c *Config) { c.MailDomain = "" },
		"no port":                      func(c *Config) { c.Port = "" },
	} {
		c := good
		change(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
}

func TestLimiter(t *testing.T) {
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	l := newLimiter(func() time.Time { return now })
	a, b := netip.MustParseAddr("10.20.2.31"), netip.MustParseAddr("10.20.2.32")
	for i := 0; i < limitBurst; i++ {
		if !l.allow(a) {
			t.Fatalf("form %d was refused", i+1)
		}
	}
	if l.allow(a) {
		t.Fatal("one form too many was let through")
	}
	if !l.allow(b) {
		t.Fatal("another address pays for the first")
	}
	now = now.Add(limitRefill)
	if !l.allow(a) || l.allow(a) {
		t.Fatal("after one refill time exactly one more form goes through")
	}
	// Addresses of one IPv6 network count as one.
	for i := 0; i < limitBurst; i++ {
		l.allow(netip.MustParseAddr(fmt.Sprintf("2001:db8:1:2::%x", i+1)))
	}
	if l.allow(netip.MustParseAddr("2001:db8:1:2::ffff")) {
		t.Fatal("a new address of the same IPv6 network was let through")
	}
	if !l.allow(netip.MustParseAddr("2001:db8:1:3::1")) {
		t.Fatal("another IPv6 network pays for the first")
	}
}

func TestQRCode(t *testing.T) {
	svg, err := qrSVG("otpauth://totp/the%20DVC%20Gate%20KMS:han.user@corp.example?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=the%20DVC%20Gate%20KMS")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 \d+ \d+" shape-rendering="crispEdges" aria-hidden="true"><rect width="\d+" height="\d+" fill="#FFFFFF"/><path fill="#000000" d="[Mhvz0-9 -]+"/></svg>$`).MatchString(string(svg)) {
		t.Errorf("not the picture expected: %.200s", svg)
	}
	if strings.Contains(string(svg), "JBSWY3DP") {
		t.Error("the seed is in the picture as text")
	}
}

// Package portal serves the account pages people on the company network
// reach before they have an account: applying for one, proving the mail
// address, and activating the account once it is approved.
//
// The portal decides nothing and keeps nothing. What a person types goes
// to the key node, which checks it and answers; passwords, OTP seeds and
// codes are not written to a log, a file or the portal's memory beyond
// the request that carries them. Between two pages of one flow the state
// travels in a cookie only this process can read.
//
// The pages follow design/mockup (Signup, Activate, RecoveryCodes).
// They use no scripts, and everything they load comes from this server.
package portal

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/keyclient"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static/portal.css static/fonts/*.woff2
var staticFS embed.FS

// Keys is what the portal asks of the key node.
type Keys interface {
	Signup(ctx context.Context, app keyclient.Application) (string, error)
	SignupResend(ctx context.Context, handle string) error
	SignupVerify(ctx context.Context, handle, code string) (keyclient.Receipt, error)
	ActivationStart(ctx context.Context, code string) (keyclient.Activation, error)
	ActivationFinish(ctx context.Context, code, password, otp string) ([]string, error)
}

// Config is what a portal needs.
type Config struct {
	Keys Keys
	// LoginURL is the login screen the pages link to. It is an https
	// address on another port or host; the portal has no login itself.
	LoginURL string
	// Contact is who to ask when mail does not arrive, as the pages
	// name it: "보안팀(내선 1234)".
	Contact string
	// MailDomain is the company mail domain, shown as the example in
	// the address field. The key node decides which addresses it takes.
	MailDomain string
	// Port is the port people reach the portal on, shown on the pages.
	Port string

	Location *time.Location        // for dates on the pages; nil means time.Local
	Now      func() time.Time      // nil means time.Now
	Rand     io.Reader             // nil means crypto/rand
	Logf     func(string, ...any)  // nil means log.Printf
	Limit    func(netip.Addr) bool // nil means the built-in limit per address
}

// How long the state of a flow is good for. The key node's own limits
// (ten minutes for a mail code, 24 hours for an activation code) hold
// whatever these say.
const (
	signupFlowTime   = 15 * time.Minute
	activateFlowTime = 15 * time.Minute

	maxForm = 16 << 10
)

const (
	cookieSignup   = "__Host-dvc-signup"
	cookieActivate = "__Host-dvc-activate"
)

// Portal serves the pages.
type Portal struct {
	cfg     Config
	origin  string // of the login screen, for the content security policy
	aead    cipher.AEAD
	pages   map[string]*template.Template
	static  map[string]asset
	allowed func(netip.Addr) bool
}

// New checks the configuration. The key that protects the flow cookies
// is made here and lives only in this process: after a restart a person
// in the middle of a flow starts that flow again.
func New(cfg Config) (*Portal, error) {
	if cfg.Keys == nil {
		return nil, errors.New("portal: no key node to ask")
	}
	u, err := url.Parse(cfg.LoginURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("portal: the login address must be an https address, not %q", cfg.LoginURL)
	}
	for name, v := range map[string]string{"contact": cfg.Contact, "mail domain": cfg.MailDomain, "port": cfg.Port} {
		if strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("portal: the %s is not set", name)
		}
	}
	if cfg.Location == nil {
		cfg.Location = time.Local
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	p := &Portal{cfg: cfg, origin: "https://" + u.Host, pages: map[string]*template.Template{}, allowed: cfg.Limit}
	if p.allowed == nil {
		p.allowed = newLimiter(cfg.Now).allow
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(cfg.Rand, key); err != nil {
		return nil, fmt.Errorf("portal: no random key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if p.aead, err = cipher.NewGCM(block); err != nil {
		return nil, err
	}
	for _, name := range []string{"signup", "code", "receipt", "activate", "recovery", "notice"} {
		t, err := template.ParseFS(templateFS, "templates/layout.html", "templates/"+name+".html")
		if err != nil {
			return nil, err
		}
		p.pages[name] = t
	}
	// The files a page loads are these and no others.
	p.static = map[string]asset{}
	for path, ctype := range map[string]string{
		"static/portal.css":                "text/css; charset=utf-8",
		"static/fonts/NotoSansKR.woff2":    "font/woff2",
		"static/fonts/JetBrainsMono.woff2": "font/woff2",
	} {
		raw, err := staticFS.ReadFile(path)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(raw)
		p.static["/"+path] = asset{raw: raw, ctype: ctype, etag: `"` + hex.EncodeToString(sum[:8]) + `"`}
	}
	return p, nil
}

type asset struct {
	raw         []byte
	ctype, etag string
}

// Handler is the portal. It expects to be served over TLS, directly:
// who is asking is the address of the connection, not a header.
func (p *Portal) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/signup", http.StatusSeeOther) })
	mux.HandleFunc("GET /signup", p.signupForm)
	mux.HandleFunc("POST /signup", p.signupPost)
	mux.HandleFunc("GET /signup/code", p.codeForm)
	mux.HandleFunc("POST /signup/code", p.codePost)
	mux.HandleFunc("GET /activate", p.activateForm)
	mux.HandleFunc("POST /activate", p.activatePost)
	mux.HandleFunc("POST /activate/done", p.activateDone)
	mux.HandleFunc("GET /static/", func(w http.ResponseWriter, r *http.Request) {
		a, ok := p.static[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Header().Set("Content-Type", a.ctype)
		w.Header().Set("ETag", a.etag)
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(a.raw))
	})

	// A form sent from another site is refused before it is read.
	guard := http.NewCrossOriginProtection()
	guard.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.notice(w, r, http.StatusForbidden, "요청을 받을 수 없습니다", "이 화면에서 직접 보낸 요청만 받습니다. 주소창에 포털 주소를 넣고 다시 시작해 주세요.")
	}))
	inner := guard.Handler(mux)

	policy := "default-src 'none'; style-src 'self'; font-src 'self'; form-action 'self' " + p.origin +
		"; frame-ancestors 'none'; base-uri 'none'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := p.cfg.Now()
		rec := &recorder{ResponseWriter: w, status: http.StatusOK}
		h := w.Header()
		h.Set("Content-Security-Policy", policy)
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
		h.Set("Cache-Control", "no-store")
		src, ok := source(r)
		switch {
		case !ok:
			// Who is asking cannot be told: nothing is served.
			http.Error(rec, "bad request", http.StatusBadRequest)
		case r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost:
			h.Set("Allow", "GET, HEAD, POST")
			http.Error(rec, "method not allowed", http.StatusMethodNotAllowed)
		case r.Method == http.MethodPost && !p.allowed(src):
			h.Set("Retry-After", "60")
			p.notice(rec, r, http.StatusTooManyRequests, "요청이 너무 많습니다", "같은 PC에서 보낸 요청이 너무 많습니다. 잠시 뒤에 다시 시도해 주세요.")
		default:
			r.Body = http.MaxBytesReader(rec, r.Body, maxForm)
			inner.ServeHTTP(rec, r)
		}
		// The path only: a query or a body is never written down.
		p.cfg.Logf("portal: %s %s %s %d %s", src, r.Method, r.URL.Path, rec.status, p.cfg.Now().Sub(start).Round(time.Millisecond))
	})
}

type recorder struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (r *recorder) WriteHeader(code int) {
	if !r.wrote {
		r.status, r.wrote = code, true
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	r.wrote = true
	return r.ResponseWriter.Write(b)
}

// source is the address of the connection.
func source(r *http.Request) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

// ---- the state of a flow, in a cookie only this process can read

type sealed struct {
	Exp int64           `json:"e"`
	IP  string          `json:"i"`
	V   json.RawMessage `json:"v"`
}

// setFlow gives the browser the state of a flow. The cookie is bound to
// its name, to the address it was given to, and to a time.
func (p *Portal) setFlow(w http.ResponseWriter, r *http.Request, name string, v any, ttl time.Duration) error {
	src, ok := source(r)
	if !ok {
		return errors.New("portal: no source address")
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(sealed{Exp: p.cfg.Now().Add(ttl).Unix(), IP: src.String(), V: raw})
	if err != nil {
		return err
	}
	nonce := make([]byte, p.aead.NonceSize())
	if _, err := io.ReadFull(p.cfg.Rand, nonce); err != nil {
		return err
	}
	value := base64.RawURLEncoding.EncodeToString(p.aead.Seal(nonce, nonce, plain, []byte(name)))
	if len(value) > 3500 {
		return errors.New("portal: the state of the flow is too long for a cookie")
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: int(ttl / time.Second),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return nil
}

// flow reads the state of a flow back. Anything wrong with the cookie
// (made by someone else, for another flow, out of time, from another
// address) is the same as no cookie.
func (p *Portal) flow(r *http.Request, name string, v any) bool {
	c, err := r.Cookie(name)
	if err != nil {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil || len(raw) < p.aead.NonceSize() {
		return false
	}
	n := p.aead.NonceSize()
	plain, err := p.aead.Open(nil, raw[:n], raw[n:], []byte(name))
	if err != nil {
		return false
	}
	var s sealed
	if json.Unmarshal(plain, &s) != nil {
		return false
	}
	src, ok := source(r)
	if !ok || s.IP != src.String() || !p.cfg.Now().Before(time.Unix(s.Exp, 0)) {
		return false
	}
	return json.Unmarshal(s.V, v) == nil
}

func clearFlow(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

// ---- pages

type view struct {
	Title, Zone, LoginURL, Contact, Domain string
	Error, Notice                          string
	Bad                                    string // the field the error is about
}

func (p *Portal) view(title string) view {
	return view{Title: title, Zone: "포털 · " + p.cfg.Port, LoginURL: p.cfg.LoginURL, Contact: p.cfg.Contact, Domain: p.cfg.MailDomain}
}

// render writes a page. It is built whole before the first byte goes
// out, so that a page is never sent half.
func (p *Portal) render(w http.ResponseWriter, status int, page string, data any) {
	var buf bytes.Buffer
	if err := p.pages[page].ExecuteTemplate(&buf, "page", data); err != nil {
		p.cfg.Logf("portal: the %s page could not be made: %v", page, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

func (p *Portal) notice(w http.ResponseWriter, _ *http.Request, status int, head, text string) {
	p.render(w, status, "notice", struct {
		view
		Head, Text string
	}{p.view(head), head, text})
}

// form reads a posted form. A body that is not a form, or is too long,
// is refused.
func (p *Portal) form(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/x-www-form-urlencoded" {
		p.notice(w, r, http.StatusUnsupportedMediaType, "요청을 받을 수 없습니다", "화면의 양식으로 보낸 요청만 받습니다.")
		return nil, false
	}
	if err := r.ParseForm(); err != nil {
		p.notice(w, r, http.StatusBadRequest, "요청을 받을 수 없습니다", "보낸 내용을 읽을 수 없습니다. 처음부터 다시 시도해 주세요.")
		return nil, false
	}
	return r.PostForm, true
}

// What the key node's names for a mistake mean on a page, and the field
// each is about.
var faults = map[string][2]string{
	"name.required":         {"name", "이름을 입력해 주세요."},
	"name.long":             {"name", "이름이 너무 깁니다."},
	"name.characters":       {"name", "이름에 쓸 수 없는 문자가 있습니다."},
	"email":                 {"email", "회사 이메일 주소를 name@회사도메인 형식으로 입력해 주세요."},
	"email.domain":          {"email", "회사 메일 주소만 받습니다."},
	"department.required":   {"department", "소속 부서를 입력해 주세요."},
	"department.long":       {"department", "소속 부서가 너무 깁니다."},
	"department.characters": {"department", "소속 부서에 쓸 수 없는 문자가 있습니다."},
	"phone":                 {"phone", "전화번호를 숫자로 입력해 주세요. 예: 02-555-0100"},
	"ip":                    {"ip", "접속 IP는 고정 IP 주소 1개여야 합니다. 예: 10.20.2.31"},
	"role":                  {"role", "신청 역할을 골라 주세요."},
	"reason.required":       {"reason", "신청 사유를 입력해 주세요."},
	"reason.long":           {"reason", "신청 사유가 너무 깁니다. 500자 안으로 적어 주세요."},
	"reason.characters":     {"reason", "신청 사유에 쓸 수 없는 문자가 있습니다."},
	"password":              {"password", "비밀번호는 12자 이상이고 영문, 숫자, 기호를 모두 포함해야 합니다."},
}

// say turns the key node's refusal into what the page says, the field
// it is about, and the status of the answer. mismatch is the sentence
// for a code that did not match, which differs from page to page.
func (p *Portal) say(r *http.Request, err error, mismatch string) (text, field string, status int) {
	switch {
	case keyclient.Mismatch(err):
		return mismatch, "", http.StatusUnprocessableEntity
	case keyclient.Invalid(err):
		if f, ok := faults[keyclient.Reason(err)]; ok {
			return f[1], f[0], http.StatusUnprocessableEntity
		}
		return "입력한 내용을 다시 확인해 주세요.", "", http.StatusUnprocessableEntity
	case keyclient.TooMany(err):
		return "요청이 너무 많습니다. 잠시 뒤에 다시 시도해 주세요.", "", http.StatusTooManyRequests
	}
	// The key node is sealed or away, or refuses this portal. The cause
	// is for the log; it holds nothing a person typed.
	p.cfg.Logf("portal: %s: %v", r.URL.Path, err)
	return "지금은 처리할 수 없습니다. 잠시 뒤 다시 시도해 주세요. 계속되면 " + p.cfg.Contact + "로 문의해 주세요.", "", http.StatusServiceUnavailable
}

// ---- applying for an account

type roleOption struct{ Value, Label string }

var roleOptions = []roleOption{
	{"user", "장비 사용자 · 허가된 장비에 접속"},
	{"operator", "운영자 · 노드 상태, 백업, 봉인 해제"},
	{"security", "보안 관리자 · 접근 정책과 금고"},
	{"key-admin", "키 관리자 · 키와 호출자 정책"},
	{"auditor", "감사자 · 기록 열람과 검증"},
}

var roleNames = map[string]string{"user": "장비 사용자", "operator": "운영자", "security": "보안 관리자", "key-admin": "키 관리자", "auditor": "감사자"}

type signupView struct {
	view
	Form  keyclient.Application
	Roles []roleOption
}

func (p *Portal) signupPage(w http.ResponseWriter, status int, app keyclient.Application, errText, bad string) {
	v := signupView{view: p.view("계정 신청"), Form: app, Roles: roleOptions}
	v.Error, v.Bad = errText, bad
	p.render(w, status, "signup", v)
}

func (p *Portal) signupForm(w http.ResponseWriter, r *http.Request) {
	p.signupPage(w, http.StatusOK, keyclient.Application{Role: "user"}, "", "")
}

type signupState struct {
	Handle string `json:"h"`
}

func (p *Portal) signupPost(w http.ResponseWriter, r *http.Request) {
	f, ok := p.form(w, r)
	if !ok {
		return
	}
	app := keyclient.Application{Name: f.Get("name"), Email: f.Get("email"), Dept: f.Get("dept"), Phone: f.Get("phone"),
		IP: f.Get("ip"), Role: f.Get("role"), Reason: f.Get("reason")}
	handle, err := p.cfg.Keys.Signup(r.Context(), app)
	if err != nil {
		text, bad, status := p.say(r, err, "신청을 받을 수 없습니다. 입력한 내용을 다시 확인해 주세요.")
		p.signupPage(w, status, app, text, bad)
		return
	}
	if err := p.setFlow(w, r, cookieSignup, signupState{Handle: handle}, signupFlowTime); err != nil {
		p.cfg.Logf("portal: %s: %v", r.URL.Path, err)
		p.signupPage(w, http.StatusInternalServerError, app, "지금은 처리할 수 없습니다. 잠시 뒤 다시 시도해 주세요.", "")
		return
	}
	http.Redirect(w, r, "/signup/code", http.StatusSeeOther)
}

func (p *Portal) codePage(w http.ResponseWriter, status int, errText, notice string) {
	v := p.view("이메일 인증")
	v.Error, v.Notice = errText, notice
	p.render(w, status, "code", v)
}

func (p *Portal) codeForm(w http.ResponseWriter, r *http.Request) {
	var st signupState
	if !p.flow(r, cookieSignup, &st) {
		http.Redirect(w, r, "/signup", http.StatusSeeOther)
		return
	}
	p.codePage(w, http.StatusOK, "", "")
}

type approverView struct{ Name, Roles, Email, Phone string }

func (p *Portal) codePost(w http.ResponseWriter, r *http.Request) {
	f, ok := p.form(w, r)
	if !ok {
		return
	}
	var st signupState
	if !p.flow(r, cookieSignup, &st) {
		p.signupPage(w, http.StatusUnprocessableEntity, keyclient.Application{Role: "user"},
			"시간이 지나 신청을 이어갈 수 없습니다. 처음부터 다시 신청해 주세요.", "")
		return
	}
	const mismatch = "인증번호가 맞지 않거나 시간이 지났습니다. 5번 틀리면 폐기되고, 그때는 처음부터 다시 신청해야 합니다."
	switch f.Get("action") {
	case "resend":
		if err := p.cfg.Keys.SignupResend(r.Context(), st.Handle); err != nil {
			text, _, status := p.say(r, err, "인증번호를 다시 보낼 수 없습니다. 처음부터 다시 신청해 주세요.")
			if keyclient.TooMany(err) {
				text = "인증번호를 더 보낼 수 없습니다. 받은 메일을 확인하거나 처음부터 다시 신청해 주세요."
			}
			p.codePage(w, status, text, "")
			return
		}
		p.codePage(w, http.StatusOK, "", "인증번호를 다시 보냈습니다. 가장 최근 메일의 번호를 입력해 주세요.")
	case "verify":
		rc, err := p.cfg.Keys.SignupVerify(r.Context(), st.Handle, f.Get("code"))
		if err != nil {
			text, _, status := p.say(r, err, mismatch)
			p.codePage(w, status, text, "")
			return
		}
		clearFlow(w, cookieSignup)
		v := struct {
			view
			ID, IP, Expires string
			Need            int
			Approvers       []approverView
		}{view: p.view("계정 신청"), ID: rc.ID, IP: rc.IP, Need: rc.Need, Expires: p.until(rc.Expires)}
		for _, c := range rc.Approvers {
			var roles []string
			for _, role := range c.Roles {
				if n, ok := roleNames[role]; ok {
					role = n
				}
				roles = append(roles, role)
			}
			v.Approvers = append(v.Approvers, approverView{c.Name, strings.Join(roles, " · "), c.Email, c.Phone})
		}
		p.render(w, http.StatusOK, "receipt", v)
	default:
		p.notice(w, r, http.StatusBadRequest, "요청을 받을 수 없습니다", "화면의 버튼으로 다시 시도해 주세요.")
	}
}

// until says when something runs out, as the receipt board does:
// "7일 뒤 (12-31)".
func (p *Portal) until(t time.Time) string {
	left := t.Sub(p.cfg.Now())
	day := t.In(p.cfg.Location).Format("01-02")
	switch {
	case left >= 48*time.Hour:
		return fmt.Sprintf("%d일 뒤 (%s)", int((left+12*time.Hour)/(24*time.Hour)), day)
	case left >= time.Hour:
		return fmt.Sprintf("%d시간 뒤 (%s)", int(left/time.Hour), day)
	}
	return "곧 (" + day + ")"
}

// ---- activating an account

// What the activation page keeps between the check of the code and the
// last step: the code, to hand in again, and the address the QR code is
// drawn from, so that a mistyped password does not mean a new QR code.
// Both stay in the cookie, sealed; the portal holds neither.
type activateState struct {
	Code string `json:"c"`
	URI  string `json:"u"`
}

type activateView struct {
	view
	Open   bool
	Masked string
	QR     template.HTML
}

func (p *Portal) activatePage(w http.ResponseWriter, status int, st *activateState, errText, bad string) {
	v := activateView{view: p.view("계정 활성화")}
	v.Error, v.Bad = errText, bad
	if st != nil {
		svg, err := qrSVG(st.URI)
		if err != nil {
			p.cfg.Logf("portal: the QR code could not be made: %v", err)
			clearFlow(w, cookieActivate)
			v.Error = "QR 코드를 만들 수 없습니다. 코드 확인부터 다시 해 주세요."
			status = http.StatusInternalServerError
		} else {
			v.Open, v.Masked, v.QR = true, mask(st.Code), svg
		}
	}
	p.render(w, status, "activate", v)
}

// mask shows which code was confirmed without showing the code.
func mask(code string) string {
	code = strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
	if len(code) < 5 {
		return "•••••"
	}
	return code[:5] + "-•••••-•••••-•••••-•••••"
}

func (p *Portal) activateForm(w http.ResponseWriter, r *http.Request) {
	var st activateState
	if p.flow(r, cookieActivate, &st) {
		p.activatePage(w, http.StatusOK, &st, "", "")
		return
	}
	p.activatePage(w, http.StatusOK, nil, "", "")
}

func (p *Portal) activatePost(w http.ResponseWriter, r *http.Request) {
	f, ok := p.form(w, r)
	if !ok {
		return
	}
	switch f.Get("action") {
	case "check":
		code := f.Get("code")
		act, err := p.cfg.Keys.ActivationStart(r.Context(), code)
		if err != nil {
			text, _, status := p.say(r, err, "코드가 맞지 않거나, 이미 썼거나, 24시간이 지났습니다. 5번 틀리면 폐기됩니다. 다시 확인해도 안 되면 보안 관리자에게 새 코드를 요청하세요.")
			clearFlow(w, cookieActivate)
			p.activatePage(w, status, nil, text, "code")
			return
		}
		if err := p.setFlow(w, r, cookieActivate, activateState{Code: code, URI: act.OTPURI}, activateFlowTime); err != nil {
			p.cfg.Logf("portal: %s: %v", r.URL.Path, err)
			p.activatePage(w, http.StatusInternalServerError, nil, "지금은 처리할 수 없습니다. 잠시 뒤 다시 시도해 주세요.", "")
			return
		}
		http.Redirect(w, r, "/activate", http.StatusSeeOther)
	case "finish":
		var st activateState
		if !p.flow(r, cookieActivate, &st) {
			p.activatePage(w, http.StatusUnprocessableEntity, nil, "시간이 지났습니다. 코드 확인부터 다시 해 주세요.", "code")
			return
		}
		pw := f.Get("password")
		if pw == "" || pw != f.Get("password2") {
			p.activatePage(w, http.StatusUnprocessableEntity, &st, "새 비밀번호와 확인이 같지 않습니다. 두 칸에 같은 비밀번호를 입력해 주세요.", "password")
			return
		}
		codes, err := p.cfg.Keys.ActivationFinish(r.Context(), st.Code, pw, f.Get("otp"))
		if err != nil {
			var ke *keyclient.Error
			if errors.As(err, &ke) && ke.Status == http.StatusConflict {
				// The key node no longer has this flow: it starts again.
				clearFlow(w, cookieActivate)
				p.activatePage(w, http.StatusUnprocessableEntity, nil, "코드 확인부터 다시 해 주세요.", "code")
				return
			}
			text, bad, status := p.say(r, err, "OTP 6자리가 맞지 않습니다. 인증 앱에 지금 표시된 숫자를 입력해 주세요. 계속 안 되면 처음 화면에서 코드 확인부터 다시 해 주세요.")
			if keyclient.Mismatch(err) {
				bad = "otp"
			}
			p.activatePage(w, status, &st, text, bad)
			return
		}
		clearFlow(w, cookieActivate)
		p.render(w, http.StatusOK, "recovery", struct {
			view
			Codes []string
		}{p.view("복구 코드"), codes})
	default:
		p.notice(w, r, http.StatusBadRequest, "요청을 받을 수 없습니다", "화면의 버튼으로 다시 시도해 주세요.")
	}
}

// activateDone leaves the recovery codes page for the login screen.
func (p *Portal) activateDone(w http.ResponseWriter, r *http.Request) {
	clearFlow(w, cookieActivate)
	http.Redirect(w, r, p.cfg.LoginURL, http.StatusSeeOther)
}

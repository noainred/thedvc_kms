// Package console is the management console: the pages approvers and
// administrators use, on a port only their own PCs reach.
//
// It follows the Login, Requests, Decide, Admins and UserAct boards of
// the mockup in design/mockup. Like the portal it decides nothing and keeps nothing.
// A password, an OTP or a code typed here goes to the key node and the
// answer is shown. Being logged in is a session the key node made and
// is asked about on every request; the browser holds its token and this
// program holds nothing between two requests. An approval is passed on
// with the session of the person who made it and the OTP they typed for
// it: this program cannot name an approver.
//
// Built so far: the login, the approvals of accounts and changes to
// them, and the users and roles. The other menus of the mockup are shown where they will be and cannot be
// pressed.
package console

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/keyclient"
	"github.com/noainred/thedvc_kms/internal/web"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static/console.css
var consoleCSS []byte

// Keys is what the console asks of the key node.
type Keys interface {
	LoginStart(ctx context.Context, email, password, source string) (string, error)
	LoginResend(ctx context.Context, ticket, source string) error
	LoginFinish(ctx context.Context, ticket, otp, mailCode, recoveryCode, source string) (keyclient.Identity, error)
	Session(ctx context.Context, p keyclient.Person) (keyclient.Identity, error)
	Logout(ctx context.Context, session string) error
	Requests(ctx context.Context, p keyclient.Person) ([]keyclient.Request, int, error)
	Accounts(ctx context.Context, p keyclient.Person) ([]keyclient.Account, error)
	Approvers(ctx context.Context, p keyclient.Person) ([]keyclient.Contact, error)
	Approve(ctx context.Context, p keyclient.Person, id, otp string) (keyclient.Request, error)
	Reject(ctx context.Context, p keyclient.Person, id, otp, reason string) (keyclient.Request, error)
	ResendActivation(ctx context.Context, p keyclient.Person, email string) error
	ResendMail(ctx context.Context, p keyclient.Person, request string) (int, error)
	Changes(ctx context.Context, p keyclient.Person) ([]keyclient.ChangeRequest, error)
	AskChange(ctx context.Context, p keyclient.Person, otp string, in keyclient.Change) (keyclient.ChangeReceipt, error)
	ApproveChange(ctx context.Context, p keyclient.Person, id, otp string) (keyclient.ChangeRequest, error)
	RejectChange(ctx context.Context, p keyclient.Person, id, otp, reason string) (keyclient.ChangeRequest, error)
	Lock(ctx context.Context, p keyclient.Person, email, reason string) error
	Unlock(ctx context.Context, p keyclient.Person, email, otp string) error
}

// Config is what the console is made from.
type Config struct {
	Keys Keys
	// PortalURL is where people apply for an account and activate it,
	// as "https://host:port". The login page links there.
	PortalURL string
	// MailDomain is the company's mail domain, for the hint in the
	// address field.
	MailDomain string
	// Port is the port people reach the console on, as the pages show it.
	Port string
	// Location is the time zone the pages show times in.
	Location *time.Location

	Now   func() time.Time
	Rand  io.Reader
	Logf  func(format string, args ...any)
	Limit func(netip.Addr) bool
}

const (
	cookieSession = "__Host-dvc-console"
	cookieLogin   = "__Host-dvc-console-login"
	cookieFlash   = "__Host-dvc-console-flash"

	// The second step of a login has as long as the mail code is good.
	loginFlowTime = 5 * time.Minute
	flashTime     = time.Minute
	// The cookie outlives no session: the key node ends one after eight
	// hours at the latest, and it is the key node that is asked.
	sessionCookieTime = 8 * time.Hour
)

// Console serves the pages.
type Console struct {
	cfg   Config
	web   *web.Server
	pages map[string]*template.Template
}

// New checks the configuration.
func New(cfg Config) (*Console, error) {
	if cfg.Keys == nil {
		return nil, errors.New("console: no key node to ask")
	}
	u, err := url.Parse(cfg.PortalURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || cfg.PortalURL != "https://"+u.Host {
		return nil, fmt.Errorf("console: the portal address must be an https address without a path, not %q", cfg.PortalURL)
	}
	for name, v := range map[string]string{"mail domain": cfg.MailDomain, "port": cfg.Port} {
		if strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("console: the %s is not set", name)
		}
	}
	if cfg.Location == nil {
		cfg.Location = time.Local
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	c := &Console{cfg: cfg, pages: map[string]*template.Template{}}
	c.web, err = web.New(web.Options{Name: "console", Styles: map[string][]byte{"console.css": consoleCSS}, Refuse: c.notice,
		Now: cfg.Now, Rand: cfg.Rand, Logf: cfg.Logf, Limit: cfg.Limit})
	if err != nil {
		return nil, err
	}
	for name, layout := range map[string]string{"login": "card", "login2": "card", "decide": "card", "act": "card", "notice": "card", "requests": "frame", "users": "frame"} {
		t, err := template.ParseFS(templateFS, "templates/"+layout+".html", "templates/"+name+".html")
		if err != nil {
			return nil, err
		}
		c.pages[name] = t
	}
	return c, nil
}

// Handler is the console. It expects to be served over TLS, directly:
// who is asking is the address of the connection, not a header.
func (c *Console) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/requests", http.StatusSeeOther) })
	mux.HandleFunc("GET /login", c.loginForm)
	mux.HandleFunc("POST /login", c.loginPost)
	mux.HandleFunc("GET /login/code", c.codeForm)
	mux.HandleFunc("POST /login/code", c.codePost)
	mux.HandleFunc("POST /logout", c.logout)
	mux.HandleFunc("GET /requests", c.person(c.requests))
	mux.HandleFunc("GET /requests/{id}/{act}", c.person(c.decideForm))
	mux.HandleFunc("POST /requests/{id}/{act}", c.person(c.decidePost))
	mux.HandleFunc("GET /users", c.person(c.users))
	mux.HandleFunc("GET /users/{act}", c.person(c.actForm))
	mux.HandleFunc("POST /users/{act}", c.person(c.actPost))
	mux.HandleFunc("GET /static/", c.web.Static)
	return c.web.Handler(mux)
}

// ---- pages

type view struct {
	Title, Zone   string
	Narrow        bool
	Error, Notice string
	Bad           string // the field the error is about
}

func (c *Console) view(title string) view {
	return view{Title: title, Zone: "관리 콘솔 · " + c.cfg.Port}
}

// render writes a page. It is built whole before the first byte goes
// out, so that a page is never sent half.
func (c *Console) render(w http.ResponseWriter, status int, page string, data any) {
	var buf bytes.Buffer
	if err := c.pages[page].ExecuteTemplate(&buf, "page", data); err != nil {
		c.web.Logf("the %s page could not be made: %v", page, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

func (c *Console) notice(w http.ResponseWriter, status int, head, text string) {
	c.noticeTo(w, status, head, text, "/requests", "관리 콘솔로 돌아가기")
}

func (c *Console) noticeTo(w http.ResponseWriter, status int, head, text, back, label string) {
	c.render(w, status, "notice", struct {
		view
		Head, Text, Back, BackLabel string
	}{c.view(head), head, text, back, label})
}

func (c *Console) form(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	form, status := web.Form(r)
	switch status {
	case 0:
		return form, true
	case http.StatusUnsupportedMediaType:
		c.notice(w, status, "요청을 받을 수 없습니다", "화면의 양식으로 보낸 요청만 받습니다.")
	default:
		c.notice(w, status, "요청을 받을 수 없습니다", "보낸 내용을 읽을 수 없습니다. 처음부터 다시 시도해 주세요.")
	}
	return nil, false
}

// down is the page for a key node that cannot serve.
func (c *Console) down(w http.ResponseWriter, err error) {
	c.web.Logf("the key node: %v", err)
	c.notice(w, http.StatusServiceUnavailable, "지금은 처리할 수 없습니다", "키 노드가 응답하지 않거나 봉인돼 있습니다. 잠시 뒤에 다시 시도해 주세요.")
}

// loginAgain sends a person whose session ended to the login page.
func (c *Console) loginAgain(w http.ResponseWriter, r *http.Request) {
	clearSession(w)
	c.flash(w, r, "로그인 시간이 끝났습니다. 다시 로그인해 주세요.", true)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// failed is the answer to an error the page has no words of its own for.
func (c *Console) failed(w http.ResponseWriter, r *http.Request, what, text string, err error) {
	switch {
	case keyclient.NoSession(err):
		c.loginAgain(w, r)
	case keyclient.Unavailable(err):
		c.down(w, err)
	case keyclient.Denied(err):
		c.web.Logf("%s: %v", what, err)
		c.notice(w, http.StatusForbidden, "볼 수 없습니다", "이 계정의 역할로는 할 수 없는 일입니다. 거부한 기록은 감사 로그에 남습니다.")
	default:
		c.web.Logf("%s: %v", what, err)
		c.notice(w, http.StatusBadGateway, "지금은 처리할 수 없습니다", text)
	}
}

// back sends the browser to a list, with a line about what was done.
func (c *Console) back(w http.ResponseWriter, r *http.Request, to, text string, bad bool) {
	c.flash(w, r, text, bad)
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// flash leaves a line for the next page: what the request before it did.
func (c *Console) flash(w http.ResponseWriter, r *http.Request, text string, bad bool) {
	if err := c.web.SetState(w, r, cookieFlash, flashState{text, bad}, flashTime); err != nil {
		c.web.Logf("flash: %v", err)
	}
}

type flashState struct {
	Text string `json:"t"`
	Bad  bool   `json:"b,omitempty"`
}

func (c *Console) takeFlash(w http.ResponseWriter, r *http.Request, v *view) {
	var f flashState
	if !c.web.State(r, cookieFlash, &f) {
		return
	}
	web.ClearState(w, cookieFlash)
	if f.Bad {
		v.Error = f.Text
	} else {
		v.Notice = f.Text
	}
}

// ---- login

type loginState struct {
	Ticket string `json:"t"`
}

type loginView struct {
	view
	Domain, PortalURL string
	Recovery          bool
}

func (c *Console) loginView(title string) loginView {
	v := loginView{view: c.view(title), Domain: c.cfg.MailDomain, PortalURL: c.cfg.PortalURL}
	v.Narrow = true
	return v
}

func (c *Console) loginForm(w http.ResponseWriter, r *http.Request) {
	v := c.loginView("로그인")
	c.takeFlash(w, r, &v.view)
	c.render(w, http.StatusOK, "login", v)
}

func (c *Console) loginPost(w http.ResponseWriter, r *http.Request) {
	form, ok := c.form(w, r)
	if !ok {
		return
	}
	src, _ := web.Source(r)
	// Whatever was typed, the key node answers with a ticket and the
	// next page is shown: this page never says whether the address has
	// an account or the password was right.
	ticket, err := c.cfg.Keys.LoginStart(r.Context(), form.Get("email"), form.Get("password"), src.String())
	switch {
	case keyclient.Unavailable(err):
		c.down(w, err)
		return
	case keyclient.TooMany(err):
		v := c.loginView("로그인")
		v.Error = "요청이 너무 많습니다. 잠시 뒤에 다시 시도해 주세요."
		c.render(w, http.StatusTooManyRequests, "login", v)
		return
	case err != nil:
		c.web.Logf("login: %v", err)
		c.notice(w, http.StatusBadGateway, "지금은 처리할 수 없습니다", "로그인을 처리하지 못했습니다. 잠시 뒤에 다시 시도해 주세요.")
		return
	}
	if err := c.web.SetState(w, r, cookieLogin, loginState{ticket}, loginFlowTime); err != nil {
		c.web.Logf("login: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/login/code", http.StatusSeeOther)
}

func (c *Console) codePage(w http.ResponseWriter, status int, recovery bool, errText, notice string) {
	v := c.loginView("2단계 인증")
	v.Recovery, v.Error, v.Notice = recovery, errText, notice
	c.render(w, status, "login2", v)
}

func (c *Console) codeForm(w http.ResponseWriter, r *http.Request) {
	var st loginState
	if !c.web.State(r, cookieLogin, &st) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	c.codePage(w, http.StatusOK, r.URL.Query().Get("with") == "recovery", "", "")
}

func (c *Console) codePost(w http.ResponseWriter, r *http.Request) {
	form, ok := c.form(w, r)
	if !ok {
		return
	}
	var st loginState
	if !c.web.State(r, cookieLogin, &st) {
		c.flash(w, r, "로그인 시간이 지났습니다. 처음부터 다시 해 주세요.", true)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	src, _ := web.Source(r)
	recovery := form.Get("with") == "recovery"
	const wrong = "입력한 값이 맞지 않습니다. OTP와 인증번호를 다시 확인해 주세요."
	if form.Get("action") == "resend" {
		err := c.cfg.Keys.LoginResend(r.Context(), st.Ticket, src.String())
		switch {
		case keyclient.Unavailable(err):
			c.down(w, err)
		case keyclient.TooMany(err):
			c.codePage(w, http.StatusTooManyRequests, false, "인증번호를 더 보낼 수 없습니다. 처음부터 다시 로그인해 주세요.", "")
		case err != nil && !keyclient.Mismatch(err):
			c.web.Logf("login: %v", err)
			c.notice(w, http.StatusBadGateway, "지금은 처리할 수 없습니다", "인증번호를 다시 보내지 못했습니다. 잠시 뒤에 다시 시도해 주세요.")
		default:
			// Said either way: whether a mail went out says whether the
			// first step was right.
			c.codePage(w, http.StatusOK, false, "", "인증번호를 다시 보냈습니다. 앞서 받은 번호는 쓸 수 없습니다.")
		}
		return
	}
	mailCode, rc := strings.TrimSpace(form.Get("code")), ""
	if recovery {
		mailCode, rc = "", strings.TrimSpace(form.Get("recovery"))
	}
	if strings.TrimSpace(form.Get("otp")) == "" || (mailCode == "") == (rc == "") {
		c.codePage(w, http.StatusUnprocessableEntity, recovery, wrong, "")
		return
	}
	id, err := c.cfg.Keys.LoginFinish(r.Context(), st.Ticket, strings.TrimSpace(form.Get("otp")), mailCode, rc, src.String())
	switch {
	case keyclient.Unavailable(err):
		c.down(w, err)
		return
	case keyclient.Mismatch(err), keyclient.Invalid(err):
		c.codePage(w, http.StatusUnprocessableEntity, recovery, wrong, "")
		return
	case err != nil || id.Session == "":
		c.web.Logf("login: %v", err)
		c.notice(w, http.StatusBadGateway, "지금은 처리할 수 없습니다", "로그인을 처리하지 못했습니다. 잠시 뒤에 다시 시도해 주세요.")
		return
	}
	web.ClearState(w, cookieLogin)
	// The token means nothing outside the key node. It is kept from
	// scripts and from other sites, and sent over TLS only.
	http.SetCookie(w, &http.Cookie{Name: cookieSession, Value: id.Session, Path: "/", MaxAge: int(sessionCookieTime / time.Second),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, "/requests", http.StatusSeeOther)
}

func clearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: cookieSession, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func (c *Console) logout(w http.ResponseWriter, r *http.Request) {
	if ck, err := r.Cookie(cookieSession); err == nil && ck.Value != "" {
		if err := c.cfg.Keys.Logout(r.Context(), ck.Value); err != nil {
			// The browser forgets the session either way; the key node
			// ends it by itself after a quarter of an hour.
			c.web.Logf("logout: %v", err)
		}
	}
	clearSession(w)
	c.flash(w, r, "로그아웃했습니다.", false)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// who is the person a request is made for.
type who struct {
	keyclient.Identity
	p keyclient.Person
}

// person wraps a page that needs a login. The key node is asked about
// the session on every request; nothing about it is remembered here.
func (c *Console) person(h func(w http.ResponseWriter, r *http.Request, me who)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ck, err := r.Cookie(cookieSession)
		if err != nil || ck.Value == "" {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		src, _ := web.Source(r)
		p := keyclient.Person{Session: ck.Value, Source: src.String()}
		id, err := c.cfg.Keys.Session(r.Context(), p)
		switch {
		case keyclient.NoSession(err):
			c.loginAgain(w, r)
		case keyclient.Unavailable(err):
			c.down(w, err)
		case err != nil:
			c.web.Logf("session: %v", err)
			c.notice(w, http.StatusBadGateway, "지금은 처리할 수 없습니다", "로그인 상태를 확인하지 못했습니다. 잠시 뒤에 다시 시도해 주세요.")
		default:
			h(w, r, who{id, p})
		}
	}
}

// ---- the frame every console page has

type navItem struct {
	Label, Href string
	Built, On   bool
}

// The menus of the mockup, in its order. Those without an address are
// not built.
var areas = []navItem{{Label: "접속 통제", Href: "/requests"}, {Label: "키 관리"}, {Label: "시스템"}}

var menu = []navItem{{Label: "모니터링"}, {Label: "접속 승인"}, {Label: "세션 기록"}, {Label: "접근 정책"}, {Label: "금고"},
	{Label: "보안 점검"}, {Label: "로그 점검"}, {Label: "사용자 · 역할", Href: "/users"}, {Label: "계정 · 권한 결재", Href: "/requests"}, {Label: "방화벽"}}

type frame struct {
	view
	Who   string
	Areas []navItem
	Menu  []navItem
}

// frame is the frame of a page at the path. Every page built so far
// belongs to the first area.
func (c *Console) frame(title, path string, me who) frame {
	f := frame{view: c.view(title), Who: local(me.Email)}
	mark := func(items []navItem, path string) []navItem {
		out := make([]navItem, len(items))
		for i, it := range items {
			it.Built, it.On = it.Href != "", it.Href == path
			out[i] = it
		}
		return out
	}
	f.Areas, f.Menu = mark(areas, areas[0].Href), mark(menu, path)
	return f
}

// local is the part of a mail address before the @, as the screens show
// accounts.
func local(email string) string {
	l, _, _ := strings.Cut(email, "@")
	return l
}

var roleNames = map[string]string{"user": "장비 사용자", "operator": "운영자", "security": "보안 관리자", "key-admin": "키 관리자", "auditor": "감사자"}

func roleName(r string) string {
	if n, ok := roleNames[r]; ok {
		return n
	}
	return r
}

// roleOrder is the order the screens list roles in.
var roleOrder = []string{"user", "operator", "security", "key-admin", "auditor"}

func rolesText(roles []string) string {
	out := make([]string, 0, len(roles))
	for _, r := range roleOrder {
		if contains(roles, r) {
			out = append(out, roleName(r))
		}
	}
	for _, r := range roles {
		if !contains(roleOrder, r) {
			out = append(out, r)
		}
	}
	return strings.Join(out, " · ")
}

// maySee reports whether the person may see applications and accounts.
// The lists hold names, phone numbers and addresses: they are for those
// who decide, those who manage accounts and those who audit. The key
// node holds the rule; this only chooses what the page says.
func maySee(me who) bool {
	return me.Approver || me.Has("security") || me.Has("auditor")
}

// kv is one line of the summary on a confirmation page.
type kv struct {
	K, V string
	Mono bool
}

func (c *Console) clock(t time.Time) string { return t.In(c.cfg.Location).Format("01-02 15:04") }

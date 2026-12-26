// Package console is the management console: the pages approvers and
// administrators use, on a port only their own PCs reach.
//
// It follows the Login, Requests, Decide, Admins and UserAct boards of
// the mockup in design/mockup. Like the portal it decides nothing and
// keeps nothing. An OTP or a reason typed here goes to the key node and
// the answer is shown. Being logged in is a session the key node made
// and is asked about on every request (see signin). An approval is
// passed on
// with the session of the person who made it and the OTP they typed for
// it: this program cannot name an approver.
//
// Built so far: the login, the approvals of accounts and changes to
// them, the users and roles, the firewalls, and the certificates of the
// nodes. The other menus of the mockup are shown where they will be and
// cannot be pressed.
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
	"net/url"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/keyclient"
	"github.com/noainred/thedvc_kms/internal/signin"
	"github.com/noainred/thedvc_kms/internal/web"
	"github.com/noainred/thedvc_kms/internal/wording"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static/console.css
var consoleCSS []byte

// Keys is what the console asks of the key node.
type Keys interface {
	signin.Keys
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
	Firewalls(ctx context.Context, p keyclient.Person) ([]keyclient.Firewall, error)
	NodeCerts(ctx context.Context, p keyclient.Person) (keyclient.NodeCerts, error)
	Recovery(ctx context.Context, p keyclient.Person) (keyclient.Recovery, error)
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
	Limit web.Limit
}

// Console serves the pages.
type Console struct {
	cfg   Config
	web   *web.Server
	in    *signin.Server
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
	c.in, err = signin.New(signin.Config{Keys: cfg.Keys, Web: c.web, Name: "console", Home: "/requests", Render: c.loginPage, Refuse: c.notice})
	if err != nil {
		return nil, err
	}
	for _, name := range []string{signin.PageLogin, signin.PageCode} {
		t, err := template.ParseFS(templateFS, "templates/card.html")
		if err != nil {
			return nil, err
		}
		if c.pages[name], err = signin.Parse(t, name); err != nil {
			return nil, err
		}
	}
	for name, layout := range map[string]string{"decide": "card", "act": "card", "notice": "card", "requests": "frame", "users": "frame", "firewall": "frame", "certs": "frame", "recovery": "frame"} {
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
	c.in.Routes(mux)
	mux.HandleFunc("GET /requests", c.in.Page(c.requests))
	mux.HandleFunc("GET /requests/{id}/{act}", c.in.Page(c.decideForm))
	mux.HandleFunc("POST /requests/{id}/{act}", c.in.Page(c.decidePost))
	mux.HandleFunc("GET /users", c.in.Page(c.users))
	mux.HandleFunc("GET /firewall", c.in.Page(c.firewall))
	mux.HandleFunc("GET /certs", c.in.Page(c.certs))
	mux.HandleFunc("GET /recovery", c.in.Page(c.recovery))
	mux.HandleFunc("GET /users/{act}", c.in.Page(c.actForm))
	mux.HandleFunc("POST /users/{act}", c.in.Page(c.actPost))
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
	c.render(w, status, "notice", struct {
		view
		Head, Text, Back, BackLabel string
	}{c.view(head), head, text, "/requests", "관리 콘솔로 돌아가기"})
}

func (c *Console) form(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	return signin.Form(w, r, c.notice)
}

// takeFlash shows the line the request before this one left.
func (c *Console) takeFlash(w http.ResponseWriter, r *http.Request, v *view) {
	v.Error, v.Notice = c.in.TakeFlash(w, r)
}

// loginPage puts a page of the login into the console's frame.
func (c *Console) loginPage(w http.ResponseWriter, status int, page string, v signin.View) {
	d := struct {
		view
		Domain, PortalURL, LoginNote string
		Recovery                     bool
	}{c.view(v.Title), c.cfg.MailDomain, c.cfg.PortalURL,
		"계정 신청과 활성화는 포털에서 합니다. 관리 콘솔에는 관리 역할이나 결재 권한이 있는 계정이, 신청할 때 적은 IP의 PC에서만 로그인할 수 있습니다. 로그인과 결재는 모두 기록됩니다.", v.Recovery}
	d.Narrow, d.Error, d.Notice = true, v.Error, v.Notice
	c.render(w, status, page, d)
}

// who is the person a request is made for.
type who = signin.Person

// ---- the frame every console page has

type navItem struct {
	Label, Href string
	Built, On   bool
}

// The menus of the mockup, in its order. Those without an address are
// not built.
var areas = []navItem{{Label: "접속 통제", Href: "/requests"}, {Label: "키 관리", Href: "/certs"}, {Label: "시스템", Href: "/recovery"}}

var keyMenu = []navItem{{Label: "개요"}, {Label: "키"}, {Label: "봉인 · 백업"}, {Label: "호출자 · 정책"}, {Label: "인증서 · CA", Href: "/certs"}, {Label: "키 작업 승인"}}

var systemMenu = []navItem{{Label: "상태 · 알림"}, {Label: "복구", Href: "/recovery"}, {Label: "키 감사 로그"}, {Label: "설정"}, {Label: "업그레이드"}, {Label: "릴리스 서명"}}

var menu = []navItem{{Label: "모니터링"}, {Label: "접속 승인"}, {Label: "세션 기록"}, {Label: "접근 정책"}, {Label: "금고"},
	{Label: "보안 점검"}, {Label: "로그 점검"}, {Label: "사용자 · 역할", Href: "/users"}, {Label: "계정 · 권한 결재", Href: "/requests"}, {Label: "방화벽", Href: "/firewall"}}

type frame struct {
	view
	Who       string
	PortalURL string // where a person's own settings are
	Areas     []navItem
	Menu      []navItem
}

// frame is the frame of a page at the path.
func (c *Console) frame(title, path string, me who) frame {
	f := frame{view: c.view(title), Who: wording.Local(me.Email), PortalURL: c.cfg.PortalURL}
	mark := func(items []navItem, path string) []navItem {
		out := make([]navItem, len(items))
		for i, it := range items {
			it.Built, it.On = it.Href != "", it.Href == path
			out[i] = it
		}
		return out
	}
	area, m := areas[0], menu
	for i, of := range [][]navItem{keyMenu, systemMenu} {
		for _, it := range of {
			if it.Href == path {
				area, m = areas[i+1], of
			}
		}
	}
	f.Areas, f.Menu = mark(areas, area.Href), mark(m, path)
	return f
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

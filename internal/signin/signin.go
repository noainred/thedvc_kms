// Package signin is the way in that every page server with accounts has:
// the login in two steps, the session behind it, and the way out.
//
// It is one piece so that the portal, the management console and later
// the device pages cannot come to differ in it. It decides nothing. The
// key node answers whether a login is right, makes the session, and is
// asked about it on every request; the browser holds the session's token
// and this program holds nothing between two requests.
//
// What a page says never tells which part of a login was wrong, nor
// whether an address has an account.
//
// The pages follow the Login board of design/mockup.
package signin

import (
	"context"
	"embed"
	"errors"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/keyclient"
	"github.com/noainred/thedvc_kms/internal/web"
)

//go:embed templates/*.html
var templateFS embed.FS

// Keys is what a login asks of the key node.
type Keys interface {
	LoginStart(ctx context.Context, email, password, source string) (string, error)
	LoginResend(ctx context.Context, ticket, source string) error
	LoginFinish(ctx context.Context, ticket, otp, mailCode, recoveryCode, source string) (keyclient.Identity, error)
	Session(ctx context.Context, p keyclient.Person) (keyclient.Identity, error)
	Logout(ctx context.Context, session string) error
}

// The pages of this package, by the names Render is called with.
const (
	PageLogin = "login"
	PageCode  = "login2"
)

// View is what a page of this package shows, inside the frame of the
// server it belongs to. The template also reads .Domain (the company's
// mail domain), .PortalURL (where accounts are applied for; empty on the
// portal itself) and .LoginNote (who may log in here).
type View struct {
	Title         string
	Recovery      bool // the second step with a recovery code
	Error, Notice string
}

// Config is what a login is made from.
type Config struct {
	Keys Keys
	Web  *web.Server
	// Name tells the cookies of one server from those of another on the
	// same host: a browser does not keep cookies apart by port.
	Name string
	// Home is the page a login leads to.
	Home string
	// Render writes a page of this package in the server's own frame.
	Render func(w http.ResponseWriter, status int, page string, v View)
	// Refuse writes the server's page for what cannot be done.
	Refuse func(w http.ResponseWriter, status int, head, text string)
}

const (
	// The second step of a login has as long as the mail code is good.
	flowTime  = 5 * time.Minute
	flashTime = time.Minute
	// The cookie outlives no session: the key node ends one after eight
	// hours at the latest, and it is the key node that is asked.
	sessionTime = 8 * time.Hour
)

// Server serves the login.
type Server struct{ cfg Config }

// New checks the configuration.
func New(cfg Config) (*Server, error) {
	if cfg.Keys == nil || cfg.Web == nil || cfg.Render == nil || cfg.Refuse == nil {
		return nil, errors.New("signin: something it needs is missing")
	}
	if cfg.Name == "" || strings.Trim(cfg.Name, "abcdefghijklmnopqrstuvwxyz-") != "" {
		return nil, errors.New("signin: the name is for a cookie: lower-case letters and hyphens")
	}
	if !strings.HasPrefix(cfg.Home, "/") || strings.HasPrefix(cfg.Home, "//") {
		return nil, errors.New("signin: the page after a login is a path of this server")
	}
	return &Server{cfg}, nil
}

// Parse adds a page of this package to a frame.
func Parse(frame *template.Template, page string) (*template.Template, error) {
	return frame.ParseFS(templateFS, "templates/"+page+".html")
}

// SessionCookie, LoginCookie and FlashCookie name the cookies: the
// session's token, the ticket between the two steps, and the line the
// next page shows. The last two can be read by this process only.
func (s *Server) SessionCookie() string { return "__Host-dvc-" + s.cfg.Name }
func (s *Server) LoginCookie() string   { return s.SessionCookie() + "-login" }
func (s *Server) FlashCookie() string   { return s.SessionCookie() + "-flash" }

// Routes adds the login and the logout to a server's pages.
func (s *Server) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /login", s.loginForm)
	mux.HandleFunc("POST /login", s.loginPost)
	mux.HandleFunc("GET /login/code", s.codeForm)
	mux.HandleFunc("POST /login/code", s.codePost)
	mux.HandleFunc("POST /logout", s.logout)
}

// ---- answers

func (s *Server) form(w http.ResponseWriter, r *http.Request) (form map[string][]string, ok bool) {
	return Form(w, r, s.cfg.Refuse)
}

// Form reads a posted form, or says that it is not one.
func Form(w http.ResponseWriter, r *http.Request, refuse func(w http.ResponseWriter, status int, head, text string)) (map[string][]string, bool) {
	form, status := web.Form(r)
	switch status {
	case 0:
		return form, true
	case http.StatusUnsupportedMediaType:
		refuse(w, status, "요청을 받을 수 없습니다", "화면의 양식으로 보낸 요청만 받습니다.")
	default:
		refuse(w, status, "요청을 받을 수 없습니다", "보낸 내용을 읽을 수 없습니다. 처음부터 다시 시도해 주세요.")
	}
	return nil, false
}

func value(form map[string][]string, name string) string {
	if v := form[name]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func (s *Server) down(w http.ResponseWriter, err error) {
	s.cfg.Web.Logf("the key node: %v", err)
	s.cfg.Refuse(w, http.StatusServiceUnavailable, "지금은 처리할 수 없습니다", "키 노드가 응답하지 않거나 봉인돼 있습니다. 잠시 뒤에 다시 시도해 주세요.")
}

// Again sends a person whose session ended to the login page.
func (s *Server) Again(w http.ResponseWriter, r *http.Request) {
	s.clearSession(w)
	s.Back(w, r, "/login", "로그인 시간이 끝났습니다. 다시 로그인해 주세요.", true)
}

// Failed is the answer to an error of the key node a page has no words
// of its own for. what names the step in the log; text is for the page.
func (s *Server) Failed(w http.ResponseWriter, r *http.Request, what, text string, err error) {
	switch {
	case keyclient.NoSession(err):
		s.Again(w, r)
	case keyclient.Unavailable(err):
		s.down(w, err)
	case keyclient.Denied(err):
		s.cfg.Web.Logf("%s: %v", what, err)
		s.cfg.Refuse(w, http.StatusForbidden, "볼 수 없습니다", "이 계정의 역할로는 할 수 없는 일입니다. 거부한 기록은 감사 로그에 남습니다.")
	default:
		s.cfg.Web.Logf("%s: %v", what, err)
		s.cfg.Refuse(w, http.StatusBadGateway, "지금은 처리할 수 없습니다", text)
	}
}

type flash struct {
	Text string `json:"t"`
	Bad  bool   `json:"b,omitempty"`
}

// Back sends the browser to a page, with a line for it to show: what
// the request before it did.
func (s *Server) Back(w http.ResponseWriter, r *http.Request, to, text string, bad bool) {
	if err := s.cfg.Web.SetState(w, r, s.FlashCookie(), flash{text, bad}, flashTime); err != nil {
		s.cfg.Web.Logf("flash: %v", err)
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// TakeFlash returns the line left for this page, once: as an error or as
// a notice.
func (s *Server) TakeFlash(w http.ResponseWriter, r *http.Request) (errText, notice string) {
	var f flash
	if !s.cfg.Web.State(r, s.FlashCookie(), &f) {
		return "", ""
	}
	web.ClearState(w, s.FlashCookie())
	if f.Bad {
		return f.Text, ""
	}
	return "", f.Text
}

// ---- the two steps

type ticket struct {
	Ticket string `json:"t"`
}

func (s *Server) loginPage(w http.ResponseWriter, status int, errText, notice string) {
	s.cfg.Render(w, status, PageLogin, View{Title: "로그인", Error: errText, Notice: notice})
}

func (s *Server) loginForm(w http.ResponseWriter, r *http.Request) {
	errText, notice := s.TakeFlash(w, r)
	s.loginPage(w, http.StatusOK, errText, notice)
}

func (s *Server) loginPost(w http.ResponseWriter, r *http.Request) {
	form, ok := s.form(w, r)
	if !ok {
		return
	}
	src, _ := web.Source(r)
	// Whatever was typed, the key node answers with a ticket and the
	// next page is shown: this page never says whether the address has
	// an account or the password was right.
	tk, err := s.cfg.Keys.LoginStart(r.Context(), value(form, "email"), value(form, "password"), src.String())
	switch {
	case keyclient.Unavailable(err):
		s.down(w, err)
		return
	case keyclient.TooMany(err):
		s.loginPage(w, http.StatusTooManyRequests, "이 PC에서 끝내지 못한 로그인이 너무 많습니다. 15분 뒤에 다시 시도해 주세요.", "")
		return
	case err != nil:
		s.cfg.Web.Logf("login: %v", err)
		s.cfg.Refuse(w, http.StatusBadGateway, "지금은 처리할 수 없습니다", "로그인을 처리하지 못했습니다. 잠시 뒤에 다시 시도해 주세요.")
		return
	}
	if err := s.cfg.Web.SetState(w, r, s.LoginCookie(), ticket{tk}, flowTime); err != nil {
		s.cfg.Web.Logf("login: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/login/code", http.StatusSeeOther)
}

func (s *Server) codePage(w http.ResponseWriter, status int, recovery bool, errText, notice string) {
	s.cfg.Render(w, status, PageCode, View{Title: "2단계 인증", Recovery: recovery, Error: errText, Notice: notice})
}

func (s *Server) codeForm(w http.ResponseWriter, r *http.Request) {
	var st ticket
	if !s.cfg.Web.State(r, s.LoginCookie(), &st) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.codePage(w, http.StatusOK, r.URL.Query().Get("with") == "recovery", "", "")
}

func (s *Server) codePost(w http.ResponseWriter, r *http.Request) {
	form, ok := s.form(w, r)
	if !ok {
		return
	}
	var st ticket
	if !s.cfg.Web.State(r, s.LoginCookie(), &st) {
		s.Back(w, r, "/login", "로그인 시간이 지났습니다. 처음부터 다시 해 주세요.", true)
		return
	}
	src, _ := web.Source(r)
	recovery := value(form, "with") == "recovery"
	const wrong = "입력한 값이 맞지 않습니다. OTP와 인증번호를 다시 확인해 주세요."
	if value(form, "action") == "resend" {
		err := s.cfg.Keys.LoginResend(r.Context(), st.Ticket, src.String())
		switch {
		case keyclient.Unavailable(err):
			s.down(w, err)
		case keyclient.TooMany(err):
			s.codePage(w, http.StatusTooManyRequests, false, "인증번호를 더 보낼 수 없습니다. 처음부터 다시 로그인해 주세요.", "")
		case err != nil && !keyclient.Mismatch(err):
			s.cfg.Web.Logf("login: %v", err)
			s.cfg.Refuse(w, http.StatusBadGateway, "지금은 처리할 수 없습니다", "인증번호를 다시 보내지 못했습니다. 잠시 뒤에 다시 시도해 주세요.")
		default:
			// Said either way: whether a mail went out says whether the
			// first step was right.
			s.codePage(w, http.StatusOK, false, "", "인증번호를 다시 보냈습니다. 앞서 받은 번호는 쓸 수 없습니다.")
		}
		return
	}
	otp, mailCode, rc := strings.TrimSpace(value(form, "otp")), strings.TrimSpace(value(form, "code")), ""
	if recovery {
		mailCode, rc = "", strings.TrimSpace(value(form, "recovery"))
	}
	if otp == "" || (mailCode == "") == (rc == "") {
		s.codePage(w, http.StatusUnprocessableEntity, recovery, wrong, "")
		return
	}
	id, err := s.cfg.Keys.LoginFinish(r.Context(), st.Ticket, otp, mailCode, rc, src.String())
	switch {
	case keyclient.Unavailable(err):
		s.down(w, err)
		return
	case keyclient.Mismatch(err), keyclient.Invalid(err):
		s.codePage(w, http.StatusUnprocessableEntity, recovery, wrong, "")
		return
	case err != nil || id.Session == "":
		s.cfg.Web.Logf("login: %v", err)
		s.cfg.Refuse(w, http.StatusBadGateway, "지금은 처리할 수 없습니다", "로그인을 처리하지 못했습니다. 잠시 뒤에 다시 시도해 주세요.")
		return
	}
	web.ClearState(w, s.LoginCookie())
	// The token means nothing outside the key node. It is kept from
	// scripts and from other sites, and sent over TLS only.
	http.SetCookie(w, &http.Cookie{Name: s.SessionCookie(), Value: id.Session, Path: "/", MaxAge: int(sessionTime / time.Second),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.Redirect(w, r, s.cfg.Home, http.StatusSeeOther)
}

func (s *Server) clearSession(w http.ResponseWriter) { web.ClearState(w, s.SessionCookie()) }

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if ck, err := r.Cookie(s.SessionCookie()); err == nil && keyclient.SessionLike(ck.Value) {
		if err := s.cfg.Keys.Logout(r.Context(), ck.Value); err != nil {
			// The browser forgets the session either way; the key node
			// ends it by itself after a quarter of an hour.
			s.cfg.Web.Logf("logout: %v", err)
		}
	}
	s.clearSession(w)
	s.Back(w, r, "/login", "로그아웃했습니다.", false)
}

// ---- who is asking

// Person is who a request comes from, as the key node says.
type Person struct {
	keyclient.Identity
	Key keyclient.Person // for the calls made on their behalf
}

// Page wraps a page that needs a login. The key node is asked about the
// session on every request; nothing about it is remembered here.
func (s *Server) Page(h func(w http.ResponseWriter, r *http.Request, me Person)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ck, err := r.Cookie(s.SessionCookie())
		if err != nil || ck.Value == "" {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if !keyclient.SessionLike(ck.Value) {
			s.Again(w, r)
			return
		}
		src, _ := web.Source(r)
		p := keyclient.Person{Session: ck.Value, Source: src.String()}
		id, err := s.cfg.Keys.Session(r.Context(), p)
		switch {
		case keyclient.NoSession(err):
			s.Again(w, r)
		case keyclient.Unavailable(err):
			s.down(w, err)
		case err != nil:
			s.cfg.Web.Logf("session: %v", err)
			s.cfg.Refuse(w, http.StatusBadGateway, "지금은 처리할 수 없습니다", "로그인 상태를 확인하지 못했습니다. 잠시 뒤에 다시 시도해 주세요.")
		default:
			s.cfg.Web.Known(r)
			h(w, r, Person{id, p})
		}
	}
}

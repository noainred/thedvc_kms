// Package web is what the page servers of the product have in common:
// the portal and the management console. It holds no pages. It holds
// the rules every page is served under, so that there is one copy of
// them:
//
//   - who is asking is the address of the connection, never a header;
//   - a page may load one kind of thing, style sheets and fonts this
//     server serves itself, and may run no script;
//   - a form sent from another site is refused before it is read;
//   - one address may send only so many forms;
//   - state kept in the browser between two pages is sealed with a key
//     that lives only in this process, and is bound to its use, to the
//     address it was given to and to a time;
//   - the log holds address, path and outcome, and nothing that was
//     typed.
package web

import (
	"bytes"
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
	"io"
	"log"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/noainred/thedvc_kms/internal/listen"
)

//go:embed static/ui.css static/fonts/*.woff2
var staticFS embed.FS

// MaxForm is the longest form a page server reads.
const MaxForm = 16 << 10

// Options is what a page server is made from.
type Options struct {
	// Name stands at the start of every log line: "portal", "console".
	Name string
	// Styles are style sheets of the server's own, by file name, served
	// next to the common one under /static/.
	Styles map[string][]byte
	// FormAction lists the other origins a form on a page may be sent
	// to, as "https://host:port". Usually none.
	FormAction []string
	// Refuse writes the page for a request that is turned away before it
	// reaches a page: too many forms, a form from another site.
	Refuse func(w http.ResponseWriter, status int, head, text string)

	Now   func() time.Time
	Rand  io.Reader
	Logf  func(format string, args ...any)
	Limit Limit // nil: the limiter of this package
}

// Limit is what bounds how much one address may ask for. See Limiter.
type Limit interface {
	Form(netip.Addr) bool
	Page(netip.Addr) bool
	Begin(netip.Addr) (done func(), ok bool)
	Known(netip.Addr)
}

// Server is the common part of a page server.
type Server struct {
	o      Options
	aead   cipher.AEAD
	static map[string]asset
	policy string

	mu      sync.Mutex
	refused int       // requests turned away since the last line about them
	told    time.Time // when that was
}

type asset struct {
	raw         []byte
	ctype, etag string
}

// New makes the common part. The key that seals state in the browser is
// made here and lives only in this process: after a restart, a person in
// the middle of a flow starts that flow again.
func New(o Options) (*Server, error) {
	if strings.TrimSpace(o.Name) == "" || o.Refuse == nil {
		return nil, errors.New("web: a page server needs a name and a page for what it turns away")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Rand == nil {
		o.Rand = rand.Reader
	}
	if o.Logf == nil {
		o.Logf = log.Printf
	}
	if o.Limit == nil {
		o.Limit = NewLimiter(o.Now)
	}
	s := &Server{o: o, static: map[string]asset{}}
	key := make([]byte, 32)
	if _, err := io.ReadFull(o.Rand, key); err != nil {
		return nil, fmt.Errorf("web: no random key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if s.aead, err = cipher.NewGCM(block); err != nil {
		return nil, err
	}
	// The files a page loads are these and no others.
	add := func(name, ctype string, raw []byte) {
		sum := sha256.Sum256(raw)
		s.static["/static/"+name] = asset{raw: raw, ctype: ctype, etag: `"` + hex.EncodeToString(sum[:8]) + `"`}
	}
	for name, ctype := range map[string]string{
		"ui.css":                    "text/css; charset=utf-8",
		"fonts/NotoSansKR.woff2":    "font/woff2",
		"fonts/JetBrainsMono.woff2": "font/woff2",
	} {
		raw, err := staticFS.ReadFile("static/" + name)
		if err != nil {
			return nil, err
		}
		add(name, ctype, raw)
	}
	for name, raw := range o.Styles {
		if !strings.HasSuffix(name, ".css") || strings.ContainsAny(name, "/\\") || name == "ui.css" {
			return nil, fmt.Errorf("web: %q is not a name for a style sheet", name)
		}
		add(name, "text/css; charset=utf-8", raw)
	}
	action := "'self'"
	for _, origin := range o.FormAction {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "https" || u.Host == "" || origin != "https://"+u.Host {
			return nil, fmt.Errorf("web: %q is not an https origin", origin)
		}
		action += " " + origin
	}
	s.policy = "default-src 'none'; style-src 'self'; font-src 'self'; form-action " + action +
		"; frame-ancestors 'none'; base-uri 'none'"
	return s, nil
}

// Now is the server's clock.
func (s *Server) Now() time.Time { return s.o.Now() }

// Logf writes a log line with the server's name in front.
func (s *Server) Logf(format string, args ...any) {
	s.o.Logf(s.o.Name+": "+format, args...)
}

// Known says that the request is from somebody who is logged in: what
// others at the network do is not to be in their way.
func (s *Server) Known(r *http.Request) {
	if src, ok := Source(r); ok {
		s.o.Limit.Known(src)
	}
	listen.Vouch(r.Context())
}

// tellEvery is how often a line says that requests are turned away.
const tellEvery = time.Minute

// turnedAway writes a line for the first request that is turned away and
// then counts them: whoever sends them without end must not fill the log.
func (s *Server) turnedAway(src netip.Addr, r *http.Request, status int) {
	s.mu.Lock()
	s.refused++
	now, n := s.o.Now(), s.refused
	if !s.told.IsZero() && now.Sub(s.told) < tellEvery {
		s.mu.Unlock()
		return
	}
	s.refused, s.told = 0, now
	s.mu.Unlock()
	if n == 1 {
		s.Logf("%s %s %s %d turned away", src, r.Method, Path(r), status)
		return
	}
	s.Logf("%s %s %s %d turned away, and %d more since the last line like this", src, r.Method, Path(r), status, n-1)
}

// Static serves the files a page may load. Anything else is not found.
func (s *Server) Static(w http.ResponseWriter, r *http.Request) {
	a, ok := s.static[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("Content-Type", a.ctype)
	w.Header().Set("ETag", a.etag)
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(a.raw))
}

// Handler puts the rules in front of the pages. It expects to be served
// over TLS, directly.
func (s *Server) Handler(pages http.Handler) http.Handler {
	guard := http.NewCrossOriginProtection()
	tooMany := func(w http.ResponseWriter) {
		w.Header().Set("Retry-After", "60")
		s.o.Refuse(w, http.StatusTooManyRequests, "요청이 너무 많습니다", "같은 PC에서 보낸 요청이 너무 많습니다. 잠시 뒤에 다시 시도해 주세요.")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := s.o.Now()
		rec := &recorder{ResponseWriter: w, status: http.StatusOK}
		h := w.Header()
		h.Set("Content-Security-Policy", s.policy)
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
		h.Set("Cache-Control", "no-store")
		src, ok := Source(r)
		line := true
		away := func(answer func()) {
			answer()
			s.turnedAway(src, r, rec.status)
			line = false
		}
		switch {
		case !ok:
			// Who is asking cannot be told: nothing is served.
			away(func() { http.Error(rec, "bad request", http.StatusBadRequest) })
		case r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodPost:
			h.Set("Allow", "GET, HEAD, POST")
			away(func() { http.Error(rec, "method not allowed", http.StatusMethodNotAllowed) })
		case guard.Check(r) != nil:
			// Before anything is counted: a page on another site must not
			// be able to use up what the person at this PC may send.
			away(func() {
				s.o.Refuse(rec, http.StatusForbidden, "요청을 받을 수 없습니다", "이 화면에서 직접 보낸 요청만 받습니다. 주소창에 주소를 넣고 다시 시작해 주세요.")
			})
		case s.isStatic(r):
			// Not worth a line either: it says nothing about anybody.
			pages.ServeHTTP(rec, r)
			line = false
		case r.Method == http.MethodPost && !s.o.Limit.Form(src), r.Method != http.MethodPost && !s.o.Limit.Page(src):
			away(func() { tooMany(rec) })
		default:
			done, ok := s.o.Limit.Begin(src)
			if !ok {
				away(func() { tooMany(rec) })
				break
			}
			defer done()
			r.Body = http.MaxBytesReader(rec, r.Body, MaxForm)
			pages.ServeHTTP(rec, r)
		}
		if !line {
			return
		}
		s.Logf("%s %s %s %d %s", src, r.Method, Path(r), rec.status, s.o.Now().Sub(start).Round(time.Millisecond))
	})
}

// isStatic reports a request for a file that comes with the program: it
// asks nothing of anybody.
func (s *Server) isStatic(r *http.Request) bool {
	_, ok := s.static[r.URL.Path]
	return ok && r.Method != http.MethodPost
}

// Path is the path of a request as a log can hold it: in the form it was
// sent, where a line break is %0A and not the start of a line somebody
// made up, and not longer than any page's. A query or a body is never
// written down.
func Path(r *http.Request) string {
	const most = 200
	p := r.URL.EscapedPath()
	if len(p) > most {
		p = p[:most] + "..."
	}
	return p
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

// Source is the address of the connection.
func Source(r *http.Request) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap(), true
}

// Form reads a posted form. A body that is not a form, or is too long,
// is refused: the status says how, and it is 0 for a form that was read.
func Form(r *http.Request) (url.Values, int) {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/x-www-form-urlencoded" {
		return nil, http.StatusUnsupportedMediaType
	}
	if err := r.ParseForm(); err != nil {
		return nil, http.StatusBadRequest
	}
	return r.PostForm, 0
}

// ---- state in the browser, in a cookie only this process can read

type sealed struct {
	Exp int64           `json:"e"`
	IP  string          `json:"i"`
	V   json.RawMessage `json:"v"`
}

// SetState gives the browser a piece of state. The cookie is bound to
// its name, to the address it was given to, and to a time.
func (s *Server) SetState(w http.ResponseWriter, r *http.Request, name string, v any, ttl time.Duration) error {
	src, ok := Source(r)
	if !ok {
		return errors.New("web: no source address")
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(sealed{Exp: s.o.Now().Add(ttl).Unix(), IP: src.String(), V: raw})
	if err != nil {
		return err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(s.o.Rand, nonce); err != nil {
		return err
	}
	value := base64.RawURLEncoding.EncodeToString(s.aead.Seal(nonce, nonce, plain, []byte(name)))
	if len(value) > 3500 {
		return errors.New("web: the state is too long for a cookie")
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: int(ttl / time.Second),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return nil
}

// State reads a piece of state back. Anything wrong with the cookie
// (made by someone else, for another use, out of time, from another
// address) is the same as no cookie.
func (s *Server) State(r *http.Request, name string, v any) bool {
	c, err := r.Cookie(name)
	if err != nil {
		return false
	}
	// Strict: a value has one spelling. Without it the unused bits of the
	// last character could differ and the cookie would still be read.
	raw, err := base64.RawURLEncoding.Strict().DecodeString(c.Value)
	if err != nil || len(raw) < s.aead.NonceSize() {
		return false
	}
	n := s.aead.NonceSize()
	plain, err := s.aead.Open(nil, raw[:n], raw[n:], []byte(name))
	if err != nil {
		return false
	}
	var box sealed
	if json.Unmarshal(plain, &box) != nil {
		return false
	}
	src, ok := Source(r)
	if !ok || box.IP != src.String() || !s.o.Now().Before(time.Unix(box.Exp, 0)) {
		return false
	}
	return json.Unmarshal(box.V, v) == nil
}

// ClearState takes a cookie back.
func ClearState(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

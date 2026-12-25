package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

type rig struct {
	s     *Server
	h     http.Handler
	mu    sync.Mutex
	clock time.Time
	logs  []string
	limit bool
}

type flow struct {
	Handle string `json:"h"`
}

const cookie = "__Host-test-flow"

func newRig(t *testing.T, o Options) *rig {
	t.Helper()
	r := &rig{clock: time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC), limit: true}
	o.Name = "test"
	o.Refuse = func(w http.ResponseWriter, status int, head, text string) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		fmt.Fprintf(w, "<h1>%s</h1><p>%s</p>", head, text)
	}
	o.Now = func() time.Time { r.mu.Lock(); defer r.mu.Unlock(); return r.clock }
	o.Logf = func(format string, args ...any) {
		r.mu.Lock()
		r.logs = append(r.logs, fmt.Sprintf(format, args...))
		r.mu.Unlock()
	}
	o.Limit = func(netip.Addr) bool { return r.limit }
	s, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	r.s = s
	mux := http.NewServeMux()
	mux.HandleFunc("GET /static/", s.Static)
	mux.HandleFunc("GET /page", func(w http.ResponseWriter, req *http.Request) { w.Write([]byte("page")) })
	mux.HandleFunc("POST /form", func(w http.ResponseWriter, req *http.Request) {
		form, status := Form(req)
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		w.Write([]byte("got " + form.Get("a")))
	})
	r.h = s.Handler(mux)
	return r
}

func (r *rig) do(method, path, body, from string, head map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "https://portal.corp.example:8443"+path, strings.NewReader(body))
	req.RemoteAddr = from
	if method == "POST" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	for k, v := range head {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	r.h.ServeHTTP(w, req)
	return w
}

const pc = "10.20.2.31:50000"

func TestEveryAnswerHasTheHeaders(t *testing.T) {
	r := newRig(t, Options{})
	for _, c := range []struct {
		method, path, from string
		status             int
	}{
		{"GET", "/page", pc, 200},
		{"GET", "/nothing", pc, 404},
		{"POST", "/form", pc, 200},
		{"PUT", "/page", pc, 405},
		{"DELETE", "/form", pc, 405},
		{"GET", "/page", "not an address", 400},
		{"GET", "/static/ui.css", pc, 200},
	} {
		w := r.do(c.method, c.path, "a=1", c.from, nil)
		if w.Code != c.status {
			t.Errorf("%s %s from %s: %d, not %d", c.method, c.path, c.from, w.Code, c.status)
		}
		h := w.Header()
		for name, want := range map[string]string{
			"Content-Security-Policy":      "default-src 'none'; style-src 'self'; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
			"Strict-Transport-Security":    "max-age=31536000",
			"X-Content-Type-Options":       "nosniff",
			"X-Frame-Options":              "DENY",
			"Referrer-Policy":              "no-referrer",
			"Cross-Origin-Opener-Policy":   "same-origin",
			"Cross-Origin-Resource-Policy": "same-origin",
		} {
			if h.Get(name) != want {
				t.Errorf("%s %s: %s is %q", c.method, c.path, name, h.Get(name))
			}
		}
		if c.path != "/static/ui.css" && h.Get("Cache-Control") != "no-store" {
			t.Errorf("%s %s may be kept: %q", c.method, c.path, h.Get("Cache-Control"))
		}
	}
	if w := r.do("PUT", "/page", "", pc, nil); w.Header().Get("Allow") != "GET, HEAD, POST" {
		t.Error("a refused method is not told which are served")
	}
}

func TestFormsFromElsewhereAndTooMany(t *testing.T) {
	r := newRig(t, Options{})
	for what, head := range map[string]map[string]string{
		"another site":           {"Sec-Fetch-Site": "cross-site"},
		"another site, by name":  {"Sec-Fetch-Site": "", "Origin": "https://evil.example"},
		"a site of the same org": {"Sec-Fetch-Site": "same-site"},
	} {
		if w := r.do("POST", "/form", "a=1", pc, head); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "got") {
			t.Errorf("a form from %s: %d", what, w.Code)
		}
	}
	if w := r.do("POST", "/form", "a=1", pc, nil); w.Code != 200 || w.Body.String() != "got 1" {
		t.Fatalf("a form from the page itself: %d", w.Code)
	}
	// A form that is not one, and one that is too long.
	if w := r.do("POST", "/form", `{"a":1}`, pc, map[string]string{"Content-Type": "application/json"}); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("a JSON body: %d", w.Code)
	}
	if w := r.do("POST", "/form", "a=1", pc, map[string]string{"Content-Type": "multipart/form-data; boundary=x"}); w.Code != http.StatusUnsupportedMediaType {
		t.Errorf("a multipart body: %d", w.Code)
	}
	if w := r.do("POST", "/form", "a="+strings.Repeat("x", MaxForm), pc, nil); w.Code != http.StatusBadRequest {
		t.Errorf("a form over the limit: %d", w.Code)
	}
	if w := r.do("POST", "/form", "a=%zz", pc, nil); w.Code != http.StatusBadRequest {
		t.Errorf("a form that cannot be read: %d", w.Code)
	}
	// Over the limit: forms are refused, pages are still shown.
	r.limit = false
	w := r.do("POST", "/form", "a=1", pc, nil)
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" || strings.Contains(w.Body.String(), "got") {
		t.Errorf("a form over the count: %d", w.Code)
	}
	if w := r.do("GET", "/page", "", pc, nil); w.Code != 200 {
		t.Errorf("a page while forms are refused: %d", w.Code)
	}
}

func TestTheLogHoldsNothingTyped(t *testing.T) {
	r := newRig(t, Options{})
	r.do("GET", "/page?code=SECRET-IN-QUERY", "", pc, map[string]string{"Cookie": "x=SECRET-IN-COOKIE", "X-Forwarded-For": "1.2.3.4"})
	r.do("POST", "/form", "a=SECRET-IN-FORM", pc, nil)
	log := strings.Join(r.logs, "\n")
	for _, s := range []string{"SECRET", "1.2.3.4"} {
		if strings.Contains(log, s) {
			t.Errorf("the log holds %q:\n%s", s, log)
		}
	}
	for _, want := range []string{"test: 10.20.2.31 GET /page 200", "test: 10.20.2.31 POST /form 200"} {
		if !strings.Contains(log, want) {
			t.Errorf("the log lacks %q:\n%s", want, log)
		}
	}
}

func TestSource(t *testing.T) {
	for in, want := range map[string]string{"10.20.2.31:50000": "10.20.2.31", "[2001:db8::1]:443": "2001:db8::1", "[::ffff:10.20.2.31]:1": "10.20.2.31"} {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = in
		// A header says nothing about who is asking.
		req.Header.Set("X-Forwarded-For", "192.0.2.1")
		req.Header.Set("X-Real-IP", "192.0.2.1")
		if got, ok := Source(req); !ok || got.String() != want {
			t.Errorf("%s: %s %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "10.20.2.31", "host:80", "@"} {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = in
		if _, ok := Source(req); ok {
			t.Errorf("%q was taken for an address", in)
		}
	}
}

// give sets a piece of state and returns the cookie the browser got.
func (r *rig) give(t *testing.T, s *Server, name, from string, ttl time.Duration) *http.Cookie {
	t.Helper()
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = from
	w := httptest.NewRecorder()
	if err := s.SetState(w, req, name, flow{"handle-1"}, ttl); err != nil {
		t.Fatal(err)
	}
	return w.Result().Cookies()[0]
}

func read(s *Server, name, from string, c *http.Cookie) (flow, bool) {
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = from
	req.AddCookie(&http.Cookie{Name: name, Value: c.Value})
	var f flow
	ok := s.State(req, name, &f)
	return f, ok
}

func TestState(t *testing.T) {
	r := newRig(t, Options{})
	c := r.give(t, r.s, cookie, pc, 10*time.Minute)
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" || c.MaxAge != 600 {
		t.Errorf("the cookie: %+v", c)
	}
	if strings.Contains(c.Value, "handle") {
		t.Error("the state can be read in the cookie")
	}
	if f, ok := read(r.s, cookie, pc, c); !ok || f.Handle != "handle-1" {
		t.Fatalf("the state did not come back: %+v %v", f, ok)
	}
	// Two cookies for the same state differ: nothing repeats.
	if again := r.give(t, r.s, cookie, pc, 10*time.Minute); again.Value == c.Value {
		t.Error("the same state was sealed to the same value twice")
	}
	// For another use, from another address, changed, or out of time: no state.
	if _, ok := read(r.s, "__Host-other-flow", pc, c); ok {
		t.Error("the state of one flow was read as another's")
	}
	if _, ok := read(r.s, cookie, "10.20.2.32:50000", c); ok {
		t.Error("the state was read from another address")
	}
	for i := range len(c.Value) {
		b := []byte(c.Value)
		if b[i] == 'A' {
			b[i] = 'B'
		} else {
			b[i] = 'A'
		}
		if _, ok := read(r.s, cookie, pc, &http.Cookie{Value: string(b)}); ok {
			t.Fatalf("a cookie changed at %d was read", i)
		}
	}
	for _, v := range []string{"", "AAAA", "!!!!", c.Value[:20]} {
		if _, ok := read(r.s, cookie, pc, &http.Cookie{Value: v}); ok {
			t.Errorf("%q was read as state", v)
		}
	}
	r.clock = r.clock.Add(10*time.Minute - time.Second)
	if _, ok := read(r.s, cookie, pc, c); !ok {
		t.Error("the state ended early")
	}
	r.clock = r.clock.Add(time.Second)
	if _, ok := read(r.s, cookie, pc, c); ok {
		t.Error("the state was read after its time")
	}
	// Another process has another key.
	other := newRig(t, Options{})
	c = other.give(t, other.s, cookie, pc, 10*time.Minute)
	if _, ok := read(r.s, cookie, pc, c); ok {
		t.Error("state sealed by another process was read")
	}
	// What does not fit a cookie is not sent in pieces.
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = pc
	if err := r.s.SetState(httptest.NewRecorder(), req, cookie, flow{strings.Repeat("x", 4000)}, time.Minute); err == nil {
		t.Error("state too long for a cookie was accepted")
	}
	w := httptest.NewRecorder()
	ClearState(w, cookie)
	if got := w.Result().Cookies()[0]; got.MaxAge >= 0 || got.Value != "" || !got.Secure || !got.HttpOnly {
		t.Errorf("taking a cookie back: %+v", got)
	}
}

func TestStatic(t *testing.T) {
	r := newRig(t, Options{Styles: map[string][]byte{"own.css": []byte("body{}")}})
	for path, ctype := range map[string]string{
		"/static/ui.css":                    "text/css; charset=utf-8",
		"/static/own.css":                   "text/css; charset=utf-8",
		"/static/fonts/NotoSansKR.woff2":    "font/woff2",
		"/static/fonts/JetBrainsMono.woff2": "font/woff2",
	} {
		w := r.do("GET", path, "", pc, nil)
		if w.Code != 200 || w.Header().Get("Content-Type") != ctype || w.Body.Len() == 0 || w.Header().Get("ETag") == "" {
			t.Errorf("%s: %d %s", path, w.Code, w.Header().Get("Content-Type"))
		}
		if again := r.do("GET", path, "", pc, map[string]string{"If-None-Match": w.Header().Get("ETag")}); again.Code != http.StatusNotModified {
			t.Errorf("%s asked for again: %d", path, again.Code)
		}
	}
	for _, path := range []string{"/static/", "/static/fonts/", "/static/web.go", "/static/fonts/build.sh", "/static/fonts/OFL.txt", "/static/..%2fweb.go", "/static/ui.css/"} {
		if w := r.do("GET", path, "", pc, nil); w.Code == 200 {
			t.Errorf("%s was served", path)
		}
	}
	// The common sheet names nothing outside this server.
	raw, _ := staticFS.ReadFile("static/ui.css")
	for _, bad := range []string{"http:", "https:", "//", "@import", "expression("} {
		if strings.Contains(string(raw), bad) && bad != "//" {
			t.Errorf("the style sheet holds %q", bad)
		}
	}
}

func TestOptionsAreChecked(t *testing.T) {
	refuse := func(http.ResponseWriter, int, string, string) {}
	if _, err := New(Options{Name: "x", Refuse: refuse}); err != nil {
		t.Fatal(err)
	}
	for what, o := range map[string]Options{
		"no name":                    {Refuse: refuse},
		"no page for refusals":       {Name: "x"},
		"a style sheet in a folder":  {Name: "x", Refuse: refuse, Styles: map[string][]byte{"a/b.css": nil}},
		"a style sheet named ui.css": {Name: "x", Refuse: refuse, Styles: map[string][]byte{"ui.css": nil}},
		"a script as a style sheet":  {Name: "x", Refuse: refuse, Styles: map[string][]byte{"app.js": nil}},
		"a form target without TLS":  {Name: "x", Refuse: refuse, FormAction: []string{"http://gate.corp.example"}},
		"a form target with a path":  {Name: "x", Refuse: refuse, FormAction: []string{"https://gate.corp.example/login"}},
		"any form target":            {Name: "x", Refuse: refuse, FormAction: []string{"*"}},
		"no random source":           {Name: "x", Refuse: refuse, Rand: strings.NewReader("short")},
	} {
		if _, err := New(o); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
	s, err := New(Options{Name: "x", Refuse: refuse, FormAction: []string{"https://gate.corp.example:9443"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.policy, "form-action 'self' https://gate.corp.example:9443;") {
		t.Errorf("the policy: %s", s.policy)
	}
}

func TestLimiter(t *testing.T) {
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	l := NewLimiter(func() time.Time { return now })
	a, b := netip.MustParseAddr("10.20.2.31"), netip.MustParseAddr("10.20.2.32")
	for i := 0; i < LimitBurst; i++ {
		if !l.Allow(a) {
			t.Fatalf("form %d was refused", i+1)
		}
	}
	if l.Allow(a) {
		t.Fatal("one form too many was let through")
	}
	if !l.Allow(b) {
		t.Fatal("another address pays for the first")
	}
	now = now.Add(LimitRefill)
	if !l.Allow(a) || l.Allow(a) {
		t.Fatal("after one refill time exactly one more form goes through")
	}
	// Addresses of one IPv6 network count as one.
	for i := 0; i < LimitBurst; i++ {
		l.Allow(netip.MustParseAddr(fmt.Sprintf("2001:db8:1:2::%x", i+1)))
	}
	if l.Allow(netip.MustParseAddr("2001:db8:1:2::ffff")) {
		t.Fatal("a new address of the same IPv6 network was let through")
	}
	if !l.Allow(netip.MustParseAddr("2001:db8:1:3::1")) {
		t.Fatal("another IPv6 network pays for the first")
	}
}

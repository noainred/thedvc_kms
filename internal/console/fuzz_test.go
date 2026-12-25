package console

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/keyclient"
)

// stub is a key node that knows one session and one application, and
// refuses every login and every decision the way the real one refuses
// what does not match.
type stub struct{}

var errRefused = &keyclient.Error{Status: http.StatusForbidden, Reason: "mismatch", Message: "that did not match"}

const stubSession = "c2Vzc2lvbi1vZi10aGUtc3R1Yi1rZXktbm9kZS0wMDAwMDAwMDA"

func (stub) LoginStart(context.Context, string, string, string) (string, error) { return "ticket", nil }
func (stub) LoginResend(context.Context, string, string) error                  { return errRefused }
func (stub) LoginFinish(context.Context, string, string, string, string, string) (keyclient.Identity, error) {
	return keyclient.Identity{}, errRefused
}
func (stub) Session(_ context.Context, p keyclient.Person) (keyclient.Identity, error) {
	if p.Session != stubSession {
		return keyclient.Identity{}, &keyclient.Error{Status: http.StatusUnauthorized, Reason: "session", Message: "not logged in"}
	}
	return keyclient.Identity{Email: "park.sec@corp.example", Roles: []string{"security"}, Approver: true}, nil
}
func (stub) Logout(context.Context, string) error { return nil }
func (stub) Requests(context.Context, keyclient.Person) ([]keyclient.Request, int, error) {
	at := time.Date(2026, 12, 24, 9, 20, 0, 0, time.UTC)
	return []keyclient.Request{
		{ID: "R-0031", Email: "han.dr@corp.example", Name: `한<b>사용`, Dept: `"><script>alert(1)</script>`, Phone: "02-555-0131", IP: "10.20.2.31",
			Role: "operator", Reason: "<img src=x onerror=alert(1)>", State: "pending", Received: at, Expires: at.Add(7 * 24 * time.Hour), Need: 2,
			Warnings: []string{"ip-shared", "ip-outside"}},
		{ID: "R-0030", Email: "nam.ops@corp.example", Role: "operator", State: "rejected", Received: at, Expires: at, Closed: &at, RejectedBy: "park.sec@corp.example"},
		{ID: "R-0029", Email: "kang.dev@corp.example", Role: "nobody", State: "expired", Received: at, Expires: at},
	}, 1, nil
}
func (stub) Accounts(context.Context, keyclient.Person) ([]keyclient.Account, error) { return nil, nil }
func (stub) Approvers(context.Context, keyclient.Person) ([]keyclient.Contact, error) {
	return nil, nil
}
func (stub) Approve(context.Context, keyclient.Person, string, string) (keyclient.Request, error) {
	return keyclient.Request{}, errRefused
}
func (stub) Reject(context.Context, keyclient.Person, string, string, string) (keyclient.Request, error) {
	return keyclient.Request{}, errRefused
}
func (stub) ResendActivation(context.Context, keyclient.Person, string) error { return errRefused }

// Whatever is sent, the console answers with a page of its own: it does
// not fall over, does not answer 500, sends its headers every time, and
// gives back nothing it was sent, or was told by the key node, as markup.
func FuzzRequest(f *testing.F) {
	c, err := New(Config{Keys: stub{}, PortalURL: portalURL, MailDomain: "corp.example", Port: "9444", Location: time.UTC,
		Logf: func(string, ...any) {}})
	if err != nil {
		f.Fatal(err)
	}
	h := c.Handler()
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.20.1.12:50000"
	w := httptest.NewRecorder()
	if err := c.web.SetState(w, req, cookieLogin, loginState{"ticket"}, loginFlowTime); err != nil {
		f.Fatal(err)
	}
	good := w.Result().Cookies()[0].Value

	f.Add("POST", "/login", "email=park.sec@corp.example&password=x", "", "")
	f.Add("POST", "/login/code", "action=finish&otp=123456&code=123456", cookieLogin, good)
	f.Add("POST", "/login/code", "action=finish&with=recovery&otp=123456&recovery=ABCDE-FGHIJ", cookieLogin, good)
	f.Add("POST", "/login/code", "action=resend", cookieLogin, good[:len(good)-3])
	f.Add("GET", "/login/code?with=recovery", "", cookieLogin, good)
	f.Add("GET", "/requests?id=R-0031", "", cookieSession, stubSession)
	f.Add("GET", "/requests?id=%22%3E%3Cscript%3E", "", cookieSession, stubSession)
	f.Add("GET", "/requests/R-0031/approve", "", cookieSession, stubSession)
	f.Add("POST", "/requests/R-0031/approve", "confirm=1&otp=123456", cookieSession, stubSession)
	f.Add("POST", "/requests/R-0031/reject", "reason=<script>alert(1)</script>", cookieSession, stubSession)
	f.Add("POST", "/requests/R-0031/reject", "confirm=1&otp=1&reason=\"><svg onload=x>", cookieSession, stubSession)
	f.Add("POST", "/requests/R-0030/resend", "", cookieSession, stubSession)
	f.Add("POST", "/requests/R-0031/approve", "confirm=1&otp=123456", cookieSession, "AAAA")
	f.Add("POST", "/logout", "", cookieSession, stubSession)
	f.Add("GET", "/static/../templates/frame.html", "", "", "")
	f.Add("POST", "/login", "%zz", "x", "y")
	f.Fuzz(func(t *testing.T, method, path, body, cookieName, cookieValue string) {
		if !strings.HasPrefix(path, "/") || strings.ContainsAny(method+path, " \r\n\x00") || method == "" {
			return
		}
		req, err := http.NewRequest(method, "https://gate.corp.example:9444"+path, strings.NewReader(body))
		if err != nil {
			return
		}
		req.RemoteAddr = "10.20.1.12:50000"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if cookieName != "" && !strings.ContainsAny(cookieName+cookieValue, " ;,\r\n\x00\"\\") {
			req.Header.Set("Cookie", cookieName+"="+cookieValue)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code == http.StatusInternalServerError {
			t.Fatalf("%s %s: 500", method, path)
		}
		if w.Header().Get("Content-Security-Policy") == "" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s %s: an answer without the headers", method, path)
		}
		if strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
			if m := inline(w.Body.String()); m != "" {
				t.Fatalf("%s %s: the page holds %q", method, path, m)
			}
		}
	})
}

package portal

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/keyclient"
)

// refuser is a key node that refuses everything, the way the real one
// refuses what does not match.
type refuser struct{}

var errRefused = &keyclient.Error{Status: http.StatusForbidden, Reason: "mismatch", Message: "that did not match"}

func (refuser) Signup(context.Context, keyclient.Application, string) (string, error) {
	return "", errRefused
}
func (refuser) SignupResend(context.Context, string, string) error { return errRefused }
func (refuser) SignupVerify(context.Context, string, string, string) (keyclient.Receipt, error) {
	return keyclient.Receipt{}, errRefused
}
func (refuser) ActivationStart(context.Context, string, string) (keyclient.Activation, error) {
	return keyclient.Activation{}, errRefused
}
func (refuser) ActivationFinish(context.Context, string, string, string, string) ([]string, error) {
	return nil, errors.New("no answer")
}
func (refuser) LoginStart(context.Context, string, string, string) (string, error) { return "tk", nil }
func (refuser) LoginResend(context.Context, string, string) error                  { return errRefused }
func (refuser) LoginFinish(context.Context, string, string, string, string, string) (keyclient.Identity, error) {
	return keyclient.Identity{}, errRefused
}
func (refuser) Session(_ context.Context, p keyclient.Person) (keyclient.Identity, error) {
	if p.Session != stubSession {
		return keyclient.Identity{}, &keyclient.Error{Status: http.StatusUnauthorized}
	}
	return keyclient.Identity{Email: "han.dr@corp.example", Name: "<b>한</b>", IP: "10.20.2.31"}, nil
}
func (refuser) Logout(context.Context, string) error { return nil }
func (refuser) Self(context.Context, keyclient.Person) (keyclient.Self, error) {
	at := time.Date(2026, 12, 24, 9, 20, 0, 0, time.UTC)
	return keyclient.Self{Account: keyclient.Account{Email: "<b>@corp.example", IP: "<i>", Roles: []string{"<u>"}},
		Recent: []keyclient.AuthEvent{{At: at, What: "<script>", How: "\"><svg onload=x>", From: "<img>"}},
		Changes: []keyclient.ChangeRequest{{ID: "C-0001", Kind: "ip", IP: "<b>", OldIP: "<b>", State: "pending", Created: at, Expires: at},
			{ID: "C-0002", Kind: "roles", Subject: "<b>", Roles: []string{"<b>"}, State: "rejected", RejectReason: "<script>alert(1)</script>", Created: at}}}, nil
}
func (refuser) OTPStart(context.Context, keyclient.Person, string) (keyclient.Activation, error) {
	return keyclient.Activation{OTPURI: "otpauth://totp/x?secret=AAAA"}, nil
}
func (refuser) OTPFinish(context.Context, keyclient.Person, string) error { return errRefused }
func (refuser) ChangePassword(context.Context, keyclient.Person, string, string, string) error {
	return errRefused
}
func (refuser) NewRecoveryCodes(context.Context, keyclient.Person, string) ([]string, error) {
	return []string{"<b>", "AAAAA-BBBBB"}, nil
}
func (refuser) AskChange(context.Context, keyclient.Person, string, keyclient.Change) (keyclient.ChangeReceipt, error) {
	return keyclient.ChangeReceipt{}, errRefused
}

const stubSession = "c3R1Yi1zZXNzaW9u"

// Whatever is sent, the portal answers with a page of its own: it does
// not fall over, does not answer 500, sends its headers every time, and
// gives back nothing it was sent as markup.
func FuzzRequest(f *testing.F) {
	p, err := New(Config{Keys: refuser{}, LoginURL: loginURL, Contact: contact, MailDomain: "corp.example", Port: "8443",
		Logf: func(string, ...any) {}})
	if err != nil {
		f.Fatal(err)
	}
	h := p.Handler()
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "10.20.2.31:50000"
	w := httptest.NewRecorder()
	if err := p.setFlow(w, req, cookieSignup, signupState{Handle: "h"}, signupFlowTime); err != nil {
		f.Fatal(err)
	}
	good := w.Result().Cookies()[0].Value

	f.Add("POST", "/signup", "name=%ED%95%9C&email=a@corp.example&ip=10.20.2.31&role=user", "", "")
	f.Add("POST", "/signup/code", "action=verify&code=123456", cookieSignup, good)
	f.Add("POST", "/signup/code", "action=resend", cookieSignup, good[:len(good)-3])
	f.Add("POST", "/activate", "action=check&code=AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", "", "")
	f.Add("POST", "/activate", "action=finish&password=x&password2=x&otp=1", cookieActivate, good)
	f.Add("GET", "/activate", "", cookieActivate, "AAAA")
	f.Add("POST", "/signup", "name=<script>alert(1)</script>&email=\"><svg onload=x>", "", "")
	f.Add("GET", "/static/../templates/layout.html", "", "", "")
	f.Add("POST", "/activate/done", "%zz", "x", "y")
	for _, path := range []string{"/me", "/me/otp", "/me/password", "/me/recovery", "/me/ip", "/login", "/login/code?with=recovery"} {
		f.Add("GET", path, "", cookieSession, stubSession)
	}
	f.Add("GET", "/me", "", cookieSession, "x")
	f.Add("POST", "/login", "email=a@corp.example&password=x", "", "")
	f.Add("POST", "/me/otp", "action=start&otp=123456", cookieSession, stubSession)
	f.Add("POST", "/me/otp", "action=finish&otp=123456", cookieSession, stubSession)
	f.Add("POST", "/me/password", "current=a&password=<b>&password2=<b>&otp=1", cookieSession, stubSession)
	f.Add("POST", "/me/recovery", "otp=123456", cookieSession, stubSession)
	f.Add("POST", "/me/ip", "otp=1&ip=<b>&reason=\"><svg onload=x>", cookieSession, stubSession)
	f.Add("POST", "/logout", "", cookieSession, stubSession)
	f.Fuzz(func(t *testing.T, method, path, body, cookieName, cookieValue string) {
		if !strings.HasPrefix(path, "/") || strings.ContainsAny(method+path, " \r\n\x00") || method == "" {
			return
		}
		req, err := http.NewRequest(method, "https://portal.corp.example:8443"+path, strings.NewReader(body))
		if err != nil {
			return
		}
		req.RemoteAddr = "10.20.2.31:50000"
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
		page := w.Body.String()
		if strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
			if m := inline(page); m != "" {
				t.Fatalf("%s %s: the page holds %q", method, path, m)
			}
		}
	})
}

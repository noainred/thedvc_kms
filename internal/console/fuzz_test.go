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
func (stub) Accounts(context.Context, keyclient.Person) ([]keyclient.Account, error) {
	at := time.Date(2026, 12, 24, 9, 20, 0, 0, time.UTC)
	return []keyclient.Account{
		{Email: "han.dr@corp.example", Name: `"><script>alert(1)</script>`, Roles: []string{"operator"}, State: "active", MFA: true, LastLogin: &at, LockedUntil: &at},
		{Email: "oh.san@corp.example", Name: "<b>", State: "locked", LockReason: "<img src=x onerror=alert(1)>"},
		{Email: "choi.new@corp.example", State: "activating", Approver: true},
	}, nil
}
func (stub) Approvers(context.Context, keyclient.Person) ([]keyclient.Contact, error) {
	return nil, nil
}
func (stub) Approve(context.Context, keyclient.Person, string, string) (keyclient.Request, error) {
	return keyclient.Request{}, errRefused
}
func (stub) Reject(context.Context, keyclient.Person, string, string, string) (keyclient.Request, error) {
	return keyclient.Request{}, errRefused
}
func (stub) ResendActivation(context.Context, keyclient.Person, string) error  { return errRefused }
func (stub) ResendMail(context.Context, keyclient.Person, string) (int, error) { return 0, errRefused }
func (stub) Changes(context.Context, keyclient.Person) ([]keyclient.ChangeRequest, error) {
	at := time.Date(2026, 12, 24, 9, 20, 0, 0, time.UTC)
	end := at.Add(7 * 24 * time.Hour)
	return []keyclient.ChangeRequest{
		{ID: "C-0003", Kind: "roles", Subject: "han.dr@corp.example", SubjectName: "<b>한</b>", By: "oh.san@corp.example", Roles: []string{"user", "<i>"}, OldRoles: []string{"user"},
			Reason: "<script>alert(1)</script>", State: "pending", Created: at, Expires: end, Need: 2, Mails: []keyclient.Delivery{{Kind: "change-request", State: "failed", Again: true}}},
		{ID: "C-0002", Kind: "ip", Subject: "oh.san@corp.example", By: "oh.san@corp.example", IP: "10.20.1.44", OldIP: "10.20.1.22", State: "pending", Created: at, Expires: end, Need: 1, Warnings: []string{"nets-unset"}},
		{ID: "C-0001", Kind: "surprise", Subject: "oh.san@corp.example", State: "expired", Created: at, Expires: end},
	}, nil
}
func (stub) AskChange(context.Context, keyclient.Person, string, keyclient.Change) (keyclient.ChangeReceipt, error) {
	return keyclient.ChangeReceipt{}, errRefused
}
func (stub) ApproveChange(context.Context, keyclient.Person, string, string) (keyclient.ChangeRequest, error) {
	return keyclient.ChangeRequest{}, errRefused
}
func (stub) RejectChange(context.Context, keyclient.Person, string, string, string) (keyclient.ChangeRequest, error) {
	return keyclient.ChangeRequest{}, errRefused
}
func (stub) Firewalls(context.Context, keyclient.Person) ([]keyclient.Firewall, error) {
	return []keyclient.Firewall{{Name: "gate-kr-01-fw", Console: []string{"10.20.1.11"}}}, nil
}
func (stub) NodeCerts(context.Context, keyclient.Person) (keyclient.NodeCerts, error) {
	at := time.Date(2026, 12, 24, 9, 20, 0, 0, time.UTC)
	return keyclient.NodeCerts{On: true, CA: &keyclient.NodeCA{Subject: "CN=<b>,O=x", Root: "<script>alert(1)</script>", RootPrint: "<img src=x>", Until: at}, Nodes: []keyclient.NodeCert{
		{Name: "<b>gate", State: "revoked", Serial: "<i>", Reason: "<script>alert(1)</script>", By: "<b>", At: at},
		{Name: "gate-kr-02", State: "surprise", Serial: "5f2a91", Until: at},
	}}, nil
}
func (stub) Recovery(context.Context, keyclient.Person) (keyclient.Recovery, error) {
	at := time.Date(2026, 12, 24, 9, 20, 0, 0, time.UTC)
	return keyclient.Recovery{On: true, Name: "<script>alert(1)</script>", Trouble: "<b>", Set: at, Since: at, Size: -1}, nil
}
func (stub) Lock(context.Context, keyclient.Person, string, string) error   { return errRefused }
func (stub) Unlock(context.Context, keyclient.Person, string, string) error { return errRefused }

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
	if err := c.web.SetState(w, req, cookieLogin, map[string]string{"t": "ticket"}, 5*time.Minute); err != nil {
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
	f.Add("GET", "/requests/C-0003/approve", "", cookieSession, stubSession)
	f.Add("POST", "/requests/C-0003/reject", "confirm=1&otp=123456&reason=x", cookieSession, stubSession)
	f.Add("POST", "/requests/C-0003/mail", "", cookieSession, stubSession)
	f.Add("GET", "/users?account=han.dr@corp.example", "", cookieSession, stubSession)
	f.Add("GET", "/users/roles?account=han.dr@corp.example", "", cookieSession, stubSession)
	f.Add("POST", "/users/roles", "account=han.dr@corp.example&role=user&role=<b>&reason=<b>&otp=1", cookieSession, stubSession)
	f.Add("POST", "/users/approver", "account=choi.new@corp.example&reason=x&otp=123456", cookieSession, stubSession)
	f.Add("POST", "/users/lock", "account=han.dr@corp.example&reason=x", cookieSession, stubSession)
	f.Add("GET", "/users/unlock?account=oh.san@corp.example", "", cookieSession, stubSession)
	f.Add("GET", "/firewall", "", cookieSession, stubSession)
	f.Add("GET", "/certs", "", cookieSession, stubSession)
	f.Add("GET", "/recovery", "", cookieSession, stubSession)
	f.Add("POST", "/users/resend", "account=%0d%0aSet-Cookie:x", cookieSession, stubSession)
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

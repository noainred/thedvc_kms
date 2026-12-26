package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
)

// mailbox keeps the mails the directory hands over.
type mailbox struct {
	mu    sync.Mutex
	mails []account.Mail
}

func (b *mailbox) Send(m account.Mail) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.mails = append(b.mails, m)
}

func (b *mailbox) take(t *testing.T, kind, to string) account.Mail {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := len(b.mails) - 1; i >= 0; i-- {
		if m := b.mails[i]; m.Kind == kind && m.To == to {
			b.mails = append(b.mails[:i], b.mails[i+1:]...)
			return m
		}
	}
	t.Fatalf("no %s mail to %s", kind, to)
	return account.Mail{}
}

// totp is RFC 6238 written out again here, apart from the directory's
// own: the two have to agree.
func totp(t *testing.T, uri string, at time.Time) string {
	t.Helper()
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(u.Query().Get("secret"))
	if err != nil || len(seed) == 0 {
		t.Fatalf("no seed in the OTP address: %v", err)
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(at.Unix()/30))
	mac := hmac.New(sha1.New, seed)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1000000)
}

const pw = "Correct-horse-42!"

func TestAccountRoutes(t *testing.T) {
	clients := []Client{
		{Name: "portal-kr-01", Allow: []string{PermAccountsApply, PermAccountsLogin, PermAccountsSelf}, Door: account.DoorPortal},
		{Name: "gate-kr-01", Allow: []string{PermStatus, PermAccountsLogin, PermAccountsRead, PermAccountsSelf, PermAccountsDecide, PermAccountsManage}, Door: account.DoorConsole},
		{Name: "monitor", Allow: []string{PermStatus}},
		{Name: "gate-fw", Allow: []string{PermAccountsIPs}},
	}
	f := newFixture(t, clients)
	ca := newPKI(t, "node-ca")
	ts := httptest.NewUnstartedServer(f.srv.NetworkHandler())
	ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{ca.issue("kms-kr-01", true)},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.pool}
	ts.StartTLS()
	defer ts.Close()
	u := strings.Replace(ts.URL, "127.0.0.1", "localhost", 1)
	client := func(name string) *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.pool, Certificates: []tls.Certificate{ca.issue(name, false)}}}}
	}
	portal, gate, monitor, local := client("portal-kr-01"), client("gate-kr-01"), client("monitor"), f.local.Client()
	firewall := client("gate-fw")

	// Without a directory the routes say so.
	if code := call(t, gate, "POST", u+"/v1/accounts/list", m{}, nil); code != 503 {
		t.Fatalf("no directory: %d", code)
	}
	clock := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	box := &mailbox{}
	dir, err := account.New(account.Config{Store: f.store, Audit: f.log, Keys: f.core, Mail: box,
		Domains: []string{"corp.example"}, Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	f.srv.SetAccounts(dir)
	mailUp := false
	f.srv.SetMailTest(func(_ context.Context, to string) error {
		if !mailUp {
			return errors.New("connection refused")
		}
		box.Send(account.Mail{Kind: "test", To: to})
		return nil
	})
	admins := []m{
		{"name": "정○○", "email": "jung.ciso@corp.example", "phone": "02-555-0101", "ip": "10.20.1.11", "roles": []string{"auditor"}, "approver": true},
		{"name": "박○○", "email": "park.sec@corp.example", "phone": "02-555-0102", "ip": "10.20.1.30", "roles": []string{"security", "key-admin"}, "approver": true},
		{"name": "김○○", "email": "kim.storage@corp.example", "phone": "02-555-0103", "ip": "10.20.1.15", "roles": []string{"user", "operator"}, "approver": true},
	}
	var errOut struct {
		Error  string `json:"error"`
		Reason string `json:"reason"`
	}
	// Not before a test mail was taken by the mail server: the codes
	// of the first administrators go out by mail, once.
	if code := call(t, local, "POST", f.local.URL+"/v1/accounts/setup", m{"admins": admins}, &errOut); code != 409 || !strings.Contains(errOut.Error, "test mail") {
		t.Fatalf("setup before the mail test: %d %q", code, errOut.Error)
	}
	if code := call(t, gate, "POST", u+"/v1/mail/test", m{"to": "park.sec@corp.example"}, nil); code != 403 {
		t.Fatalf("a mail test over the network: %d", code)
	}
	if code := call(t, local, "POST", f.local.URL+"/v1/mail/test", m{"to": "park.sec@corp.example"}, &errOut); code != 502 || !strings.Contains(errOut.Error, "connection refused") {
		t.Fatalf("a mail test with the mail server down: %d %q", code, errOut.Error)
	}
	if code := call(t, local, "POST", f.local.URL+"/v1/accounts/setup", m{"admins": admins}, nil); code != 409 {
		t.Fatalf("setup after a failed mail test: %d", code)
	}
	mailUp = true
	if code := call(t, local, "POST", f.local.URL+"/v1/mail/test", m{"to": "someone@elsewhere.example"}, nil); code != 400 {
		t.Fatalf("a test mail to an outside address: %d", code)
	}
	if code := call(t, local, "POST", f.local.URL+"/v1/mail/test", m{"to": "park.sec@corp.example"}, nil); code != 200 {
		t.Fatalf("mail test: %d", code)
	}
	box.take(t, "test", "park.sec@corp.example")
	// A key node without its keys takes no accounts.
	if code := call(t, local, "POST", f.local.URL+"/v1/accounts/setup", m{"admins": admins}, nil); code != 503 {
		t.Fatalf("setup on a key node that is not initialized: %d", code)
	}
	f.setUp()

	// The first administrators are registered from the server itself.
	if code := call(t, gate, "POST", u+"/v1/accounts/setup", m{"admins": admins}, nil); code != 403 {
		t.Fatalf("setup over the network: %d", code)
	}
	if code := call(t, local, "POST", f.local.URL+"/v1/accounts/setup", m{"admins": admins[:2]}, nil); code != 400 {
		t.Fatalf("setup with two approvers: %d", code)
	}
	if code := call(t, local, "POST", f.local.URL+"/v1/accounts/setup", m{"admins": admins}, nil); code != 200 {
		t.Fatalf("setup: %d", code)
	}
	if code := call(t, local, "POST", f.local.URL+"/v1/accounts/setup", m{"admins": admins}, nil); code != 409 {
		t.Fatalf("setup a second time: %d", code)
	}
	var setup struct {
		Done bool `json:"done"`
	}
	if code := call(t, local, "GET", f.local.URL+"/v1/accounts/setup", nil, &setup); code != 200 || !setup.Done {
		t.Fatalf("setup state: %d %+v", code, setup)
	}

	const home = "203.0.113.9"
	uris := map[string]string{}
	otp := func(email string) string {
		clock = clock.Add(30 * time.Second)
		return totp(t, uris[email], clock)
	}
	activate := func(email, code string) []string {
		t.Helper()
		var start struct {
			Email  string `json:"email"`
			OTPURI string `json:"otp_uri"`
		}
		if c := call(t, portal, "POST", u+"/v1/accounts/activation/start", m{"source": home, "code": code}, &start); c != 200 || start.Email != email {
			t.Fatalf("activation start of %s: %d %+v", email, c, start)
		}
		uris[email] = start.OTPURI
		var fin struct {
			RecoveryCodes []string `json:"recovery_codes"`
		}
		if c := call(t, portal, "POST", u+"/v1/accounts/activation/finish", m{"source": home, "code": code, "password": "short", "otp": "000000"}, nil); c != 400 {
			t.Fatalf("weak password: %d", c)
		}
		if c := call(t, portal, "POST", u+"/v1/accounts/activation/finish", m{"source": home, "code": code, "password": pw, "otp": otp(email)}, &fin); c != 200 || len(fin.RecoveryCodes) != account.RecoveryCodes {
			t.Fatalf("activation of %s: %d", email, c)
		}
		return fin.RecoveryCodes
	}
	const han = "han.dr@corp.example"
	ipOf := map[string]string{han: "10.20.2.31"}
	for _, a := range admins {
		email := a["email"].(string)
		ipOf[email] = a["ip"].(string)
		activate(email, box.take(t, account.MailActivationCode, email).Code)
	}
	// who logs a person in at the console and returns what a request made
	// for them carries: their session and the address they are at.
	sessions := map[string]string{}
	who := func(email string, more m) m {
		t.Helper()
		if sessions[email] == "" {
			var start struct {
				Ticket string `json:"ticket"`
			}
			if c := call(t, gate, "POST", u+"/v1/accounts/login/start", m{"email": email, "password": pw, "source": ipOf[email]}, &start); c != 200 {
				t.Fatalf("login of %s: %d", email, c)
			}
			var id struct {
				Session string `json:"session"`
			}
			in := m{"ticket": start.Ticket, "otp": otp(email), "mail_code": box.take(t, account.MailLoginCode, email).Code, "source": ipOf[email]}
			if c := call(t, gate, "POST", u+"/v1/accounts/login/finish", in, &id); c != 200 || id.Session == "" {
				t.Fatalf("login of %s: %d", email, c)
			}
			sessions[email] = id.Session
		}
		out := m{"session": sessions[email], "source": ipOf[email]}
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	// The approvers log in before they decide anything: a login uses up
	// an OTP, and an OTP worked out before it is refused after it.
	for _, a := range admins {
		who(a["email"].(string), nil)
	}

	// An application through the portal.
	app := m{"source": home, "name": "한○○", "email": han, "dept": "스토리지운영팀", "phone": "02-555-0131", "ip": "10.20.2.31", "role": "operator", "reason": "DR 센터 노드 운영"}
	if code := call(t, gate, "POST", u+"/v1/accounts/signup", app, nil); code != 403 {
		t.Fatalf("an application through a gate node: %d", code)
	}
	bad := m{"source": home, "name": "한○○", "email": "han@elsewhere.example", "dept": "x", "phone": "02-555-0131", "ip": "10.20.2.31", "role": "operator", "reason": "x"}
	if code := call(t, portal, "POST", u+"/v1/accounts/signup", bad, &errOut); code != 400 || !strings.Contains(errOut.Error, "company mail") {
		t.Fatalf("an application from another domain: %d %q", code, errOut.Error)
	}
	for _, missing := range []any{nil, "", "somewhere"} {
		bare := m{}
		for k, v := range app {
			bare[k] = v
		}
		if delete(bare, "source"); missing != nil {
			bare["source"] = missing
		}
		if code := call(t, portal, "POST", u+"/v1/accounts/signup", bare, &errOut); code != 400 || !strings.Contains(errOut.Error, "address") {
			t.Fatalf("an application from %v: %d %q", missing, code, errOut.Error)
		}
	}
	var signup struct {
		Handle string `json:"handle"`
	}
	if code := call(t, portal, "POST", u+"/v1/accounts/signup", app, &signup); code != 200 || signup.Handle == "" {
		t.Fatalf("signup: %d", code)
	}
	if code := call(t, portal, "POST", u+"/v1/accounts/signup/verify", m{"source": home, "handle": signup.Handle, "code": "00000x"}, nil); code != 403 {
		t.Fatalf("a wrong mail code: %d", code)
	}
	var receipt struct {
		ID        string       `json:"id"`
		Need      int          `json:"need"`
		Approvers []contactOut `json:"approvers"`
	}
	if code := call(t, portal, "POST", u+"/v1/accounts/signup/verify", m{"source": home, "handle": signup.Handle, "code": box.take(t, account.MailSignupCode, han).Code}, &receipt); code != 200 ||
		receipt.ID != "R-0001" || receipt.Need != 2 || len(receipt.Approvers) != 3 || receipt.Approvers[0].Phone == "" {
		t.Fatalf("receipt: %d %+v", code, receipt)
	}

	// The approvers decide in the console; the portal cannot pass a
	// decision on, and a decision needs the approver's own OTP.
	var reqs struct {
		Requests   []requestOut `json:"requests"`
		Unverified int          `json:"unverified"`
	}
	if code := call(t, portal, "POST", u+"/v1/accounts/requests/list", who(admins[0]["email"].(string), nil), nil); code != 403 {
		t.Fatalf("the portal listing applications: %d", code)
	}
	// The lists are read for somebody logged in, not for the node.
	for _, l := range []string{"list", "requests/list", "changes/list", "approvers/list"} {
		if code := call(t, gate, "POST", u+"/v1/accounts/"+l, m{"session": "", "source": "10.20.1.11"}, nil); code != 401 {
			t.Fatalf("%s without a session: %d", l, code)
		}
	}
	if code := call(t, gate, "GET", u+"/v1/accounts", nil, nil); code != 404 && code != 405 {
		t.Fatalf("the old list of accounts: %d", code)
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/requests/list", who("jung.ciso@corp.example", nil), &reqs); code != 200 || len(reqs.Requests) != 1 || reqs.Requests[0].State != account.ReqPending {
		t.Fatalf("requests: %d %+v", code, reqs)
	}
	approve := "/v1/accounts/requests/R-0001/approve"
	if code := call(t, portal, "POST", u+approve, who("jung.ciso@corp.example", m{"otp": otp("jung.ciso@corp.example")}), nil); code != 403 {
		t.Fatalf("an approval through the portal: %d", code)
	}
	if code := call(t, gate, "POST", u+approve, who("jung.ciso@corp.example", m{"otp": "000000"}), nil); code != 403 {
		t.Fatalf("an approval without the OTP: %d", code)
	}
	var one requestOut
	if code := call(t, gate, "POST", u+approve, who("jung.ciso@corp.example", m{"otp": otp("jung.ciso@corp.example")}), &one); code != 200 || len(one.Approvals) != 1 {
		t.Fatalf("first approval: %d %+v", code, one)
	}
	if code := call(t, gate, "POST", u+approve, who("jung.ciso@corp.example", m{"otp": otp("jung.ciso@corp.example")}), nil); code != 403 {
		t.Fatalf("the same approver again: %d", code)
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/requests/R-0404/approve", who("kim.storage@corp.example", m{"otp": otp("kim.storage@corp.example")}), nil); code != 404 {
		t.Fatalf("an application that does not exist: %d", code)
	}
	if code := call(t, gate, "POST", u+approve, who("kim.storage@corp.example", m{"otp": otp("kim.storage@corp.example")}), &one); code != 200 || one.State != account.ReqApproved {
		t.Fatalf("second approval: %d %+v", code, one)
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/requests/R-0001/reject", who("park.sec@corp.example", m{"otp": otp("park.sec@corp.example"), "reason": "x"}), nil); code != 409 {
		t.Fatalf("rejecting what was approved: %d", code)
	}
	recovery := activate(han, box.take(t, account.MailApproved, han).Code)

	// A decision is made for whoever holds the session, and a node cannot
	// name the person any other way.
	app2 := m{"source": home, "name": "윤○○", "email": "yoon.audit@corp.example", "dept": "정보보호팀", "phone": "02-555-0141", "ip": "10.20.3.7", "role": "auditor", "reason": "분기 감사"}
	var h2 struct {
		Handle string `json:"handle"`
	}
	if code := call(t, portal, "POST", u+"/v1/accounts/signup", app2, &h2); code != 200 {
		t.Fatalf("second application: %d", code)
	}
	if code := call(t, portal, "POST", u+"/v1/accounts/signup/verify", m{"source": home, "handle": h2.Handle, "code": box.take(t, account.MailSignupCode, "yoon.audit@corp.example").Code}, nil); code != 200 {
		t.Fatalf("second application: %d", code)
	}
	approve2 := u + "/v1/accounts/requests/R-0002/approve"
	const jung = "jung.ciso@corp.example"
	if code := call(t, gate, "POST", approve2, m{"approver": jung, "otp": otp(jung)}, nil); code != 400 {
		t.Fatalf("an approval that names the approver: %d", code)
	}
	if code := call(t, gate, "POST", approve2, m{"otp": otp(jung), "source": ipOf[jung]}, &errOut); code != 401 || errOut.Reason != "session" {
		t.Fatalf("an approval without a session: %d %+v", code, errOut)
	}
	if code := call(t, gate, "POST", approve2, m{"session": "nobody-has-this", "source": ipOf[jung], "otp": otp(jung)}, nil); code != 401 {
		t.Fatalf("an approval with a made-up session: %d", code)
	}
	var me struct {
		Email    string     `json:"email"`
		Approver bool       `json:"approver"`
		Session  string     `json:"session"`
		Until    *time.Time `json:"until"`
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/session", who(jung, nil), &me); code != 200 || me.Email != jung || !me.Approver || me.Session != "" || me.Until == nil {
		t.Fatalf("session: %d %+v", code, me)
	}
	if code := call(t, monitor, "POST", u+"/v1/accounts/session", who(jung, nil), nil); code != 403 {
		t.Fatalf("a session asked about by a node without the login right: %d", code)
	}
	// A console session is no session at the portal's door, and asking
	// there does not end it.
	if code := call(t, portal, "POST", u+"/v1/accounts/session", who(jung, nil), nil); code != 401 {
		t.Fatalf("a console session at the portal's door: %d", code)
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/session", who(jung, nil), nil); code != 200 {
		t.Fatalf("the session ended when the portal asked: %d", code)
	}
	// The session of one approver, used from where another sits, is
	// refused and ended.
	stolen := who(jung, m{"otp": otp(jung)})
	stolen["source"] = ipOf["park.sec@corp.example"]
	if code := call(t, gate, "POST", approve2, stolen, nil); code != 401 {
		t.Fatalf("a session used from another address: %d", code)
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/session", who(jung, nil), nil); code != 401 {
		t.Fatalf("the session lived on: %d", code)
	}
	delete(sessions, jung)
	who(jung, nil)
	if code := call(t, gate, "POST", approve2, who(jung, m{"otp": otp(jung)}), nil); code != 200 {
		t.Fatalf("an approval after a new login: %d", code)
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/logout", m{"session": sessions[jung]}, nil); code != 200 {
		t.Fatalf("logout: %d", code)
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/session", who(jung, nil), nil); code != 401 {
		t.Fatalf("logged out and still logged in: %d", code)
	}
	delete(sessions, jung)
	who(jung, nil)

	// Logins. The gate node's door is the console: only from the
	// account's IP. The door is the client's, not the request's.
	login := func(c *http.Client, source string) string {
		t.Helper()
		var out struct {
			Ticket string `json:"ticket"`
		}
		if code := call(t, c, "POST", u+"/v1/accounts/login/start", m{"email": han, "password": pw, "source": source}, &out); code != 200 || out.Ticket == "" {
			t.Fatalf("login start: %d", code)
		}
		return out.Ticket
	}
	if code := call(t, monitor, "POST", u+"/v1/accounts/login/start", m{"email": han, "password": pw, "source": "10.20.2.31"}, nil); code != 403 {
		t.Fatalf("a login through a client without the permission: %d", code)
	}
	if code := call(t, local, "POST", f.local.URL+"/v1/accounts/login/start", m{"email": han, "password": pw, "source": "10.20.2.31"}, nil); code != 403 {
		t.Fatalf("a login through the admin socket: %d", code)
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/login/start", m{"email": han, "password": pw, "source": "10.20.2.31", "door": "portal"}, nil); code != 400 {
		t.Fatalf("a request that names its own door: %d", code)
	}
	var id struct {
		Email      string   `json:"email"`
		Roles      []string `json:"roles"`
		Door       string   `json:"door"`
		FirstLogin bool     `json:"first_login"`
	}
	tk := login(gate, "10.20.9.9") // not the account's IP
	if code := call(t, gate, "POST", u+"/v1/accounts/login/finish", m{"ticket": tk, "otp": otp(han), "mail_code": "000000", "source": "10.20.9.9"}, &errOut); code != 403 || errOut.Error != "that did not match" {
		t.Fatalf("console login from another address: %d %q", code, errOut.Error)
	}
	tk = login(portal, "10.20.9.9")
	mailCode := box.take(t, account.MailLoginCode, han).Code
	if code := call(t, gate, "POST", u+"/v1/accounts/login/finish", m{"ticket": tk, "otp": otp(han), "mail_code": mailCode, "source": "10.20.9.9"}, nil); code != 403 {
		t.Fatalf("a portal ticket at the console door: %d", code)
	}
	if code := call(t, portal, "POST", u+"/v1/accounts/login/finish", m{"ticket": tk, "otp": otp(han), "mail_code": mailCode, "source": "10.20.9.9"}, &id); code != 200 || id.Door != account.DoorPortal || !id.FirstLogin {
		t.Fatalf("portal login: %d %+v", code, id)
	}
	tk = login(gate, "10.20.2.31")
	box.take(t, account.MailLoginCode, han)
	if code := call(t, gate, "POST", u+"/v1/accounts/login/finish", m{"ticket": tk, "otp": otp(han), "recovery_code": recovery[0], "source": "10.20.2.31"}, &id); code != 200 ||
		id.Email != han || id.Door != account.DoorConsole || id.FirstLogin || len(id.Roles) != 1 {
		t.Fatalf("console login with a recovery code: %d %+v", code, id)
	}

	// Locking, and what the firewalls are told.
	type doors struct {
		Console  []string `json:"console"`
		Devices  []string `json:"devices"`
		Revision string   `json:"revision"`
	}
	var ips doors
	sync := func(applied string) int {
		ips = doors{}
		return call(t, firewall, "POST", u+"/v1/firewall/sync", m{"applied": applied}, &ips)
	}
	if code := sync(""); code != 200 || len(ips.Console) != 4 || len(ips.Devices) != 1 || len(ips.Revision) != 64 {
		t.Fatalf("allowed IPs: %d %+v", code, ips)
	}
	// The console sees which node has the list of now in force.
	var nodes struct {
		Nodes []firewallOut `json:"nodes"`
	}
	view := func() firewallOut {
		t.Helper()
		if code := call(t, gate, "POST", u+"/v1/accounts/firewall", who("park.sec@corp.example", nil), &nodes); code != 200 || len(nodes.Nodes) != 1 {
			t.Fatalf("the firewalls: %d %+v", code, nodes)
		}
		return nodes.Nodes[0]
	}
	if n := view(); n.Name != "gate-fw" || n.Current || n.Seen == nil || len(n.Console) != 0 {
		t.Fatalf("a node that has nothing in force yet: %+v", n)
	}
	if code := sync(ips.Revision); code != 200 {
		t.Fatalf("reporting what is in force: %d", code)
	}
	if n := view(); !n.Current || len(n.Console) != 4 || len(n.Devices) != 1 || n.Applied == nil {
		t.Fatalf("a node that has the list in force: %+v", n)
	}
	if code := sync("zz"); code != 400 {
		t.Fatalf("a revision that is none: %d", code)
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/lock", who("kim.storage@corp.example", m{"email": han, "reason": "부서 이동"}), nil); code != 403 {
		t.Fatalf("a lock by someone who is not a security administrator: %d", code)
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/lock", who("park.sec@corp.example", m{"email": han, "reason": "부서 이동"}), nil); code != 200 {
		t.Fatalf("lock: %d", code)
	}
	had := ips.Revision
	if code := sync(had); code != 200 || len(ips.Console) != 3 || ips.Revision == had {
		t.Fatalf("allowed IPs after the lock: %d %+v", code, ips)
	}
	// Unlocking is an approver's decision, with the approver's OTP.
	unlock := func(c *http.Client, approver, code string) int {
		return call(t, c, "POST", u+"/v1/accounts/unlock", who(approver, m{"otp": code, "email": han}), nil)
	}
	if code := unlock(portal, "jung.ciso@corp.example", otp("jung.ciso@corp.example")); code != 403 {
		t.Fatalf("an unlock through the portal: %d", code)
	}
	if code := unlock(gate, "jung.ciso@corp.example", "000000"); code != 403 {
		t.Fatalf("an unlock without the OTP: %d", code)
	}
	if code := unlock(gate, "jung.ciso@corp.example", otp("jung.ciso@corp.example")); code != 200 {
		t.Fatalf("unlock: %d", code)
	}
	if code := unlock(gate, "kim.storage@corp.example", otp("kim.storage@corp.example")); code != 409 {
		t.Fatalf("unlocking what is not locked: %d", code)
	}
	if code := sync(had); code != 200 || len(ips.Console) != 4 {
		t.Fatalf("allowed IPs after the unlock: %d %+v", code, ips)
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/lock", who("park.sec@corp.example", m{"email": han, "reason": "부서 이동"}), nil); code != 200 {
		t.Fatalf("lock again: %d", code)
	}
	var list struct {
		Accounts []accountOut `json:"accounts"`
	}
	if code := call(t, gate, "POST", u+"/v1/firewall/sync", m{"applied": ""}, nil); code != 403 {
		t.Fatalf("the allowed IPs for a node without that right: %d", code)
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/list", who("park.sec@corp.example", nil), &list); code != 200 || len(list.Accounts) != 4 {
		t.Fatalf("accounts: %d", code)
	}
	for _, a := range list.Accounts {
		if a.Email == han && (a.State != account.StateLocked || a.RecoveryCodes != account.RecoveryCodes-1) {
			t.Fatalf("the locked account: %+v", a)
		}
	}

	// The locked account is opened again, and asks for another IP from
	// the portal; its new address, OTP app and recovery codes follow.
	if code := unlock(gate, "jung.ciso@corp.example", otp("jung.ciso@corp.example")); code != 200 {
		t.Fatalf("unlock: %d", code)
	}
	tk = login(portal, home)
	var hs struct {
		Session string `json:"session"`
	}
	if code := call(t, portal, "POST", u+"/v1/accounts/login/finish", m{"ticket": tk, "otp": otp(han), "mail_code": box.take(t, account.MailLoginCode, han).Code, "source": home}, &hs); code != 200 {
		t.Fatalf("portal login: %d", code)
	}
	mine := func(more m) m {
		out := m{"session": hs.Session, "source": home}
		for k, v := range more {
			out[k] = v
		}
		return out
	}
	var filed struct {
		ID        string       `json:"id"`
		Need      int          `json:"need"`
		Approvers []contactOut `json:"approvers"`
	}
	ask := m{"kind": "ip", "ip": "10.20.2.44", "reason": "자리 이동"}
	if code := call(t, portal, "POST", u+"/v1/accounts/changes", mine(ask), nil); code != 403 {
		t.Fatalf("a change without the OTP: %d", code)
	}
	ask["otp"] = otp(han)
	if code := call(t, portal, "POST", u+"/v1/accounts/changes", ask, nil); code != 401 {
		t.Fatalf("a change without a session: %d", code)
	}
	if code := call(t, monitor, "POST", u+"/v1/accounts/changes", mine(ask), nil); code != 403 {
		t.Fatalf("a change through a node without that right: %d", code)
	}
	if code := call(t, portal, "POST", u+"/v1/accounts/changes", mine(ask), &filed); code != 200 || filed.ID != "C-0001" || filed.Need != 1 || len(filed.Approvers) != 3 {
		t.Fatalf("change: %d %+v", code, filed)
	}
	var self struct {
		Email   string              `json:"email"`
		IP      string              `json:"ip"`
		Recent  []account.AuthEvent `json:"recent"`
		Changes []changeOut         `json:"changes"`
	}
	if code := call(t, portal, "POST", u+"/v1/accounts/self", mine(nil), &self); code != 200 || self.Email != han || self.IP != "10.20.2.31" ||
		len(self.Changes) != 1 || len(self.Recent) == 0 || self.Recent[0].What != "account.change.request" || self.Recent[0].From != home {
		t.Fatalf("self: %d %+v", code, self)
	}
	var changes struct {
		Changes []changeOut `json:"changes"`
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/changes/list", who("park.sec@corp.example", nil), &changes); code != 200 || len(changes.Changes) != 1 ||
		changes.Changes[0].OldIP != "10.20.2.31" || len(changes.Changes[0].Mails) != 4 {
		t.Fatalf("changes: %d %+v", code, changes)
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/mail/resend", who("park.sec@corp.example", m{"request": "C-0001"}), nil); code != 409 {
		t.Fatalf("mails sent again with none failed: %d", code)
	}
	dir.MailReport(account.Mail{Kind: account.MailChangeRequest, Request: "C-0001", To: "jung.ciso@corp.example"}, account.MailFailed, 3)
	var sent struct {
		Sent int `json:"sent"`
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/mail/resend", who("park.sec@corp.example", m{"request": "C-0001"}), &sent); code != 200 || sent.Sent != 1 {
		t.Fatalf("mails sent again: %d %+v", code, sent)
	}
	var chg changeOut
	if code := call(t, portal, "POST", u+"/v1/accounts/changes/C-0001/approve", mine(m{"otp": otp(han)}), nil); code != 403 {
		t.Fatalf("a decision through the portal: %d", code)
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/changes/C-0001/approve", who("kim.storage@corp.example", m{"otp": otp("kim.storage@corp.example")}), &chg); code != 200 || chg.State != account.ReqApproved {
		t.Fatalf("approval of the change: %d %+v", code, chg)
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/changes/C-0001/reject", who("park.sec@corp.example", m{"otp": otp("park.sec@corp.example"), "reason": "x"}), nil); code != 409 {
		t.Fatalf("rejecting what was approved: %d", code)
	}
	if code := sync(""); code != 200 || !strings.Contains(strings.Join(ips.Console, " "), "10.20.2.44") {
		t.Fatalf("allowed IPs after the change: %d %v", code, ips)
	}
	// A role change is asked for at the console only.
	role := m{"kind": "roles", "subject": han, "roles": []string{"user"}, "reason": "업무 변경"}
	role["otp"] = otp("park.sec@corp.example")
	if code := call(t, gate, "POST", u+"/v1/accounts/changes", who("park.sec@corp.example", role), &filed); code != 200 || filed.Need != 2 {
		t.Fatalf("role change: %d %+v", code, filed)
	}
	role["subject"], role["otp"] = "kim.storage@corp.example", otp("park.sec@corp.example")
	if code := call(t, gate, "POST", u+"/v1/accounts/changes", who("park.sec@corp.example", role), &errOut); code != 400 || errOut.Reason != "approvers" {
		t.Fatalf("a change with too few approvers: %d %+v", code, errOut)
	}
	// Another OTP app, and new recovery codes.
	var again struct {
		OTPURI string `json:"otp_uri"`
	}
	if code := call(t, portal, "POST", u+"/v1/accounts/self/otp/start", mine(m{"otp": otp(han)}), &again); code != 200 || again.OTPURI == uris[han] {
		t.Fatalf("another OTP app: %d", code)
	}
	if code := call(t, portal, "POST", u+"/v1/accounts/self/otp/finish", mine(m{"otp": totp(t, again.OTPURI, clock)}), nil); code != 200 {
		t.Fatalf("another OTP app: %d", code)
	}
	uris[han] = again.OTPURI
	var fresh struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if code := call(t, portal, "POST", u+"/v1/accounts/self/recovery", mine(m{"otp": otp(han)}), &fresh); code != 200 || len(fresh.RecoveryCodes) != account.RecoveryCodes {
		t.Fatalf("new recovery codes: %d", code)
	}

	const next = "Another-Pass-77?"
	if code := call(t, portal, "POST", u+"/v1/accounts/self/password", mine(m{"password": pw + "x", "new_password": next, "otp": otp(han)}), nil); code != 403 {
		t.Fatalf("another password with a wrong one: %d", code)
	}
	if code := call(t, monitor, "POST", u+"/v1/accounts/self/password", mine(m{"password": pw, "new_password": next, "otp": otp(han)}), nil); code != 403 {
		t.Fatalf("another password through a node without that right: %d", code)
	}
	if code := call(t, portal, "POST", u+"/v1/accounts/self/password", mine(m{"password": pw, "new_password": next, "otp": otp(han)}), nil); code != 200 {
		t.Fatalf("another password: %d", code)
	}

	// Nothing a person typed or was mailed is in the answers' log or in
	// the audit log.
	raw, err := os.ReadFile(filepath.Join(f.dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	for what, secret := range map[string]string{"password": pw, "new password": next, "recovery code": recovery[0], "new recovery code": fresh.RecoveryCodes[0], "session": hs.Session, "OTP seed": strings.SplitN(strings.SplitN(uris[han], "secret=", 2)[1], "&", 2)[0]} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("the audit log holds the %s", what)
		}
	}

	// Mending an account with key shares is for the server itself.
	fix := m{"kind": "ip", "email": "kim.storage@corp.example", "ip": "10.20.1.16", "reason": "자리 이동"}
	with := func(shares ...string) m {
		in := m{"shares": shares}
		for k, v := range fix {
			in[k] = v
		}
		return in
	}
	for _, c := range []*http.Client{portal, gate, monitor, firewall} {
		for _, p := range []string{"/v1/accounts/emergency", "/v1/accounts/emergency/plan"} {
			if code := call(t, c, "POST", u+p, with(f.shares[:3]...), nil); code != 403 {
				t.Fatalf("%s over the network: %d", p, code)
			}
		}
	}
	var plan struct {
		Email string `json:"email"`
		IP    string `json:"ip"`
		Need  int    `json:"need"`
	}
	if code := call(t, local, "POST", f.local.URL+"/v1/accounts/emergency/plan", fix, &plan); code != 200 || plan.Need != 3 || plan.IP != "10.20.1.15" {
		t.Fatalf("plan: %d %+v", code, plan)
	}
	for name, shares := range map[string][]string{"none": nil, "two": f.shares[:2], "not hexadecimal": {f.shares[0], f.shares[1], "zz"}, "wrong": {f.shares[0], f.shares[1], f.shares[2][:len(f.shares[2])-2] + "00"}} {
		if code := call(t, local, "POST", f.local.URL+"/v1/accounts/emergency", with(shares...), nil); code != 400 {
			t.Fatalf("with %s: %d", name, code)
		}
	}
	if code := call(t, local, "POST", f.local.URL+"/v1/accounts/emergency", with(f.shares[2:5]...), nil); code != 200 {
		t.Fatalf("with three shares: %d", code)
	}
	box.take(t, account.MailEmergency, "kim.storage@corp.example")
	fix["ip"] = "10.20.1.15"
	if code := call(t, local, "POST", f.local.URL+"/v1/accounts/emergency", with(f.shares[:3]...), nil); code != 200 {
		t.Fatalf("and back: %d", code)
	}
}

func TestAccountClientsAreChecked(t *testing.T) {
	for name, c := range map[string]Client{
		"login without a door":      {Name: "gate", Allow: []string{PermAccountsLogin}},
		"a door without login":      {Name: "gate", Allow: []string{PermStatus}, Door: account.DoorConsole},
		"an unknown door":           {Name: "gate", Allow: []string{PermAccountsLogin}, Door: "back"},
		"the account secrets' key":  {Name: "gate", Allow: []string{PermDecrypt}, Keys: []string{"otp-seed"}},
		"the mail login's key":      {Name: "gate", Allow: []string{PermDecrypt}, Keys: []string{"mail-cred"}},
		"the setup permission":      {Name: "gate", Allow: []string{permLocal}},
		"lists without a login":     {Name: "gate", Allow: []string{PermAccountsRead}},
		"decisions without a login": {Name: "gate", Allow: []string{PermAccountsDecide}},
		"a misspelt account permit": {Name: "gate", Allow: []string{"accounts.logins"}, Door: account.DoorConsole},
	} {
		if _, err := New(nil, []Client{c}, Hardening{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// No pattern reaches the key of the account secrets.
	for _, keys := range [][]string{{"*"}, {"otp-*"}, {"otp-seed*"}, {"mail-*"}, {"m*"}} {
		c := Client{Name: "gate", Allow: []string{PermEncrypt, PermDecrypt}, Keys: keys}
		for _, key := range []string{"otp-seed", "mail-cred"} {
			if c.allows(PermEncrypt, key) || c.allows(PermDecrypt, key) {
				t.Errorf("%v reaches %s", keys, key)
			}
		}
	}
	for _, key := range []string{"otp-seed", "mail-cred"} {
		if (caller{local: true}).allows(PermDecrypt, key) || (caller{local: true}).allows(PermEncrypt, key) {
			t.Errorf("the admin socket may use %s", key)
		}
	}
}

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
		{Name: "portal-kr-01", Allow: []string{PermAccountsApply, PermAccountsLogin}, Door: account.DoorPortal},
		{Name: "gate-kr-01", Allow: []string{PermStatus, PermAccountsLogin, PermAccountsRead, PermAccountsDecide, PermAccountsManage}, Door: account.DoorConsole},
		{Name: "monitor", Allow: []string{PermStatus}},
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

	// Without a directory the routes say so.
	if code := call(t, gate, "GET", u+"/v1/accounts", nil, nil); code != 503 {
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
		Error string `json:"error"`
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
		if c := call(t, portal, "POST", u+"/v1/accounts/activation/start", m{"code": code}, &start); c != 200 || start.Email != email {
			t.Fatalf("activation start of %s: %d %+v", email, c, start)
		}
		uris[email] = start.OTPURI
		var fin struct {
			RecoveryCodes []string `json:"recovery_codes"`
		}
		if c := call(t, portal, "POST", u+"/v1/accounts/activation/finish", m{"code": code, "password": "short", "otp": "000000"}, nil); c != 400 {
			t.Fatalf("weak password: %d", c)
		}
		if c := call(t, portal, "POST", u+"/v1/accounts/activation/finish", m{"code": code, "password": pw, "otp": otp(email)}, &fin); c != 200 || len(fin.RecoveryCodes) != account.RecoveryCodes {
			t.Fatalf("activation of %s: %d", email, c)
		}
		return fin.RecoveryCodes
	}
	for _, a := range admins {
		email := a["email"].(string)
		activate(email, box.take(t, account.MailActivationCode, email).Code)
	}

	// An application through the portal.
	han := "han.dr@corp.example"
	app := m{"name": "한○○", "email": han, "dept": "스토리지운영팀", "phone": "02-555-0131", "ip": "10.20.2.31", "role": "operator", "reason": "DR 센터 노드 운영"}
	if code := call(t, gate, "POST", u+"/v1/accounts/signup", app, nil); code != 403 {
		t.Fatalf("an application through a gate node: %d", code)
	}
	bad := m{"name": "한○○", "email": "han@elsewhere.example", "dept": "x", "phone": "02-555-0131", "ip": "10.20.2.31", "role": "operator", "reason": "x"}
	if code := call(t, portal, "POST", u+"/v1/accounts/signup", bad, &errOut); code != 400 || !strings.Contains(errOut.Error, "company mail") {
		t.Fatalf("an application from another domain: %d %q", code, errOut.Error)
	}
	var signup struct {
		Handle string `json:"handle"`
	}
	if code := call(t, portal, "POST", u+"/v1/accounts/signup", app, &signup); code != 200 || signup.Handle == "" {
		t.Fatalf("signup: %d", code)
	}
	if code := call(t, portal, "POST", u+"/v1/accounts/signup/verify", m{"handle": signup.Handle, "code": "00000x"}, nil); code != 403 {
		t.Fatalf("a wrong mail code: %d", code)
	}
	var receipt struct {
		ID        string       `json:"id"`
		Need      int          `json:"need"`
		Approvers []contactOut `json:"approvers"`
	}
	if code := call(t, portal, "POST", u+"/v1/accounts/signup/verify", m{"handle": signup.Handle, "code": box.take(t, account.MailSignupCode, han).Code}, &receipt); code != 200 ||
		receipt.ID != "R-0001" || receipt.Need != 2 || len(receipt.Approvers) != 3 || receipt.Approvers[0].Phone == "" {
		t.Fatalf("receipt: %d %+v", code, receipt)
	}

	// The approvers decide in the console; the portal cannot pass a
	// decision on, and a decision needs the approver's own OTP.
	var reqs struct {
		Requests   []requestOut `json:"requests"`
		Unverified int          `json:"unverified"`
	}
	if code := call(t, portal, "GET", u+"/v1/accounts/requests", nil, nil); code != 403 {
		t.Fatalf("the portal listing applications: %d", code)
	}
	if code := call(t, gate, "GET", u+"/v1/accounts/requests", nil, &reqs); code != 200 || len(reqs.Requests) != 1 || reqs.Requests[0].State != account.ReqPending {
		t.Fatalf("requests: %d %+v", code, reqs)
	}
	approve := "/v1/accounts/requests/R-0001/approve"
	if code := call(t, portal, "POST", u+approve, m{"approver": "jung.ciso@corp.example", "otp": otp("jung.ciso@corp.example")}, nil); code != 403 {
		t.Fatalf("an approval through the portal: %d", code)
	}
	if code := call(t, gate, "POST", u+approve, m{"approver": "jung.ciso@corp.example", "otp": "000000"}, nil); code != 403 {
		t.Fatalf("an approval without the OTP: %d", code)
	}
	var one requestOut
	if code := call(t, gate, "POST", u+approve, m{"approver": "jung.ciso@corp.example", "otp": otp("jung.ciso@corp.example")}, &one); code != 200 || len(one.Approvals) != 1 {
		t.Fatalf("first approval: %d %+v", code, one)
	}
	if code := call(t, gate, "POST", u+approve, m{"approver": "jung.ciso@corp.example", "otp": otp("jung.ciso@corp.example")}, nil); code != 403 {
		t.Fatalf("the same approver again: %d", code)
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/requests/R-0404/approve", m{"approver": "kim.storage@corp.example", "otp": otp("kim.storage@corp.example")}, nil); code != 404 {
		t.Fatalf("an application that does not exist: %d", code)
	}
	if code := call(t, gate, "POST", u+approve, m{"approver": "kim.storage@corp.example", "otp": otp("kim.storage@corp.example")}, &one); code != 200 || one.State != account.ReqApproved {
		t.Fatalf("second approval: %d %+v", code, one)
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/requests/R-0001/reject", m{"approver": "park.sec@corp.example", "otp": otp("park.sec@corp.example"), "reason": "x"}, nil); code != 409 {
		t.Fatalf("rejecting what was approved: %d", code)
	}
	recovery := activate(han, box.take(t, account.MailApproved, han).Code)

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
	var ips struct {
		IPs []string `json:"ips"`
	}
	if code := call(t, gate, "GET", u+"/v1/accounts/allowed-ips", nil, &ips); code != 200 || len(ips.IPs) != 4 {
		t.Fatalf("allowed IPs: %d %v", code, ips.IPs)
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/lock", m{"by": "kim.storage@corp.example", "email": han, "reason": "부서 이동"}, nil); code != 403 {
		t.Fatalf("a lock by someone who is not a security administrator: %d", code)
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/lock", m{"by": "park.sec@corp.example", "email": han, "reason": "부서 이동"}, nil); code != 200 {
		t.Fatalf("lock: %d", code)
	}
	if code := call(t, gate, "GET", u+"/v1/accounts/allowed-ips", nil, &ips); code != 200 || len(ips.IPs) != 3 {
		t.Fatalf("allowed IPs after the lock: %d %v", code, ips.IPs)
	}
	// Unlocking is an approver's decision, with the approver's OTP.
	unlock := func(c *http.Client, approver, code string) int {
		return call(t, c, "POST", u+"/v1/accounts/unlock", m{"approver": approver, "otp": code, "email": han}, nil)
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
	if code := call(t, gate, "GET", u+"/v1/accounts/allowed-ips", nil, &ips); code != 200 || len(ips.IPs) != 4 {
		t.Fatalf("allowed IPs after the unlock: %d %v", code, ips.IPs)
	}
	if code := call(t, gate, "POST", u+"/v1/accounts/lock", m{"by": "park.sec@corp.example", "email": han, "reason": "부서 이동"}, nil); code != 200 {
		t.Fatalf("lock again: %d", code)
	}
	var list struct {
		Accounts []accountOut `json:"accounts"`
	}
	if code := call(t, gate, "GET", u+"/v1/accounts", nil, &list); code != 200 || len(list.Accounts) != 4 {
		t.Fatalf("accounts: %d", code)
	}
	for _, a := range list.Accounts {
		if a.Email == han && (a.State != account.StateLocked || a.RecoveryCodes != account.RecoveryCodes-1) {
			t.Fatalf("the locked account: %+v", a)
		}
	}

	// Nothing a person typed or was mailed is in the answers' log or in
	// the audit log.
	raw, err := os.ReadFile(filepath.Join(f.dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	for what, secret := range map[string]string{"password": pw, "recovery code": recovery[0], "OTP seed": strings.SplitN(strings.SplitN(uris[han], "secret=", 2)[1], "&", 2)[0]} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("the audit log holds the %s", what)
		}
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

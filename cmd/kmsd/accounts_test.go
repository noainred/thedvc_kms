package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/mailer/mailtest"
)

// otpNow is RFC 6238 written out apart from the key node's own.
func otpNow(t *testing.T, uri string, at time.Time) string {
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

// The whole way, with a mail server in between: mail test, first
// administrators from a file, activation with the code from the mail,
// login with the code from the next mail.
func TestAccountsEndToEnd(t *testing.T) {
	dir := t.TempDir()
	clientTLS := testCA(t, dir, "portal-kr-01")
	const mailPassword = "Mail-Server-Pass-1!"
	smtp := &mailtest.Server{StartTLS: true, Login: "\x00dvc-gate\x00" + mailPassword, NeedLogin: true}
	mailAddr, mailCA := mailtest.Start(t, smtp)
	addr := freeAddr(t)
	path := writeConfig(t, map[string]any{
		"region": "kr", "data_dir": filepath.Join(dir, "data"),
		"listen": addr,
		"tls": map[string]string{
			"cert": filepath.Join(dir, "server.pem"), "key": filepath.Join(dir, "server.key"), "client_ca": filepath.Join(dir, "ca.pem"),
		},
		"clients":  []api.Client{{Name: "portal-kr-01", Allow: []string{api.PermAccountsApply, api.PermAccountsLogin}, Door: "portal"}},
		"accounts": map[string]any{"domains": []string{"corp.example"}, "management_nets": []string{"10.20.0.0/16"}},
		"mail":     map[string]string{"server": mailAddr, "ca_file": mailCA, "username": "dvc-gate", "from": "dvc-gate@corp.example", "contact": "보안팀(내선 1234)"},
	})
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() { done <- serve(ctx, cfg, ready) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("serve stopped early: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not come up")
	}
	a, err := newAdmin("", path)
	if err != nil {
		t.Fatal(err)
	}
	var initOut struct {
		Shares []string `json:"shares"`
	}
	if err := a.do("POST", "/v1/sys/init", map[string]int{"shares": 5, "threshold": 3}, &initOut); err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{0, 2, 4} {
		if err := a.do("POST", "/v1/sys/unseal", map[string]string{"share": initOut.Shares[i]}, nil); err != nil {
			t.Fatal(err)
		}
	}

	admins := filepath.Join(dir, "admins.json")
	if err := os.WriteFile(admins, []byte(`[
  {"name": "정○○", "email": "jung.ciso@corp.example", "phone": "02-555-0101", "ip": "10.20.1.11", "roles": ["auditor"], "approver": true},
  {"name": "박○○", "email": "park.sec@corp.example", "phone": "02-555-0102", "ip": "10.20.1.30", "roles": ["security", "key-admin"], "approver": true},
  {"name": "김○○", "email": "kim.storage@corp.example", "phone": "02-555-0103", "ip": "10.20.1.15", "roles": ["user", "operator"], "approver": true}
]`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Not before the mail test, and not to an address outside the company.
	if err := cmdAccountsSetup(a, []string{admins}); err == nil || !strings.Contains(err.Error(), "test mail") {
		t.Fatalf("setup before the mail test: %v", err)
	}
	if err := cmdMailTest(a, []string{"someone@elsewhere.example"}); err == nil {
		t.Fatal("a test mail went to an outside address")
	}
	// The mail server wants a login. Without the password nothing goes
	// out; a wrong one is refused by the mail server; the right one is
	// kept encrypted and works.
	if err := cmdMailTest(a, []string{"park.sec@corp.example"}); err == nil || !strings.Contains(err.Error(), "mail-password") {
		t.Fatalf("a test mail without the mail server password: %v", err)
	}
	setPassword := func(pw string) {
		t.Helper()
		if err := a.do("PUT", "/v1/mail/password", map[string]string{"password": pw}, nil); err != nil {
			t.Fatal(err)
		}
	}
	setPassword("not-the-password")
	if err := cmdMailTest(a, []string{"park.sec@corp.example"}); err == nil {
		t.Fatal("a test mail with a wrong mail server password")
	}
	setPassword(mailPassword)
	if err := cmdAccountsSetup(a, []string{admins}); err == nil {
		t.Fatal("setup right after a new password, before it was seen to work")
	}
	if err := cmdMailTest(a, []string{"park.sec@corp.example"}); err != nil {
		t.Fatal(err)
	}
	if err := cmdMailPassword(a, []string{"status"}); err != nil {
		t.Fatal(err)
	}
	if err := cmdAccountsSetup(a, []string{admins}); err != nil {
		t.Fatal(err)
	}
	if err := cmdAccountsSetup(a, []string{admins}); err == nil {
		t.Fatal("the first administrators were registered twice")
	}

	// mailTo waits for a mail with the subject to arrive for the address.
	seen := 0
	mailTo := func(to, subject string) string {
		t.Helper()
		for i := 0; i < 500; i++ {
			all := smtp.Mails()
			for ; seen < len(all); seen++ {
				head, body, err := mailtest.Read(all[seen])
				if err != nil {
					t.Fatal(err)
				}
				if head["To"] == to && strings.Contains(head["Subject"], subject) {
					seen++
					return body
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("no %q mail for %s", subject, to)
		return ""
	}
	portal := &http.Client{Transport: &http.Transport{TLSClientConfig: clientTLS}, Timeout: 10 * time.Second}
	call := func(p string, in, out any) int {
		t.Helper()
		b, _ := json.Marshal(in)
		resp, err := portal.Post("https://"+addr+p, "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if out != nil && resp.StatusCode == 200 {
			if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
				t.Fatal(err)
			}
		}
		return resp.StatusCode
	}

	// Activation with the code from the mail.
	const who, password = "park.sec@corp.example", "Correct-horse-42!"
	body := mailTo(who, "계정 활성화 코드")
	code := regexp.MustCompile(`활성화 코드 · (\S+)`).FindStringSubmatch(body)
	if code == nil {
		t.Fatalf("no activation code in the mail:\n%s", body)
	}
	var start struct {
		Email  string `json:"email"`
		OTPURI string `json:"otp_uri"`
	}
	if c := call("/v1/accounts/activation/start", map[string]string{"source": "10.20.1.30", "code": code[1]}, &start); c != 200 || start.Email != who {
		t.Fatalf("activation start: %d %+v", c, start)
	}
	var fin struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if c := call("/v1/accounts/activation/finish", map[string]string{"source": "10.20.1.30", "code": code[1], "password": password, "otp": otpNow(t, start.OTPURI, time.Now())}, &fin); c != 200 || len(fin.RecoveryCodes) != 6 {
		t.Fatalf("activation finish: %d", c)
	}
	mailTo(who, "계정이 활성화됐습니다")

	// Login: password, then the mailed code together with the OTP. The
	// OTP of the activation is used up, so this one is of the next step.
	var login struct {
		Ticket string `json:"ticket"`
	}
	if c := call("/v1/accounts/login/start", map[string]string{"email": who, "password": password, "source": "10.20.1.30"}, &login); c != 200 {
		t.Fatalf("login start: %d", c)
	}
	body = mailTo(who, "로그인 인증번호")
	mailCode := regexp.MustCompile(`인증번호 · (\d{6})`).FindStringSubmatch(body)
	if mailCode == nil {
		t.Fatalf("no code in the login mail:\n%s", body)
	}
	var id struct {
		Email    string   `json:"email"`
		Roles    []string `json:"roles"`
		Approver bool     `json:"approver"`
	}
	if c := call("/v1/accounts/login/finish", map[string]string{"ticket": login.Ticket, "otp": otpNow(t, start.OTPURI, time.Now().Add(30*time.Second)),
		"mail_code": mailCode[1], "source": "10.20.1.30"}, &id); c != 200 || id.Email != who || !id.Approver || len(id.Roles) != 2 {
		t.Fatalf("login finish: %d %+v", c, id)
	}

	// The PC of that account changed and nobody is left to approve it.
	mend := func(args []string, typed ...string) error {
		t.Helper()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		if _, err := w.WriteString(strings.Join(typed, "\n") + "\n"); err != nil {
			t.Fatal(err)
		}
		w.Close()
		return emergency(a, args, newLines(r))
	}
	toNew := []string{"ip", who, "10.20.1.31"}
	if err := mend(toNew, "자리 이동", initOut.Shares[0], initOut.Shares[1]); err == nil || !strings.Contains(err.Error(), "nothing was done") {
		t.Fatalf("with two shares: %v", err)
	}
	if err := mend(toNew, "자리 이동", initOut.Shares[0], initOut.Shares[1], initOut.Shares[1]); err == nil {
		t.Fatal("with one share twice")
	}
	if err := mend(toNew, "", initOut.Shares[0], initOut.Shares[1], initOut.Shares[2]); err == nil {
		t.Fatal("without a reason")
	}
	for _, args := range [][]string{nil, {"ip"}, {"ip", who}, {"unlock"}, {"unlock", who, "10.20.1.31"}, {"roles", who}, {"ip", who, "10.20.1.31", "x"}} {
		if err := mend(args, "자리 이동"); err == nil || !strings.Contains(err.Error(), "usage") {
			t.Fatalf("%v: %v", args, err)
		}
	}
	if err := mend(toNew, "자리 이동", initOut.Shares[1], initOut.Shares[3], initOut.Shares[4]); err != nil {
		t.Fatal(err)
	}
	if body := mailTo(who, "비상 절차로 계정이 변경됐습니다"); !strings.Contains(body, "사유: 자리 이동") || strings.Contains(body, "10.20.1.31") {
		t.Fatalf("the mail about it:\n%s", body)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop")
	}
	// What went over the wire was encrypted, and the audit log has who
	// was mailed what kind, without a word of the mails.
	if len(smtp.Clear()) != 0 {
		t.Fatalf("sent without encryption: %q", smtp.Clear())
	}
	logText, err := os.ReadFile(filepath.Join(dir, "data", "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"action":"mail.send"`, `"kind":"activation-code"`, `"kind":"login-code"`, `"action":"account.setup"`, `"action":"account.login"`, `"action":"account.emergency"`} {
		if !strings.Contains(string(logText), want) {
			t.Errorf("the audit log lacks %s", want)
		}
	}
	secrets := map[string]string{"activation code": code[1], "login code": mailCode[1], "password": password, "recovery code": fin.RecoveryCodes[0],
		"mail server password": mailPassword, "wrong mail server password": "not-the-password",
		"key share": initOut.Shares[1]}
	for what, secret := range secrets {
		if strings.Contains(string(logText), secret) {
			t.Errorf("the audit log holds the %s", what)
		}
	}
	// Nor is the mail server password in the store, in any form a
	// reader of the file could use.
	db, err := os.ReadFile(filepath.Join(dir, "data", "kms.db"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(db, []byte(mailPassword)) {
		t.Error("the store holds the mail server password in plain")
	}
	if !strings.Contains(string(logText), `"action":"mail.password.set"`) {
		t.Error("the audit log lacks the entering of the mail server password")
	}
}

func TestAccountsConfigIsChecked(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{
			"region": "kr", "data_dir": t.TempDir(),
			"accounts": map[string]any{"domains": []string{"corp.example"}},
			"mail":     map[string]any{"server": "mail.corp.example:587", "from": "dvc-gate@corp.example", "contact": "보안팀"},
		}
	}
	if _, err := loadConfig(writeConfig(t, base())); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(map[string]any){
		"accounts without mail":    func(c map[string]any) { delete(c, "mail") },
		"mail without accounts":    func(c map[string]any) { delete(c, "accounts") },
		"no domains":               func(c map[string]any) { c["accounts"] = map[string]any{} },
		"a network that is none":   func(c map[string]any) { c["accounts"].(map[string]any)["management_nets"] = []string{"10.20.0.0"} },
		"a mail password in plain": func(c map[string]any) { c["mail"].(map[string]any)["password"] = "x" },
	} {
		c := base()
		change(c)
		if _, err := loadConfig(writeConfig(t, c)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// What only the mailer can tell stops the key node from starting.
	for name, change := range map[string]func(map[string]any){
		"mail without encryption": func(m map[string]any) { m["tls"] = "none" },
		"no contact":              func(m map[string]any) { delete(m, "contact") },
		"no sender":               func(m map[string]any) { delete(m, "from") },
	} {
		c := base()
		change(c["mail"].(map[string]any))
		cfg, err := loadConfig(writeConfig(t, c))
		if err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err = serve(ctx, cfg, nil)
		cancel()
		if err == nil {
			t.Errorf("%s: the key node started", name)
		}
	}
}

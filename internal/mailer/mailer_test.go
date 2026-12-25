package mailer

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/mailer/mailtest"
)

type rig struct {
	t      *testing.T
	dir    string
	caFile string
	log    *audit.Log
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, dir: t.TempDir()}
	var err error
	if r.log, err = audit.Open(filepath.Join(r.dir, "audit.log")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.log.Close() })
	return r
}

// start runs a mail server and keeps the file of its CA.
func (r *rig) start(s *mailtest.Server) string {
	r.t.Helper()
	addr, ca := mailtest.Start(r.t, s)
	r.caFile = ca
	return addr
}

func (r *rig) mailer(server, mode string, change func(*Config)) *Mailer {
	r.t.Helper()
	cfg := Config{Server: server, TLS: mode, CAFile: r.caFile, From: "dvc-gate@corp.example", Contact: "보안팀(내선 1234)",
		Audit: r.log, Wait: func(int) time.Duration { return time.Millisecond }, Logf: r.t.Logf}
	if change != nil {
		change(&cfg)
	}
	m, err := New(cfg)
	if err != nil {
		r.t.Fatal(err)
	}
	return m
}

func (r *rig) auditText() string {
	raw, err := os.ReadFile(filepath.Join(r.dir, "audit.log"))
	if err != nil {
		r.t.Fatal(err)
	}
	return string(raw)
}

var loginMail = account.Mail{Kind: account.MailLoginCode, To: "han.dr@corp.example", Account: "han.dr@corp.example", Code: "402917", TTL: 5 * time.Minute, At: time.Now()}

func read(t *testing.T, raw string) (map[string]string, string) {
	t.Helper()
	head, body, err := mailtest.Read(raw)
	if err != nil {
		t.Fatal(err)
	}
	return head, body
}

func TestSendOverTLS(t *testing.T) {
	for _, mode := range []string{TLSImplicit, TLSStart} {
		r := newRig(t)
		s := &mailtest.Server{Implicit: mode == TLSImplicit, StartTLS: mode == TLSStart}
		m := r.mailer(r.start(s), mode, nil)
		if err := m.Check(context.Background()); err != nil {
			t.Fatalf("%s: check: %v", mode, err)
		}
		if err := m.SendNow(context.Background(), loginMail); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		got := s.Mails()
		if len(got) != 1 {
			t.Fatalf("%s: %d mails arrived", mode, len(got))
		}
		head, body := read(t, got[0])
		if head["Subject"] != "[the DVC Gate KMS] 로그인 인증번호" {
			t.Fatalf("%s: subject %q", mode, head["Subject"])
		}
		if head["From"] != "dvc-gate@corp.example" || head["To"] != loginMail.To || head["Content-Transfer-Encoding"] != "base64" || head["Message-ID"] == "" {
			t.Fatalf("%s: headers %v", mode, head)
		}
		if !strings.Contains(body, "인증번호 · 402917 · 5분 동안 유효") || !strings.Contains(body, "보안팀(내선 1234)") {
			t.Fatalf("%s: body %q", mode, body)
		}
		if len(s.Clear()) != 0 {
			t.Fatalf("%s: sent without encryption: %q", mode, s.Clear())
		}
		// The record says who got which kind of mail, and nothing of what
		// the mail said.
		log := r.auditText()
		for _, want := range []string{`"action":"mail.send"`, `"target":"han.dr@corp.example"`, `"kind":"login-code"`} {
			if !strings.Contains(log, want) {
				t.Errorf("%s: the audit log lacks %s", mode, want)
			}
		}
		if strings.Contains(log, "402917") || strings.Contains(log, "인증번호") {
			t.Errorf("%s: the audit log holds what the mail said", mode)
		}
	}
}

func TestNothingGoesOutUnprotected(t *testing.T) {
	ctx := context.Background()
	// A server without STARTTLS.
	r := newRig(t)
	plain := &mailtest.Server{}
	m := r.mailer(r.start(plain), TLSStart, nil)
	if err := m.SendNow(ctx, loginMail); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("a server without STARTTLS: %v", err)
	}
	if len(plain.Mails()) != 0 || len(plain.Clear()) != 0 {
		t.Fatalf("something went out in the clear: %q", plain.Clear())
	}
	if !strings.Contains(r.auditText(), `"action":"mail.failed"`) {
		t.Fatal("the failure was not recorded")
	}

	// A certificate from a CA that is not trusted, and one for another name.
	r = newRig(t)
	s := &mailtest.Server{Implicit: true}
	addr := r.start(s)
	other := newRig(t)
	other.start(&mailtest.Server{Implicit: true})
	if err := r.mailer(addr, TLSImplicit, func(c *Config) { c.CAFile = other.caFile }).SendNow(ctx, loginMail); err == nil {
		t.Fatal("a certificate from another CA was accepted")
	}
	if err := r.mailer(addr, TLSImplicit, func(c *Config) { c.CAFile = "" }).SendNow(ctx, loginMail); err == nil {
		t.Fatal("a certificate from a CA nobody listed was accepted")
	}
	if err := r.mailer(strings.Replace(addr, "localhost", "127.0.0.1", 1), TLSImplicit, nil).SendNow(ctx, loginMail); err == nil {
		t.Fatal("a certificate for another name was accepted")
	}
	if len(s.Mails()) != 0 {
		t.Fatal("a mail arrived at a server that was not verified")
	}

	// An address that would add a header, and a mail kind without a text.
	m = r.mailer(addr, TLSImplicit, nil)
	bad := loginMail
	bad.To = "han.dr@corp.example\r\nBcc: someone@elsewhere.example"
	if err := m.SendNow(ctx, bad); err == nil {
		t.Fatal("an address with a line break was accepted")
	}
	if err := m.SendNow(ctx, account.Mail{Kind: "surprise", To: loginMail.To}); err == nil {
		t.Fatal("a mail kind without a text was sent")
	}
	if len(s.Mails()) != 0 {
		t.Fatal("a refused mail arrived")
	}

	// Without the audit record nothing is sent.
	r.log.Close()
	if err := m.SendNow(ctx, loginMail); err == nil || len(s.Mails()) != 0 {
		t.Fatalf("a mail went out without a record: %v", err)
	}
}

func TestLogin(t *testing.T) {
	r := newRig(t)
	s := &mailtest.Server{StartTLS: true, Login: "\x00dvc-gate\x00Mail-Server-Pass-1!"}
	addr := r.start(s)
	asked := 0
	password := func() (string, error) { asked++; return "Mail-Server-Pass-1!", nil }
	m := r.mailer(addr, TLSStart, func(c *Config) { c.Username, c.Password = "dvc-gate", password })
	if err := m.SendNow(context.Background(), loginMail); err != nil || len(s.Mails()) != 1 || asked != 1 {
		t.Fatalf("login: %v, %d mails, password asked %d times", err, len(s.Mails()), asked)
	}
	if len(s.Clear()) != 0 {
		t.Fatalf("the login went out without encryption: %q", s.Clear())
	}
	wrong := r.mailer(addr, TLSStart, func(c *Config) {
		c.Username, c.Password = "dvc-gate", func() (string, error) { return "not-it", nil }
	})
	if err := wrong.SendNow(context.Background(), loginMail); err == nil || len(s.Mails()) != 1 {
		t.Fatalf("a wrong password: %v", err)
	}
	if strings.Contains(r.auditText(), "Mail-Server-Pass") || strings.Contains(r.auditText(), "not-it") {
		t.Fatal("the audit log holds a mail server password")
	}
}

func TestThreeTries(t *testing.T) {
	r := newRig(t)
	s := &mailtest.Server{Implicit: true}
	s.FailNext(2)
	m := r.mailer(r.start(s), TLSImplicit, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	wait := func(what string, ok func() bool) {
		t.Helper()
		for i := 0; i < 500; i++ {
			if ok() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", what)
	}
	// Two failures, then it arrives.
	m.Send(loginMail)
	wait("the third try", func() bool { return len(s.Mails()) == 1 })
	if strings.Contains(r.auditText(), "mail.failed") {
		t.Fatal("a mail that arrived was recorded as failed")
	}
	// Three failures: given up and recorded.
	s.FailNext(3)
	m.Send(loginMail)
	wait("the record of the failure", func() bool { return strings.Contains(r.auditText(), `"action":"mail.failed"`) })
	if len(s.Mails()) != 1 {
		t.Fatal("a mail arrived after three failures")
	}
}

func TestConfigIsChecked(t *testing.T) {
	r := newRig(t)
	base := Config{Server: "mail.corp.example:587", From: "dvc-gate@corp.example", Contact: "보안팀", Audit: r.log}
	if _, err := New(base); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Config){
		"no port":             func(c *Config) { c.Server = "mail.corp.example" },
		"no encryption":       func(c *Config) { c.TLS = "none" },
		"a named sender":      func(c *Config) { c.From = "DVC <dvc-gate@corp.example>" },
		"no sender":           func(c *Config) { c.From = "" },
		"no contact":          func(c *Config) { c.Contact = " " },
		"no audit log":        func(c *Config) { c.Audit = nil },
		"user, no password":   func(c *Config) { c.Username = "dvc-gate" },
		"password, no user":   func(c *Config) { c.Password = func() (string, error) { return "x", nil } },
		"a CA file not there": func(c *Config) { c.CAFile = filepath.Join(r.dir, "none.pem") },
	} {
		c := base
		change(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTexts(t *testing.T) {
	at := time.Date(2026, 12, 24, 9, 20, 0, 0, time.UTC)
	approvers := []account.Contact{{Name: "정○○", Email: "jung.ciso@corp.example", Phone: "02-555-0101", Roles: []string{account.RoleAuditor}}}
	base := account.Mail{To: "han.dr@corp.example", Name: "한○○", Dept: "스토리지운영팀", Account: "han.dr@corp.example", Request: "R-0031",
		Role: account.RoleOperator, Reason: "DR 센터 노드 운영 담당 배정", By: []string{"jung.ciso@corp.example", "kim.storage@corp.example"},
		At: at, Expires: at.Add(15 * time.Minute), Approvers: approvers}
	base.Change, base.Need, base.Result, base.Failed = account.ChangeIP, 1, account.ReqApproved, account.MailReceipt
	withCode := map[string]bool{account.MailSignupCode: true, account.MailApproved: true, account.MailLoginCode: true, account.MailActivationCode: true, account.MailMFAReset: true}
	kinds := []string{account.MailSignupCode, account.MailReceipt, account.MailApprovalRequest, account.MailApproved, account.MailRejected, account.MailLoginCode,
		account.MailExists, account.MailExpired, account.MailActivationCode, account.MailActivated, account.MailLocked, mailTest,
		account.MailChangeReceipt, account.MailChangeRequest, account.MailChangeNotice, account.MailChangeResult, account.MailMFAReset,
		account.MailOTPChanged, account.MailPassword, account.MailRecoveryNew, account.MailUndelivered, account.MailFirewall, account.MailEmergency, account.MailBackup,
		account.MailShut, account.MailOpened, account.MailDecided, account.MailRekey, account.MailNode}
	for _, kind := range kinds {
		m := base
		m.Kind = kind
		if kind == account.MailDecided {
			m.Result = account.DecidedApprove
		}
		if kind == account.MailRekey {
			m.Result = account.RekeyBegun
		}
		if kind == account.MailNode {
			m.Result, m.Account = account.NodeCode, "gate-kr-01"
		}
		if withCode[kind] {
			m.Code, m.TTL = "CODE-7", 24*time.Hour
		}
		subject, body, err := compose(m, "보안팀", time.UTC)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if !strings.HasPrefix(subject, "[the DVC Gate KMS] ") || strings.ContainsAny(subject, "\r\n") || body == "" {
			t.Errorf("%s: subject %q", kind, subject)
		}
		if withCode[kind] != strings.Contains(body, "CODE-7") {
			t.Errorf("%s: code in the body: %v", kind, strings.Contains(body, "CODE-7"))
		}
		// No links, and nothing that names a machine.
		for _, no := range []string{"http", "://", "10.20.", "8443", "9444"} {
			if strings.Contains(body, no) || strings.Contains(subject, no) {
				t.Errorf("%s: the mail holds %q", kind, no)
			}
		}
		// A code where none belongs, or none where one does, is refused.
		if withCode[kind] {
			m.Code = ""
		} else {
			m.Code = "CODE-7"
		}
		if _, _, err := compose(m, "보안팀", time.UTC); err == nil {
			t.Errorf("%s: composed with the code the wrong way round", kind)
		}
	}
	m := base
	m.Kind = account.MailReceipt
	subject, body, _ := compose(m, "보안팀", time.UTC)
	for _, want := range []string{"한○○ 님의 계정 신청을 접수했습니다.", "신청 역할: 운영자", "접수: 12-24 09:20", "결재자 중 2명", "7일 안에", "- 정○○ · 감사자 · jung.ciso@corp.example · 02-555-0101"} {
		if !strings.Contains(body, want) {
			t.Errorf("the receipt lacks %q:\n%s", want, body)
		}
	}
	if subject != "[the DVC Gate KMS] 계정 신청이 접수됐습니다 (R-0031)" {
		t.Errorf("receipt subject %q", subject)
	}
	m.Kind, m.Code, m.TTL = account.MailApproved, "ABCDE-FGHJK", 24*time.Hour
	if _, body, _ = compose(m, "보안팀", time.UTC); !strings.Contains(body, "승인: jung.ciso, kim.storage · 12-24 09:20") || !strings.Contains(body, "24시간 안에") {
		t.Errorf("the approval mail:\n%s", body)
	}
}

func TestTextsAboutNodes(t *testing.T) {
	at := time.Date(2026, 12, 24, 9, 20, 0, 0, time.UTC)
	seen := map[string]string{}
	for what, want := range map[string]string{
		account.NodeCode: "gate-kr-01", account.NodeEnrolled: "gate-kr-01", account.NodeRevoked: "서버 반납", account.NodeCopied: "둘 다 막았습니다",
		account.NodeUnknown: "발급 기록이 없는", account.NodeEnding: "12-24 21:20", account.NodeCA: "12-24 21:20", account.NodeCARoot: "모두 막았습니다", account.NodeCAEnding: "12-24 21:20",
	} {
		m := account.Mail{Kind: account.MailNode, Account: "gate-kr-01", Result: what, Reason: "서버 반납", By: []string{"jung.ciso@corp.example"}, At: at, Expires: at.Add(12 * time.Hour)}
		subject, body, err := compose(m, "보안팀", time.UTC)
		if err != nil || !strings.Contains(body, want) {
			t.Errorf("%s: %v\n%s", what, err, body)
		}
		if other, ok := seen[subject]; ok {
			t.Errorf("%s and %s have the same subject", what, other)
		}
		seen[subject] = what
	}
	if _, _, err := compose(account.Mail{Kind: account.MailNode, Result: "?"}, "보안팀", time.UTC); err == nil {
		t.Error("a mail about something there are no words for")
	}
}

// The mail about a decision is there to be compared with what the screen
// showed, so it says all of it.
func TestTextOfADecision(t *testing.T) {
	at := time.Date(2026, 12, 24, 9, 20, 0, 0, time.UTC)
	base := account.Mail{Kind: account.MailDecided, To: "jung.ciso@corp.example", Account: "han.dr@corp.example", Request: "R-0031",
		Role: account.RoleOperator, Result: account.DecidedApprove, At: at}
	for name, c := range map[string]struct {
		change func(*account.Mail)
		want   []string
	}{
		"an application": {func(m *account.Mail) {}, []string{"R-0031", "han.dr@corp.example", "계정 신청(운영자)", "승인"}},
		"a change": {func(m *account.Mail) {
			m.Request, m.Change, m.Role, m.Result = "C-0004", account.ChangeRoles, "security", account.DecidedReject
		}, []string{"C-0004", "역할 변경(보안 관리자)", "거부"}},
		"an unlock": {func(m *account.Mail) { m.Request, m.Role, m.Result = "", "", account.DecidedUnlock }, []string{"han.dr@corp.example", "잠긴 계정", "잠금 해제"}},
	} {
		m := base
		c.change(&m)
		_, body, err := compose(m, "보안팀", time.UTC)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range c.want {
			if !strings.Contains(body, w) {
				t.Errorf("%s: %q is missing:\n%s", name, w, body)
			}
		}
	}
	base.Result = "something"
	if _, _, err := compose(base, "보안팀", time.UTC); err == nil {
		t.Error("a decision nobody knows was worded")
	}
}

func TestTextsOfChanges(t *testing.T) {
	at := time.Date(2026, 12, 24, 9, 20, 0, 0, time.UTC)
	base := account.Mail{Kind: account.MailChangeResult, To: "han.dr@corp.example", Name: "한○○", Account: "han.dr@corp.example", Request: "C-0004",
		Role: "user,operator", Reason: "담당 변경", By: []string{"jung.ciso@corp.example"}, At: at, Need: 2, Result: account.ReqApproved}
	for _, c := range []struct {
		change string
		grant  bool
		want   string
	}{
		{account.ChangeIP, false, "접속 IP 변경"},
		{account.ChangeRoles, false, "역할 변경(장비 사용자 · 운영자)"},
		{account.ChangeApprover, true, "결재 권한 부여"},
		{account.ChangeApprover, false, "결재 권한 회수"},
		{account.ChangeMFAReset, false, "MFA 초기화"},
	} {
		for _, kind := range []string{account.MailChangeReceipt, account.MailChangeRequest, account.MailChangeNotice, account.MailChangeResult} {
			m := base
			m.Kind, m.Change, m.Grant = kind, c.change, c.grant
			if _, body, err := compose(m, "보안팀", time.UTC); err != nil || !strings.Contains(body, c.want) {
				t.Errorf("%s of %s: %v\n%s", kind, c.change, err, body)
			}
		}
	}
	for result, want := range map[string]string{account.ReqApproved: "승인돼 적용됐습니다", account.ReqRejected: "사유: 담당 변경", account.ReqExpired: "7일 안에 처리되지 않아"} {
		m := base
		m.Change, m.Result = account.ChangeIP, result
		if _, body, err := compose(m, "보안팀", time.UTC); err != nil || !strings.Contains(body, want) {
			t.Errorf("%s: %v\n%s", result, err, body)
		}
	}
	m := base
	m.Result = "maybe"
	if _, _, err := compose(m, "보안팀", time.UTC); err == nil {
		t.Error("a result nobody knows was put into words")
	}
	// The notice about a mail that failed names every kind that is
	// followed, and not by its internal name.
	for _, kind := range []string{account.MailReceipt, account.MailApprovalRequest, account.MailApproved, account.MailRejected, account.MailExpired,
		account.MailActivationCode, account.MailChangeReceipt, account.MailChangeRequest, account.MailChangeNotice, account.MailChangeResult, account.MailMFAReset} {
		if mailNames[kind] == "" {
			t.Errorf("no name for %s", kind)
		}
	}
}

func TestReport(t *testing.T) {
	r := newRig(t)
	s := &mailtest.Server{Implicit: true}
	type told struct {
		state string
		tries int
	}
	got := make(chan told, 16)
	report := func(m account.Mail, state string, tries int) {
		if m.To != loginMail.To || m.Kind != loginMail.Kind {
			t.Errorf("told about another mail: %s to %s", m.Kind, m.To)
		}
		got <- told{state, tries}
	}
	m := r.mailer(r.start(s), TLSImplicit, func(c *Config) { c.Report = report })
	expect := func(want ...told) {
		t.Helper()
		for _, w := range want {
			select {
			case g := <-got:
				if g != w {
					t.Fatalf("told %+v, want %+v", g, w)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("not told %+v", w)
			}
		}
	}
	// A mail that never gets into the queue is reported, too. Nothing
	// takes mails out yet.
	for i := 0; i < queueSize; i++ {
		if !m.lanes[laneLogin].put(job{msg: loginMail}) {
			t.Fatal("full too early")
		}
	}
	m.Send(loginMail)
	expect(told{account.MailFailed, 0})
	m.lanes[laneLogin].jobs = nil

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	m.Send(loginMail)
	expect(told{account.MailSent, 1})
	s.FailNext(1)
	m.Send(loginMail)
	expect(told{account.MailRetrying, 1}, told{account.MailSent, 2})
	s.FailNext(3)
	m.Send(loginMail)
	expect(told{account.MailRetrying, 1}, told{account.MailRetrying, 2}, told{account.MailFailed, 3})
	// Without the audit record it is not sent, and that is said.
	before := len(s.Mails())
	r.log.Close()
	m.Send(loginMail)
	expect(told{account.MailFailed, 0})
	if len(s.Mails()) != before {
		t.Fatal("a mail went out without a record")
	}
}

// A mail that cannot be delivered, or waits to be tried again, keeps no
// other mail from going out. Anybody can cause such mails.
func TestAMailInTroubleHoldsUpNoOther(t *testing.T) {
	r := newRig(t)
	s := &mailtest.Server{StartTLS: true}
	m := r.mailer(r.start(s), TLSStart, func(c *Config) { c.Wait = nil }) // the real pauses: 10 seconds, then a minute
	const busy, person = "busy@corp.example", "jung.ciso@corp.example"
	s.Refuse(busy, "450 mailbox busy, try later")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	start := time.Now()
	for i := 0; i < 20; i++ {
		m.Send(account.Mail{Kind: account.MailSignupCode, To: busy, Code: "123456", TTL: time.Minute, At: start})
		m.Send(account.Mail{Kind: account.MailLoginCode, To: busy, Code: "123456", TTL: time.Minute, At: start})
	}
	m.Send(account.Mail{Kind: account.MailSignupCode, To: person, Code: "123456", TTL: time.Minute, At: start})
	m.Send(account.Mail{Kind: account.MailLoginCode, To: person, Code: "123456", TTL: time.Minute, At: start})
	for len(s.Mails()) < 2 {
		if time.Since(start) > 8*time.Second {
			t.Fatalf("after %v only %d of 2 mails arrived", time.Since(start), len(s.Mails()))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// What another try would not change is not tried again.
func TestARefusalForGoodIsFinal(t *testing.T) {
	r := newRig(t)
	s := &mailtest.Server{StartTLS: true}
	type told struct {
		to, state string
		tries     int
	}
	got := make(chan told, 10)
	m := r.mailer(r.start(s), TLSStart, func(c *Config) {
		c.Report = func(msg account.Mail, state string, tries int) { got <- told{msg.To, state, tries} }
	})
	s.Refuse("nobody@corp.example", "550 5.1.1 no such user")
	s.Refuse("later@corp.example", "450 4.2.1 try later")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	for _, c := range []struct {
		to    string
		tries int
	}{{"nobody@corp.example", 1}, {"a..b@corp.example", 1}, {"later@corp.example", Tries}} {
		m.Send(account.Mail{Kind: account.MailLoginCode, To: c.to, Code: "123456", TTL: time.Minute, At: time.Now()})
		for {
			g := <-got
			if g.state == account.MailRetrying {
				continue
			}
			if want := (told{c.to, account.MailFailed, c.tries}); g != want {
				t.Errorf("told %+v, want %+v", g, want)
			}
			break
		}
	}
}

// The mails about the root key say what has happened and what to do with
// an old share, and to a holder which share is theirs.
func TestTextsOfARekey(t *testing.T) {
	at := time.Date(2026, 12, 24, 9, 20, 0, 0, time.UTC)
	base := account.Mail{Kind: account.MailRekey, To: "han.dr@corp.example", Reason: "이○○ 부서 이동", By: []string{"jung.ciso@corp.example", "park.sec@corp.example"}, At: at, Need: 3}
	for _, c := range []struct {
		result   string
		share    int
		want, no string
	}{
		{account.RekeyBegun, 0, "kmsd rekey-stop", "없애 주세요"},
		{account.RekeyDone, 0, "확인한 뒤 없애 주세요", "번 조각을 보관합니다"},
		{account.RekeyDone, 2, "2번 조각을 보관합니다", ""},
		{account.RekeyStopped, 0, "바뀐 것은 없습니다", "앞의 조각을 갖고 있다면"},
	} {
		m := base
		m.Result, m.Share = c.result, c.share
		_, body, err := compose(m, "보안팀", time.UTC)
		if err != nil || !strings.Contains(body, c.want) || c.no != "" && strings.Contains(body, c.no) || !strings.Contains(body, "사유: 이○○ 부서 이동") || !strings.Contains(body, "승인: jung.ciso, park.sec") {
			t.Errorf("%s, share %d: %v\n%s", c.result, c.share, err, body)
		}
	}
	m := base
	m.Result, m.By = account.RekeyStopped, nil
	if _, body, err := compose(m, "보안팀", time.UTC); err != nil || strings.Contains(body, "승인:") {
		t.Errorf("a change nobody is named for: %v\n%s", err, body)
	}
	m = base
	m.Result = "half"
	if _, _, err := compose(m, "보안팀", time.UTC); err == nil {
		t.Error("a mail about nothing was worded")
	}
	shut := account.Mail{Kind: account.MailShut, To: "park.sec@corp.example", Account: "lee.san@corp.example", Name: "이○○", Reason: "퇴사", By: []string{"park.sec@corp.example"}, At: at, Share: 4}
	if _, body, err := compose(shut, "보안팀", time.UTC); err != nil || !strings.Contains(body, "4번 키 조각") {
		t.Errorf("the lock of a holder: %v\n%s", err, body)
	}
	shut.To = shut.Account
	if _, body, err := compose(shut, "보안팀", time.UTC); err != nil || strings.Contains(body, "키 조각") {
		t.Errorf("the lock of a holder, to the holder: %v\n%s", err, body)
	}
}

// Whoever stops does not wait for a mail server that says nothing. In a
// cluster the next key node could not lead for as long.
func TestStopsBesideASilentServer(t *testing.T) {
	r := newRig(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	came := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		close(came)
		io.Copy(io.Discard, c)
	}()
	r.start(&mailtest.Server{}) // for its CA
	m := r.mailer(ln.Addr().String(), TLSStart, nil)
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); m.Run(ctx) }()
	m.Send(loginMail)
	<-came
	stop()
	select {
	case <-done:
	case <-time.After(lastTime + 5*time.Second):
		t.Fatal("it waits for the mail server")
	}
}

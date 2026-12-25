package console

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/kmstest"
)

const oh = "oh.san@" + kmstest.Domain

// withAccounts gives the key node two operators in use, neither of them
// an approver.
func (r *rig) withAccounts() {
	r.t.Helper()
	id := r.apply()
	r.node.Approve(id, jung)
	r.node.Approve(id, park)
	r.node.Activate(han, hanPassword)
	id = r.node.Apply(account.Application{Name: "오운영", Email: oh, Dept: "스토리지운영팀", Phone: "02-555-0141", IP: "10.20.1.22", Role: account.RoleOperator, Reason: "SAN 운영"})
	r.node.Approve(id, jung)
	r.node.Approve(id, park)
	r.node.Activate(oh, hanPassword)
}

func accountOf(email string) string { return "?account=" + url.QueryEscape(email) }

// Another role for an account, from the users screen of a security
// administrator to the second approval.
func TestARoleChange(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.withAccounts()
	r.login(park, parkPC)

	p := r.get("/users")
	keep(t, "users", p)
	clean(t, "users", p)
	has(t, "users", p, "역할과 결재 권한", "MFA 정책", `class="on" aria-current="page">사용자 · 역할`, `class="area on" href="/requests"`,
		"jung.ciso", "park.sec", "kim.storage", "han.dr", "OTP 앱", "6개", `href="/users/roles?account=han.dr%40`+kmstest.Domain+`"`)
	// The list goes without names and phone numbers until one is pressed.
	lacks(t, "users", p, "한사용", "02-555-0131", hanPC, "사용자 상세")
	p = r.get("/users" + accountOf(han))
	keep(t, "users-detail", p)
	clean(t, "users-detail", p)
	has(t, "detail", p, "사용자 상세 · han.dr", "한사용", "02-555-0131", hanPC, "결재 권한 부여", "MFA 초기화", "계정 잠금")
	lacks(t, "detail", p, "오운영", "잠금 해제</a>")

	p = r.get("/users/roles" + accountOf(han))
	keep(t, "act-roles", p)
	clean(t, "act-roles", p)
	has(t, "the role page", p, "역할 변경 요청", `value="operator" checked`, `value="user">`, `name="otp"`, `name="reason"`, "park.sec")
	form := func(more url.Values) url.Values {
		f := url.Values{"account": {han}, "role": {"user", "operator"}, "reason": {"야간 점검 교대"}}
		for k, v := range more {
			f[k] = v
		}
		return f
	}
	for what, c := range map[string]struct {
		form url.Values
		want string
	}{
		"no reason":              {form(url.Values{"reason": {" "}, "otp": {r.node.NextOTP(park)}}), "사유를 적어 주세요"},
		"a wrong OTP":            {form(url.Values{"otp": {"000000"}}), "OTP가 맞지 않습니다"},
		"no role":                {form(url.Values{"role": nil, "otp": {r.node.NextOTP(park)}}), "역할은 하나 이상 골라야"},
		"an auditor with more":   {form(url.Values{"role": {"auditor", "user"}, "otp": {r.node.NextOTP(park)}}), "역할은 하나 이상 골라야"},
		"a role that is not one": {form(url.Values{"role": {"root"}, "otp": {r.node.NextOTP(park)}}), "역할은 하나 이상 골라야"},
	} {
		if p := r.post("/users/roles", c.form); p.status != http.StatusUnprocessableEntity || !strings.Contains(p.text, c.want) {
			t.Errorf("%s: %d", what, p.status)
		}
	}
	p = r.post("/users/roles", form(url.Values{"role": {"operator"}, "otp": {r.node.NextOTP(park)}}))
	if p.status != http.StatusConflict {
		t.Errorf("the roles it has: %d", p.status)
	}
	p = r.post("/users/roles", form(url.Values{"otp": {r.node.NextOTP(park)}}))
	has(t, "after the request", p, "C-0001 요청을 올렸습니다. 결재자 2명이 승인하면 적용됩니다", "역할 추가 · 0 / 2")
	has(t, "nothing is changed yet", p, `<span class="k">역할</span><span class="v">운영자</span>`)

	// Whoever asked is shown it and cannot decide it.
	p = r.get("/requests")
	keep(t, "requests-changes", p)
	clean(t, "requests-changes", p)
	has(t, "the approvals screen", p, "C-0001", "역할 추가", "han.dr · 운영자 → 장비 사용자 · 운영자 · 야간 점검 교대", "2명", "내가 요청함")
	lacks(t, "the approvals screen", p, `/requests/C-0001/approve"`)
	p = r.get("/requests/C-0001/approve")
	has(t, "the confirmation for whoever asked", p, "본인이 요청했거나 본인 계정에 대한 요청은 다른 사람이 결재합니다")
	p = r.post("/requests/C-0001/approve", url.Values{"confirm": {"1"}, "otp": {r.node.NextOTP(park)}})
	has(t, "an approval by whoever asked", p, "다른 사람이 결재합니다", "0 / 2")

	r.login(jung, jungPC)
	p = r.get("/requests/C-0001/approve")
	keep(t, "approve-change", p)
	clean(t, "approve-change", p)
	has(t, "the confirmation", p, "아래 요청을 승인합니다", "C-0001", "역할 추가", "한사용 · "+han, "장비 사용자 · 운영자", "야간 점검 교대", "jung.ciso")
	p = r.post("/requests/C-0001/approve", url.Values{"confirm": {"1"}, "otp": {r.node.NextOTP(jung)}})
	has(t, "after one approval", p, "C-0001 요청을 승인했습니다", "1 / 2 · jung.ciso", "내가 승인함")
	r.login(kim, kimPC)
	p = r.post("/requests/C-0001/approve", url.Values{"confirm": {"1"}, "otp": {r.node.NextOTP(kim)}})
	keep(t, "requests-changes-done", p)
	has(t, "after the second approval", p, "C-0001 요청을 승인했습니다", "대기 중인 요청이 없습니다", "jung.ciso · kim.storage")
	if p = r.get("/users" + accountOf(han)); !strings.Contains(p.text, `<span class="k">역할</span><span class="v">장비 사용자 · 운영자</span>`) {
		t.Error("the account does not have its new role")
	}
	has(t, "the audit log", page{text: r.node.Audit()}, `"actor":"`+park, `"from":"`+parkPC+`"`)
}

func TestAnIPChangeIsRejected(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.withAccounts()
	if _, err := r.node.Directory.RequestChange(kmstest.Admin, account.DoorPortal, han, r.node.NextOTP(han),
		account.Change{Kind: account.ChangeIP, IP: "10.20.1.22", Reason: "자리 이동"}); err != nil {
		t.Fatal(err)
	}
	p := r.login(jung, jungPC)
	has(t, "the list", p, "접속 IP 변경", `<span class="mono">`+hanPC+`</span> → <span class="mono">10.20.1.22</span> · 자리 이동`, "1명", "0 / 1")
	p = r.get("/requests/C-0001/reject")
	keep(t, "reject-change", p)
	has(t, "the confirmation", p, "거부 사유 (요청자에게 전달됨)", "지금 IP", "같은 IP를 쓰는 다른 계정", `<span class="v">있음</span>`)
	p = r.post("/requests/C-0001/reject", url.Values{"confirm": {"1"}, "otp": {r.node.NextOTP(jung)}, "reason": {rejectReason}})
	has(t, "after the rejection", p, "C-0001 요청을 거부했습니다. 사유를 요청자에게 메일로 보냅니다", `class="chip r">거부`)
	if got := r.node.WaitMail(han, `접속 IP 변경 요청이 승인되지 않았습니다[^사]*사유: (.*)`); strings.TrimSpace(got) != rejectReason {
		t.Errorf("han was told %q", got)
	}
	p = r.post("/requests/C-0001/approve", url.Values{"confirm": {"1"}, "otp": {r.node.NextOTP(jung)}})
	has(t, "an approval after the rejection", p, "C-0001 요청은 이미 처리됐습니다")
}

func TestLockUnlockAndReset(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.withAccounts()
	r.login(park, parkPC)
	p := r.get("/users/lock" + accountOf(oh))
	keep(t, "act-lock", p)
	has(t, "the lock page", p, "계정 잠금", "막는 방향의 조치", `class="btn danger"`)
	lacks(t, "the lock page", p, `name="otp"`)
	p = r.post("/users/lock", url.Values{"account": {oh}, "reason": {"부서 이동"}})
	keep(t, "users-locked", p)
	has(t, "after the lock", p, "oh.san 계정을 잠갔습니다", "잠김 · 부서 이동", `href="/users/unlock?account=`)
	lacks(t, "after the lock", p, `/users/roles?account=oh.san`, `/users/mfa-reset?account=oh.san`)
	p = r.post("/users/lock", url.Values{"account": {oh}, "reason": {"다시"}})
	has(t, "a second lock", p, "이미 잠겨 있습니다")
	p = r.get("/users/mfa-reset" + accountOf(oh))
	has(t, "a reset of a locked account", p, "사용 중인 계정만")

	// Any approver but the account itself opens it, with an OTP.
	r.login(kim, kimPC)
	p = r.get("/users/unlock" + accountOf(oh))
	keep(t, "act-unlock", p)
	has(t, "the unlock page", p, "잠금 해제 승인", "부서 이동", "승인하는 사람", `name="otp"`)
	lacks(t, "the unlock page", p, `name="reason"`)
	p = r.post("/users/unlock", url.Values{"account": {oh}, "otp": {"000000"}})
	if p.status != http.StatusUnprocessableEntity || !strings.Contains(p.text, "OTP가 맞지 않습니다") {
		t.Fatalf("an unlock with a wrong OTP: %d", p.status)
	}
	p = r.post("/users/unlock", url.Values{"account": {oh}, "otp": {r.node.NextOTP(kim)}})
	has(t, "after the unlock", p, "oh.san 계정의 잠금을 풀었습니다")
	lacks(t, "after the unlock", p, "부서 이동")
	// kim is an approver, not a security administrator.
	for _, step := range []string{"roles", "approver", "mfa-reset", "lock"} {
		p = r.post("/users/"+step, url.Values{"account": {oh}, "reason": {"x"}, "role": {"user"}, "otp": {r.node.NextOTP(kim)}})
		has(t, "kim's "+step, p, "보안 관리자만 할 수 있습니다")
	}
	p = r.post("/users/resend", url.Values{"account": {oh}})
	has(t, "kim's resend", p, "보안 관리자만 다시 보낼 수 있습니다")
	if l, _ := r.node.Directory.Changes(); len(l) != 0 {
		t.Fatalf("kim filed something: %+v", l)
	}

	// Wrong passwords from somewhere shut that place, not the account.
	// The screen says which, and an approver opens it.
	for i := 0; i < account.LoginFailures; i++ {
		if _, err := r.node.Directory.LoginStart(kmstest.Admin, account.DoorPortal, oh, "Wrong-password-1!", "198.51.100.7"); err != nil {
			t.Fatal(err)
		}
	}
	p = r.get("/users" + accountOf(oh))
	keep(t, "users-shut", p)
	has(t, "after wrong passwords", p, "PC 일부 차단", "막힌 곳", "198.51.100.7", "/users/unlock?account=oh.san")
	p = r.get("/users/unlock" + accountOf(oh))
	has(t, "the unlock page", p, "막힌 곳", "198.51.100.7", "본인이 틀린 것이 맞는지")
	p = r.post("/users/unlock", url.Values{"account": {oh}, "otp": {r.node.NextOTP(kim)}})
	has(t, "after the unlock", p, "oh.san 계정의 잠금을 풀었습니다")
	lacks(t, "after the unlock", p, "막힌 곳", "198.51.100.7")

	// A reset: two approvers, and the account starts anew.
	r.login(park, parkPC)
	p = r.post("/users/mfa-reset", url.Values{"account": {han}, "reason": {"OTP 기기 분실"}, "otp": {r.node.NextOTP(park)}})
	has(t, "after the request", p, "C-0001 요청을 올렸습니다")
	r.login(jung, jungPC)
	r.post("/requests/C-0001/approve", url.Values{"confirm": {"1"}, "otp": {r.node.NextOTP(jung)}})
	r.login(kim, kimPC)
	p = r.post("/requests/C-0001/approve", url.Values{"confirm": {"1"}, "otp": {r.node.NextOTP(kim)}})
	has(t, "after the approvals", p, "C-0001 요청을 승인했습니다", "MFA 초기화")
	p = r.get("/users" + accountOf(han))
	has(t, "han's account", p, "활성화 대기", "미등록")
	first := r.node.WaitMail(han, kmstest.ActivationCodeRE)
	r.login(park, parkPC)
	p = r.post("/users/resend", url.Values{"account": {han}})
	has(t, "a new code", p, "새 활성화 코드를 보냈습니다")
	if r.node.WaitMail(han, kmstest.ActivationCodeRE) == first {
		t.Error("the same code was sent")
	}
	p = r.post("/users/resend", url.Values{"account": {oh}})
	has(t, "a code for an account in use", p, "활성화를 기다리는 계정이 아닙니다")

	// The rules about the last ones are said in words.
	p = r.post("/users/roles", url.Values{"account": {jung}, "role": {"user"}, "reason": {"x"}, "otp": {r.node.NextOTP(park)}})
	has(t, "the only auditor", p, "감사자가 이 계정뿐")
	p = r.post("/users/approver", url.Values{"account": {kim}, "reason": {"x"}, "otp": {r.node.NextOTP(park)}})
	has(t, "a third approver less", p, "결재 권한 보유자는 3명 이상이어야")
	p = r.post("/users/roles", url.Values{"account": {kim}, "role": {"user"}, "reason": {"x"}, "otp": {r.node.NextOTP(park)}})
	has(t, "too few to decide", p, "결재할 사람이 모자랍니다")
	p = r.get("/users/roles" + accountOf("nobody@"+kmstest.Domain))
	has(t, "nobody", p, "그 계정을 찾을 수 없습니다")
	if p = r.get("/users/delete" + accountOf(oh)); p.status != http.StatusNotFound {
		t.Errorf("a step that is not there: %d", p.status)
	}
	// Locking oneself logs one out.
	p = r.post("/users/lock", url.Values{"account": {park}, "reason": {"PC 분실"}})
	if p.path != "/login" {
		t.Errorf("after locking oneself: %s", p.path)
	}
}

// An operator without the approval right gets into the console and sees
// neither accounts nor steps.
func TestUsersAreNotForEveryone(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.withAccounts()
	r.login(oh, "10.20.1.22")
	p := r.get("/users" + accountOf(han))
	if p.status != http.StatusForbidden {
		t.Errorf("the users screen for an operator: %d", p.status)
	}
	lacks(t, "the operator's page", p, "jung.ciso", "02-555-0131", "사용자 상세")
	for _, step := range []string{"roles", "approver", "mfa-reset", "lock", "unlock", "resend"} {
		p = r.post("/users/"+step, url.Values{"account": {han}, "reason": {"x"}, "role": {"user"}, "otp": {r.node.NextOTP(oh)}})
		if p.status != http.StatusForbidden || strings.Contains(p.text, "02-555-0131") {
			t.Errorf("the operator's %s: %d", step, p.status)
		}
	}
	if l, _ := r.node.Directory.Changes(); len(l) != 0 {
		t.Fatalf("something was filed: %+v", l)
	}
}

func TestFailedMailsAreShownAndSentAgain(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	id := r.apply()
	r.node.WaitMail(kim, `승인을 기다립니다`)
	receipt := account.Mail{Kind: account.MailReceipt, Request: id, To: han}
	r.node.Directory.MailReport(receipt, account.MailRetrying, 1)
	p := r.login(park, parkPC)
	has(t, "a mail being tried", p, `<div class="n">1</div><div class="s">`+id+` · 재시도 중</div>`)
	lacks(t, "a mail being tried", p, "메일 재발송")
	r.node.Directory.MailReport(receipt, account.MailFailed, 3)
	p = r.get("/requests")
	keep(t, "requests-mail", p)
	has(t, "a mail that failed", p, `<div class="s">`+id+` · 발송 실패</div>`, `action="/requests/`+id+`/mail"`, `<span>통보 메일</span><span class="chip r">발송 실패</span>`)
	p = r.post("/requests/"+id+"/mail", nil)
	has(t, "after sending it again", p, id+"의 메일 1통을 다시 보냅니다")
	p = r.post("/requests/"+id+"/mail", nil)
	has(t, "sending again what did not fail", p, "다시 보낼 메일이 없습니다")
	r.node.Directory.MailReport(receipt, account.MailFailed, 3)
	p = r.login(jung, jungPC)
	lacks(t, "the auditor's screen", p, `/mail"`)
	p = r.post("/requests/"+id+"/mail", nil)
	has(t, "sent again by an auditor", p, "보안 관리자만 다시 보낼 수 있습니다")
}

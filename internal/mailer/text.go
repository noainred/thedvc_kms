package mailer

import (
	"fmt"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
)

// The words of the mails. Those numbered 0 to 5 follow the mockup's
// "통보 메일" board; the others are named there and worded here.
//
// A mail carries no link, no password, no IP and no internal address.

const product = "[the DVC Gate KMS]"

var roleNames = map[string]string{
	account.RoleUser:     "장비 사용자",
	account.RoleOperator: "운영자",
	account.RoleSecurity: "보안 관리자",
	account.RoleKeyAdmin: "키 관리자",
	account.RoleAuditor:  "감사자",
}

func roles(list ...string) string {
	out := make([]string, 0, len(list))
	for _, r := range list {
		for _, one := range strings.Split(r, ",") {
			if name, ok := roleNames[one]; ok {
				out = append(out, name)
			} else if one != "" {
				out = append(out, one)
			}
		}
	}
	return strings.Join(out, " · ")
}

// short is an account as the screens show it: the part before the @.
func short(email string) string {
	if i := strings.IndexByte(email, '@'); i > 0 {
		return email[:i]
	}
	return email
}

func shorts(emails []string) string {
	out := make([]string, 0, len(emails))
	for _, e := range emails {
		out = append(out, short(e))
	}
	return strings.Join(out, ", ")
}

func span(d time.Duration) string {
	switch {
	case d >= 48*time.Hour && d%(24*time.Hour) == 0:
		return fmt.Sprintf("%d일", int(d/(24*time.Hour)))
	case d >= time.Hour && d%time.Hour == 0:
		return fmt.Sprintf("%d시간", int(d/time.Hour))
	}
	return fmt.Sprintf("%d분", int(d/time.Minute))
}

func compose(m account.Mail, contact string, loc *time.Location) (subject, body string, err error) {
	at := m.At.In(loc).Format("01-02 15:04")
	ref := ""
	if m.Request != "" {
		ref = " (" + m.Request + ")"
	}
	var lines []string
	add := func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	needCode := false
	switch m.Kind {
	case account.MailSignupCode:
		subject, needCode = "계정 신청 인증번호", true
		add("계정 신청을 계속하려면 포털에 아래 인증번호를 입력하세요.")
		add("인증번호 · %s · %s 동안 유효", m.Code, span(m.TTL))
		add("본인이 신청하지 않았다면 이 메일은 무시하세요. 인증하지 않으면 신청은 접수되지 않습니다.")
	case account.MailReceipt:
		subject = "계정 신청이 접수됐습니다" + ref
		add("%s 님의 계정 신청을 접수했습니다.", m.Name)
		add("계정: %s · 신청 역할: %s · 접수: %s", m.Account, roles(m.Role), at)
		add("아래 결재자 중 %d명이 승인하면 결과를 이 주소로 알려 드립니다. %s 안에 처리되지 않으면 신청은 만료됩니다.", account.NeedApprovals, span(account.RequestTTL))
		add("본인이 신청하지 않았다면 %s로 바로 알려 주세요.", contact)
		list := []string{"결재자"}
		for _, a := range m.Approvers {
			list = append(list, fmt.Sprintf("- %s · %s · %s · %s", a.Name, roles(a.Roles...), a.Email, a.Phone))
		}
		lines = append(lines, strings.Join(list, "\n"))
	case account.MailApprovalRequest:
		subject = "새 계정 신청이 승인을 기다립니다" + ref
		add("신청자: %s · %s", m.Name, m.Dept)
		add("신청 역할: %s", roles(m.Role))
		add("신청 사유: %s", m.Reason)
		add("관리 콘솔에 로그인해 \"계정 · 권한 결재\" 화면에서 처리해 주세요. 이 메일에서는 승인할 수 없습니다.")
	case account.MailApproved:
		subject, needCode = "계정 신청이 승인됐습니다"+ref, true
		add("%s 계정이 승인됐습니다.", short(m.Account))
		add("부여된 역할: %s · 승인: %s · %s", roles(m.Role), shorts(m.By), at)
		add("포털의 \"계정 활성화\" 화면에서 아래 코드를 입력하세요. 비밀번호를 정하고 OTP를 등록하면, 신청한 PC에서 로그인할 수 있습니다.")
		add("활성화 코드 · %s", m.Code)
		add("코드는 한 번만, %s 안에 쓸 수 있습니다. 메일에는 링크와 비밀번호를 넣지 않습니다.", span(m.TTL))
	case account.MailRejected:
		subject = "계정 신청이 승인되지 않았습니다" + ref
		add("%s 계정 신청이 승인되지 않았습니다.", short(m.Account))
		add("사유: %s", m.Reason)
		add("처리: %s · %s", shorts(m.By), at)
		add("역할을 바꿔 다시 신청할 수 있습니다. 문의는 %s로 해 주세요.", contact)
	case account.MailLoginCode:
		subject, needCode = "로그인 인증번호", true
		add("로그인에 쓸 인증번호입니다.")
		add("인증번호 · %s · %s 동안 유효", m.Code, span(m.TTL))
		add("본인이 로그인하지 않았다면 비밀번호가 노출된 것입니다. 바로 %s로 알려 주세요.", contact)
	case account.MailExists:
		subject = "이미 계정이 있는 주소입니다"
		add("이 주소로 계정 신청이 들어왔지만, 이미 계정이 있어 접수하지 않았습니다.")
		add("본인이 신청했다면 포털에서 기존 계정으로 로그인하세요. 신청한 적이 없다면 %s로 알려 주세요.", contact)
	case account.MailExpired:
		subject = "계정 신청이 만료됐습니다" + ref
		add("%s 계정 신청이 %s 안에 처리되지 않아 만료됐습니다.", short(m.Account), span(account.RequestTTL))
		add("필요하면 포털에서 다시 신청할 수 있습니다.")
	case account.MailActivationCode:
		subject, needCode = "계정 활성화 코드", true
		add("%s 계정의 활성화 코드입니다. 앞서 받은 코드가 있다면 그 코드는 더 쓸 수 없습니다.", short(m.Account))
		add("포털의 \"계정 활성화\" 화면에서 아래 코드를 입력하고, 비밀번호를 정한 뒤 OTP를 등록하세요.")
		add("활성화 코드 · %s", m.Code)
		add("코드는 한 번만, %s 안에 쓸 수 있습니다. 메일에는 링크와 비밀번호를 넣지 않습니다.", span(m.TTL))
		add("이 메일이 예상 밖이라면 %s로 바로 알려 주세요.", contact)
	case account.MailActivated:
		subject = "계정이 활성화됐습니다"
		add("%s 계정이 %s에 활성화됐습니다. 비밀번호와 OTP가 등록됐고, 신청한 PC에서 로그인할 수 있습니다.", short(m.Account), at)
		add("본인이 한 일이 아니라면 %s로 바로 알려 주세요.", contact)
	case account.MailLocked:
		subject = "로그인 실패로 계정이 잠겼습니다"
		add("%s 계정이 로그인에 %d번 실패해 %s까지 잠겼습니다.", short(m.Account), account.LoginFailures, m.Expires.In(loc).Format("01-02 15:04"))
		add("관리 콘솔의 감사 로그에서 어디서 시도했는지 확인해 주세요.")
	case mailTest:
		subject = "메일 발송 시험"
		add("키 노드가 이 주소로 메일을 보낼 수 있는지 확인하는 시험 메일입니다. 따로 할 일은 없습니다.")
	default:
		return "", "", fmt.Errorf("mail: there is no text for a %q mail", m.Kind)
	}
	if needCode && m.Code == "" {
		return "", "", fmt.Errorf("mail: a %s mail without its code", m.Kind)
	}
	if !needCode && m.Code != "" {
		return "", "", fmt.Errorf("mail: a %s mail must not carry a code", m.Kind)
	}
	return product + " " + subject, strings.Join(lines, "\n\n") + "\n", nil
}

const mailTest = "test"

// Test is the mail of the mail test.
func Test(to string, at time.Time) account.Mail {
	return account.Mail{Kind: mailTest, To: to, At: at}
}

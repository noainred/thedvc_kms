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
		until := m.Expires.In(loc).Format("01-02 15:04")
		switch m.Shut {
		case account.ShutAddress:
			subject = "비밀번호가 여러 번 틀렸습니다"
			add("한 PC에서 %s 계정의 비밀번호를 %d번 틀려, 그 PC에서는 %s까지 이 계정으로 %s에 로그인할 수 없습니다. 다른 PC에서는 그대로 로그인할 수 있습니다.", short(m.Account), account.LoginFailures, until, doorName(m.Door))
		case account.ShutStrange:
			subject = "비밀번호가 여러 번 틀렸습니다"
			add("%s 계정이 쓰인 적 없는 여러 PC에서 비밀번호를 %d번 틀려, 그런 PC에서는 %s까지 이 계정으로 %s에 로그인할 수 없습니다. 승인된 접속 IP와 최근에 로그인한 PC에서는 그대로 로그인할 수 있습니다.", short(m.Account), account.StrangeFailures, until, doorName(m.Door))
		case account.ShutSource:
			subject = "한 PC에서 로그인 시도가 이어지고 있습니다"
			add("한 PC에서 %s 안에 %s 로그인을 %d번 시작하고 끝내지 못해, 그 PC에서는 %s까지 로그인할 수 없습니다. 여러 계정의 비밀번호를 맞춰 보는 시도일 수 있습니다.", span(account.LockFor), doorName(m.Door), account.SourceLogins, until)
		default:
			subject = "로그인 실패로 계정이 잠겼습니다"
			add("%s 계정이 비밀번호를 맞힌 뒤의 인증에서 %d번 틀려 %s까지 잠겼습니다.", short(m.Account), account.LoginFailures, until)
		}
		if m.Account != "" && m.To == m.Account {
			add("본인이 한 일이 아니라면 비밀번호를 맞춰 보는 사람이 있다는 뜻입니다. %s로 바로 알려 주세요. 어디서 시도했는지는 포털의 내 보안 설정에서 볼 수 있습니다.", contact)
		} else {
			add("어디서 시도했는지는 감사 로그에서 확인해 주세요.")
		}
	case account.MailShut:
		subject = "계정이 잠겼습니다"
		add("보안 관리자가 %s 계정을 잠갔습니다. 이 계정으로는 로그인할 수 없고, 로그인돼 있던 화면은 모두 로그아웃됐습니다.", short(m.Account))
		add("사유: %s", m.Reason)
		add("처리: %s · %s", shorts(m.By), at)
		if m.Share != 0 && m.To != m.Account {
			add("이 사람은 %d번 키 조각을 보관하고 있습니다. 돌아오지 않을 사람이면 루트 키를 바꾸고 조각을 새로 나눠 주세요. 키 노드 서버에서 현재 조각을 가진 사람들과 결재자 2명이 함께 합니다.", m.Share)
		}
		add("잠금은 결재자 한 사람이 자기 OTP로 확인하고 풉니다. 모르는 일이라면 %s로 바로 알려 주세요.", contact)
	case account.MailOpened:
		subject = "계정의 잠금이 풀렸습니다"
		add("%s 계정의 잠금이 풀렸습니다.", short(m.Account))
		add("처리: %s · %s", shorts(m.By), at)
		add("모르는 일이라면 %s로 바로 알려 주세요.", contact)
	case account.MailDecided:
		what := map[string]string{account.DecidedApprove: "승인", account.DecidedReject: "거부", account.DecidedUnlock: "잠금 해제"}[m.Result]
		if what == "" {
			return "", "", fmt.Errorf("mail: a decided mail with the result %q", m.Result)
		}
		subject = "방금 입력한 OTP로 처리한 일" + ref
		about := "계정 신청(" + roles(m.Role) + ")"
		if m.Change != "" {
			about = changeText(m)
		}
		if m.Result == account.DecidedUnlock {
			about = "잠긴 계정"
		}
		add("키 노드가 받은 그대로 알려 드립니다.")
		if m.Request != "" {
			add("번호: %s · 대상 계정: %s · 내용: %s", m.Request, m.Account, about)
		} else {
			add("대상 계정: %s · 내용: %s", m.Account, about)
		}
		add("처리: %s · %s", what, at)
		add("콘솔 화면에서 본 것과 하나라도 다르면 화면을 보여 준 서버를 믿을 수 없다는 뜻입니다. %s로 바로 알려 주세요.", contact)
	case account.MailChangeReceipt:
		subject = "요청이 접수됐습니다" + ref
		add("%s 요청을 접수했습니다.", changeText(m))
		add("대상 계정: %s · 접수: %s", short(m.Account), at)
		add("아래 결재자 중 %d명이 승인하면 결과를 이 주소로 알려 드립니다. %s 안에 처리되지 않으면 요청은 만료됩니다.", m.Need, span(account.RequestTTL))
		add("본인이 요청하지 않았다면 %s로 바로 알려 주세요.", contact)
		list := []string{"결재자"}
		for _, a := range m.Approvers {
			list = append(list, fmt.Sprintf("- %s · %s · %s · %s", a.Name, roles(a.Roles...), a.Email, a.Phone))
		}
		lines = append(lines, strings.Join(list, "\n"))
	case account.MailChangeRequest:
		subject = "새 요청이 결재를 기다립니다" + ref
		add("요청자: %s", shorts(m.By))
		add("대상 계정: %s · 요청: %s", short(m.Account), changeText(m))
		add("사유: %s", m.Reason)
		add("관리 콘솔에 로그인해 \"계정 · 권한 결재\" 화면에서 처리해 주세요. 이 메일에서는 승인할 수 없습니다.")
	case account.MailChangeNotice:
		subject = "내 계정에 대한 변경 요청이 접수됐습니다" + ref
		add("%s 계정에 대해 %s 요청이 접수됐습니다. 요청자: %s · 접수: %s", short(m.Account), changeText(m), shorts(m.By), at)
		add("결재자 %d명이 승인하면 적용되고, 결과를 이 주소로 알려 드립니다.", m.Need)
		add("모르는 일이라면 %s로 바로 알려 주세요.", contact)
	case account.MailChangeResult:
		switch m.Result {
		case account.ReqApproved:
			subject = "요청이 승인돼 적용됐습니다" + ref
			add("%s 계정의 %s 요청이 승인돼 적용됐습니다.", short(m.Account), changeText(m))
			add("승인: %s · %s", shorts(m.By), at)
			if m.Change == account.ChangeIP {
				add("이제부터 새로 신청한 PC에서 로그인할 수 있습니다. 이전 PC에서는 로그인할 수 없습니다.")
			}
		case account.ReqRejected:
			subject = "요청이 승인되지 않았습니다" + ref
			add("%s 계정의 %s 요청이 승인되지 않았습니다.", short(m.Account), changeText(m))
			add("사유: %s", m.Reason)
			add("처리: %s · %s", shorts(m.By), at)
		case account.ReqExpired:
			subject = "요청이 만료됐습니다" + ref
			add("%s 계정의 %s 요청이 %s 안에 처리되지 않아 만료됐습니다.", short(m.Account), changeText(m), span(account.RequestTTL))
			add("필요하면 다시 요청할 수 있습니다.")
		default:
			return "", "", fmt.Errorf("mail: a change-result mail with the result %q", m.Result)
		}
		add("모르는 일이라면 %s로 바로 알려 주세요.", contact)
	case account.MailMFAReset:
		subject, needCode = "MFA가 초기화됐습니다"+ref, true
		if m.Emergency {
			add("%s 계정의 MFA가 키 노드 서버에서 비상 절차로 초기화됐습니다. %s", short(m.Account), at)
		} else {
			add("%s 계정의 MFA가 초기화됐습니다. 승인: %s · %s", short(m.Account), shorts(m.By), at)
		}
		add("지금까지 쓰던 비밀번호, OTP, 복구 코드는 더 쓸 수 없고, 로그인돼 있던 화면은 모두 로그아웃됐습니다.")
		add("포털의 \"계정 활성화\" 화면에서 아래 코드를 입력하고, 비밀번호를 새로 정한 뒤 OTP를 다시 등록하세요.")
		add("활성화 코드 · %s", m.Code)
		add("코드는 한 번만, %s 안에 쓸 수 있습니다. 메일에는 링크와 비밀번호를 넣지 않습니다.", span(m.TTL))
		add("초기화를 요청한 적이 없다면 %s로 바로 알려 주세요.", contact)
	case account.MailOTPChanged:
		subject = "OTP가 다시 등록됐습니다"
		add("%s 계정의 OTP가 %s에 다시 등록됐습니다. 앞서 쓰던 인증 앱의 번호는 더 쓸 수 없습니다.", short(m.Account), at)
		add("본인이 한 일이 아니라면 %s로 바로 알려 주세요.", contact)
	case account.MailPassword:
		subject = "비밀번호가 바뀌었습니다"
		add("%s 계정의 비밀번호가 %s에 바뀌었습니다. 앞의 비밀번호는 더 쓸 수 없고, 다른 화면에 로그인돼 있던 것은 모두 로그아웃됐습니다.", short(m.Account), at)
		add("본인이 한 일이 아니라면 %s로 바로 알려 주세요.", contact)
	case account.MailRecoveryNew:
		subject = "복구 코드가 다시 발급됐습니다"
		add("%s 계정의 복구 코드가 %s에 다시 발급됐습니다. 앞서 받은 복구 코드는 모두 쓸 수 없습니다.", short(m.Account), at)
		add("본인이 한 일이 아니라면 %s로 바로 알려 주세요.", contact)
	case account.MailEmergency:
		subject = "비상 절차로 계정이 변경됐습니다"
		what := changeText(m)
		if m.Change == account.EmergencyUnlock {
			what = "잠금 해제"
		}
		add("키 조각을 가진 사람들이 키 노드 서버에서 %s 계정을 변경했습니다. 이 절차는 결재를 거치지 않습니다.", short(m.Account))
		add("변경: %s · 적용: %s", what, at)
		add("사유: %s", m.Reason)
		add("모르는 일이라면 %s로 바로 알려 주세요. 어느 조각이 쓰였는지는 감사 로그에 있습니다.", contact)
	case account.MailRekey:
		switch m.Result {
		case account.RekeyBegun:
			subject = "루트 키 교체를 시작했습니다"
			add("키 노드 서버에서 루트 키를 바꾸고 키 조각을 새로 나누는 일을 시작했습니다. 새 조각을 모든 보관자가 받아 확인해야 바뀌고, 한 시간 안에 끝나지 않으면 아무것도 바뀌지 않습니다.")
			add("멈춰야 한다면 키 노드 서버에서 kmsd rekey-stop 명령을 실행하거나, 승인한 사람의 계정을 잠가 주세요.")
		case account.RekeyDone:
			subject = "루트 키가 바뀌었습니다"
			add("루트 키를 바꾸고 키 조각을 새로 나눴습니다. 앞의 조각으로는 키 노드를 열 수 없습니다. 이제부터 새 조각 %d개가 모여야 열립니다.", m.Need)
			if m.Share != 0 {
				add("이 메일을 받는 분은 %d번 조각을 보관합니다.", m.Share)
			}
			add("앞의 조각을 갖고 있다면, 새 조각으로 열리는 백업이 만들어진 것을 키 관리자에게 확인한 뒤 없애 주세요. 바뀌기 전에 만든 백업은 앞의 조각으로만 열립니다.")
		case account.RekeyStopped:
			subject = "루트 키 교체를 중단했습니다"
			add("앞서 알린 루트 키 교체를 중단했습니다. 바뀐 것은 없습니다. 키 노드는 앞의 조각으로 열리고, 이번에 받은 새 조각은 쓸 수 없으니 없애 주세요. 중단한 때: %s", at)
		default:
			return "", "", fmt.Errorf("mail: a rekey mail with the result %q", m.Result)
		}
		add("사유: %s", m.Reason)
		if len(m.By) != 0 {
			add("승인: %s · %s", shorts(m.By), at)
		}
		add("모르는 일이라면 %s로 바로 알려 주세요.", contact)
	case account.MailFirewall:
		subject = "게이트 노드의 방화벽 규칙이 바뀌어 있었습니다"
		what := "이 제품이 넣은 규칙이 다른 방법으로 바뀌어 있어"
		if m.Result == account.RulesMissing {
			what = "이 제품이 넣은 규칙이 지워져 있어"
		}
		add("게이트 노드 한 곳에서 %s 원래대로 되돌렸습니다. 확인한 때: %s", what, at)
		add("되돌리기 전까지는 허용되지 않은 PC에서도 로그인 화면이 열렸을 수 있습니다. 누가 서버의 방화벽을 바꿨는지 확인해 주세요.")
		add("어느 노드인지는 관리 콘솔의 방화벽 화면과 감사 로그에 있습니다. 같은 노드에서 되풀이되면 메일은 한 시간에 한 번만 보냅니다.")
	case account.MailNode:
		var ok bool
		if subject, ok = nodeText(m, contact, at, m.Expires.In(loc).Format("01-02 15:04"), add); !ok {
			return "", "", fmt.Errorf("mail: there is no text for a node mail about %q", m.Result)
		}
	case account.MailStandby:
		var ok bool
		if subject, ok = standbyText(m, contact, at, m.Expires.In(loc).Format("01-02 15:04"), add); !ok {
			return "", "", fmt.Errorf("mail: there is no text for a mail about the recovery server and %q", m.Result)
		}
	case account.MailCluster:
		var ok bool
		if subject, ok = clusterText(m, contact, at, m.Expires.In(loc).Format("01-02 15:04"), add); !ok {
			return "", "", fmt.Errorf("mail: there is no text for a mail about the key nodes and %q", m.Result)
		}
	case account.MailBackup:
		subject = "키 노드의 백업에 실패했습니다"
		add("키 노드가 백업을 만들지 못했습니다. 확인한 때: %s", at)
		add("백업이 없으면 디스크가 고장 났을 때 키와, 그 키로 암호화한 장비 비밀번호를 모두 잃습니다.")
		add("이유는 키 노드 서버에서 kmsd status로 볼 수 있고 감사 로그에도 있습니다. 한 시간마다 다시 시도하며, 계속 실패하면 하루에 한 번 알립니다.")
	case account.MailUndelivered:
		subject = "메일을 보내지 못했습니다" + ref
		add("%s의 %s 메일을 %d번 시도했지만 보내지 못했습니다.", m.Request, mailNames[m.Failed], Tries)
		add("메일 서버와 받는 주소를 확인해 주세요. 보안 관리자가 관리 콘솔의 \"계정 · 권한 결재\" 화면에서 다시 보낼 수 있습니다.")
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

func doorName(door string) string {
	switch door {
	case account.DoorPortal:
		return "포털"
	case account.DoorConsole:
		return "관리 콘솔"
	}
	return "이 제품"
}

// changeText says what a change asks for. It names no IP: a mail does
// not carry one.
func changeText(m account.Mail) string {
	switch m.Change {
	case account.ChangeIP:
		return "접속 IP 변경"
	case account.ChangeRoles:
		return "역할 변경(" + roles(m.Role) + ")"
	case account.ChangeApprover:
		if m.Grant {
			return "결재 권한 부여"
		}
		return "결재 권한 회수"
	case account.ChangeMFAReset:
		return "MFA 초기화"
	}
	return "계정 변경"
}

// mailNames are the kinds of mail as the notice to the operators names
// them.
var mailNames = map[string]string{
	account.MailReceipt:         "접수 완료",
	account.MailApprovalRequest: "결재 요청",
	account.MailApproved:        "승인 통보",
	account.MailRejected:        "거부 통보",
	account.MailExpired:         "만료 알림",
	account.MailActivationCode:  "활성화 코드",
	account.MailChangeReceipt:   "요청 접수",
	account.MailChangeRequest:   "결재 요청",
	account.MailChangeNotice:    "변경 요청 알림",
	account.MailChangeResult:    "변경 결과",
	account.MailMFAReset:        "MFA 초기화",
}

const mailTest = "test"

// Test is the mail of the mail test.
func Test(to string, at time.Time) account.Mail {
	return account.Mail{Kind: mailTest, To: to, At: at}
}

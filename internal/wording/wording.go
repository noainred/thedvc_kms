// Package wording holds what the screens of the product call things, so
// that the portal and the console use the same words.
package wording

import (
	"strings"

	"github.com/noainred/thedvc_kms/internal/keyclient"
)

// RoleOrder is the order the screens list roles in.
var RoleOrder = []string{"user", "operator", "security", "key-admin", "auditor"}

var roleNames = map[string]string{"user": "장비 사용자", "operator": "운영자", "security": "보안 관리자", "key-admin": "키 관리자", "auditor": "감사자"}

// Role is a role as the screens name it. One this version does not know
// is shown as it came.
func Role(r string) string {
	if n, ok := roleNames[r]; ok {
		return n
	}
	return r
}

// Roles lists roles in the screens' order.
func Roles(roles []string) string {
	out := make([]string, 0, len(roles))
	for _, r := range RoleOrder {
		if Has(roles, r) {
			out = append(out, Role(r))
		}
	}
	for _, r := range roles {
		if !Has(RoleOrder, r) {
			out = append(out, r)
		}
	}
	return strings.Join(out, " · ")
}

// Has reports whether s is in the list.
func Has(list []string, s string) bool {
	for _, l := range list {
		if l == s {
			return true
		}
	}
	return false
}

// Local is the part of a mail address before the @, as the screens show
// accounts.
func Local(email string) string {
	l, _, _ := strings.Cut(email, "@")
	return l
}

// Door is a way in as the screens name it.
func Door(door string) string {
	switch door {
	case "portal":
		return "포털"
	case "console":
		return "관리 콘솔"
	}
	return door
}

// Change names a kind of change to an account.
func Change(q keyclient.ChangeRequest) string {
	switch q.Kind {
	case keyclient.ChangeIP:
		return "접속 IP 변경"
	case keyclient.ChangeRoles:
		for _, r := range q.OldRoles {
			if !Has(q.Roles, r) {
				return "역할 변경"
			}
		}
		return "역할 추가"
	case keyclient.ChangeApprover:
		if q.Grant {
			return "결재 권한 부여"
		}
		return "결재 권한 회수"
	case keyclient.ChangeMFAReset:
		return "MFA 초기화"
	}
	return "계정 변경"
}

// WrongOTP is what a page says when the OTP that confirms a step does
// not match.
const WrongOTP = "OTP가 맞지 않습니다. 인증 앱의 새 번호로 다시 입력해 주세요. 한 번 쓴 번호는 다시 쓸 수 없습니다."

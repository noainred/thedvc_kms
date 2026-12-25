package wording

import (
	"testing"

	"github.com/noainred/thedvc_kms/internal/keyclient"
)

func TestWords(t *testing.T) {
	if got := Roles([]string{"root", "auditor", "user"}); got != "장비 사용자 · 감사자 · root" {
		t.Errorf("roles: %q", got)
	}
	if got := Local("han.dr@corp.example"); got != "han.dr" {
		t.Errorf("local part: %q", got)
	}
	for _, c := range []struct {
		q    keyclient.ChangeRequest
		want string
	}{
		{keyclient.ChangeRequest{Kind: "ip"}, "접속 IP 변경"},
		{keyclient.ChangeRequest{Kind: "roles", OldRoles: []string{"user"}, Roles: []string{"operator", "user"}}, "역할 추가"},
		{keyclient.ChangeRequest{Kind: "roles", OldRoles: []string{"user"}, Roles: []string{"operator"}}, "역할 변경"},
		{keyclient.ChangeRequest{Kind: "approver", Grant: true}, "결재 권한 부여"},
		{keyclient.ChangeRequest{Kind: "approver"}, "결재 권한 회수"},
		{keyclient.ChangeRequest{Kind: "mfa-reset"}, "MFA 초기화"},
		{keyclient.ChangeRequest{Kind: "later"}, "계정 변경"},
	} {
		if got := Change(c.q); got != c.want {
			t.Errorf("%+v: %q, want %q", c.q, got, c.want)
		}
	}
}

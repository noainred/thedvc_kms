package mailer

import (
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
)

func TestTextsAboutTheRecoveryServer(t *testing.T) {
	at := time.Date(2026, 12, 24, 9, 20, 0, 0, time.UTC)
	seen := map[string]string{}
	for what, want := range map[string]string{
		account.StandbySet: "새 서버", account.StandbyOff: "새 서버", account.StandbyLost: "12-24 08:20", account.StandbyFull: "디스크를 늘리거나",
		account.StandbyRefused: "다시 이어", account.StandbyCopy: "전체 사본", account.StandbyForeign: "보내기를 멈췄습니다", account.StandbyBack: "12-24 08:20", account.StandbyLess: "전체 사본을 다시",
		account.StandbyBehind: "되돌리거나",
	} {
		m := account.Mail{Kind: account.MailStandby, Account: "recovery-01.corp.example", Result: what, By: []string{"jung.ciso@corp.example"}, At: at, Expires: at.Add(-time.Hour)}
		if what == account.StandbySet || what == account.StandbyOff {
			m.Reason = "새 서버"
		}
		subject, body, err := compose(m, "보안팀", time.UTC)
		if err != nil || !strings.Contains(body, want) || !strings.Contains(body, "recovery-01.corp.example") {
			t.Errorf("%s: %v\n%s", what, err, body)
		}
		if other, ok := seen[subject]; ok {
			t.Errorf("%s and %s have the same subject", what, other)
		}
		seen[subject] = what
		for _, no := range []string{"http", "://", "8300"} {
			if strings.Contains(body, no) || strings.Contains(subject, no) {
				t.Errorf("%s: the mail holds %q", what, no)
			}
		}
	}
	if _, _, err := compose(account.Mail{Kind: account.MailStandby, Result: "?"}, "보안팀", time.UTC); err == nil {
		t.Error("a mail about something there are no words for")
	}
}

package mailer

import (
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
)

func TestTextsAboutTheKeyNodes(t *testing.T) {
	at := time.Date(2026, 12, 25, 9, 20, 0, 0, time.UTC)
	seen := map[string]string{}
	for what, want := range map[string]string{
		account.ClusterLeader: "kms-kr-01이(가) 하던 일을 kms-kr-02이(가)", account.ClusterAway: "12-25 08:20", account.ClusterBehind: "12-25 08:20",
		account.ClusterHalted: "스스로 멈췄습니다", account.ClusterBack: "12-25 08:20", account.ClusterJoined: "키 조각은 넘어가지 않습니다", account.ClusterRemoved: "디스크를 지워",
		account.ClusterPromoted: "원본이 둘이 됩니다", account.ClusterBegun: "여러 키 노드의 첫 번째", account.ClusterInvited: "봉인하면 코드는 바로 못 쓰게",
	} {
		m := account.Mail{Kind: account.MailCluster, Account: "kms-kr-02", Result: what, At: at, Expires: at.Add(-time.Hour)}
		if what == account.ClusterLeader {
			m.By = []string{"kms-kr-01"}
		}
		subject, body, err := compose(m, "보안팀", time.UTC)
		if err != nil || !strings.Contains(body, want) || !strings.Contains(body, "kms-kr-02") {
			t.Errorf("%s: %v\n%s", what, err, body)
		}
		if other, ok := seen[subject]; ok {
			t.Errorf("%s and %s have the same subject", what, other)
		}
		seen[subject] = what
		for _, no := range []string{"http", "://", "8201"} {
			if strings.Contains(body, no) || strings.Contains(subject, no) {
				t.Errorf("%s: the mail holds %q", what, no)
			}
		}
	}
	if _, _, err := compose(account.Mail{Kind: account.MailCluster, Result: "?"}, "보안팀", time.UTC); err == nil {
		t.Error("a mail about something there are no words for")
	}
}

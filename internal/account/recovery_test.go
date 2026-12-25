package account

import (
	"slices"
	"testing"

	"github.com/noainred/thedvc_kms/internal/kms"
)

func TestStandbyEvent(t *testing.T) {
	r := ready(t)
	for what, want := range map[string][]string{
		StandbySet: {jung, kim, park}, StandbyOff: {jung, kim, park}, StandbyForeign: {jung, kim, park}, StandbyBehind: {jung, kim, park}, StandbyLess: {jung, kim, park},
		StandbyLost: {kim, park}, StandbyFull: {kim, park}, StandbyRefused: {kim, park}, StandbyCopy: {kim, park}, StandbyBack: {kim, park},
	} {
		r.mails = nil
		if err := r.d.StandbyEvent(kms.System, StandbyNotice{What: what, Server: "recovery-1\r\nBcc: x@evil.example", At: r.clock}); err != nil {
			t.Fatal(err)
		}
		var to []string
		for _, m := range r.mails {
			to = append(to, m.To)
			if m.Kind != MailStandby || m.Result != what || m.Account != "" {
				t.Errorf("%+v", m)
			}
		}
		slices.Sort(to)
		if !slices.Equal(to, want) {
			t.Errorf("%s: %v, not %v", what, to, want)
		}
	}
	r.audited("recovery.mail")
}

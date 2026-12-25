package account

import (
	"slices"
	"testing"

	"github.com/noainred/thedvc_kms/internal/kms"
)

func TestClusterEvent(t *testing.T) {
	r := ready(t)
	for what, want := range map[string][]string{
		ClusterJoined: {jung, kim, park}, ClusterRemoved: {jung, kim, park}, ClusterPromoted: {jung, kim, park},
		ClusterLeader: {kim, park}, ClusterAway: {kim, park}, ClusterBehind: {kim, park}, ClusterHalted: {kim, park}, ClusterBack: {kim, park},
	} {
		r.mails = nil
		if err := r.d.ClusterEvent(kms.System, ClusterNotice{What: what, Node: "kms-kr-02", Before: "kms-kr-01", At: r.clock}); err != nil {
			t.Fatal(err)
		}
		var to []string
		for _, m := range r.mails {
			to = append(to, m.To)
			if m.Kind != MailCluster || m.Result != what || m.Account != "kms-kr-02" || !slices.Equal(m.By, []string{"kms-kr-01"}) {
				t.Errorf("%+v", m)
			}
		}
		slices.Sort(to)
		if !slices.Equal(to, want) {
			t.Errorf("%s: %v, not %v", what, to, want)
		}
	}
	r.audited("cluster.mail")
}

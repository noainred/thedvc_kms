package account

import (
	"slices"
	"testing"

	"github.com/noainred/thedvc_kms/internal/kms"
)

func TestClusterEvent(t *testing.T) {
	r := ready(t)
	for what, want := range map[string][]string{
		ClusterBegun: {jung, kim, park}, ClusterInvited: {jung, kim, park}, ClusterPromoted: {jung, kim, park},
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

// Who came in and who is out is mailed once, by whoever leads then, from
// what people were told of last.
func TestClusterMembers(t *testing.T) {
	r := ready(t)
	told := func(list map[string]string) (out []string) {
		t.Helper()
		r.mails = nil
		if err := r.d.ClusterMembers(kms.System, "kms-kr-01", list); err != nil {
			t.Fatal(err)
		}
		for _, m := range r.mails {
			if m.Kind != MailCluster {
				t.Errorf("%+v", m)
			}
			if m.To == jung { // an approver hears of it too
				out = append(out, m.Result+" "+m.Account)
			}
		}
		if len(r.mails) != 3*len(out) {
			t.Errorf("%d mails for %d things", len(r.mails), len(out))
		}
		slices.Sort(out)
		return out
	}
	for _, c := range []struct {
		list map[string]string
		want []string
	}{
		{map[string]string{"kms-kr-01": "k1"}, nil}, // the first one: that it began is told by itself
		{map[string]string{"kms-kr-01": "k1", "kms-kr-02": "k2"}, []string{"joined kms-kr-02"}},
		{map[string]string{"kms-kr-01": "k1", "kms-kr-02": "k2"}, nil},
		{map[string]string{"kms-kr-01": "k1", "kms-kr-02": "other"}, []string{"joined kms-kr-02"}}, // another machine by the same name
		{map[string]string{"kms-kr-01": "k1", "kms-kr-03": "k3"}, []string{"joined kms-kr-03", "removed kms-kr-02"}},
		{map[string]string{"kms-kr-01": "k1"}, []string{"removed kms-kr-03"}},
	} {
		if got := told(c.list); !slices.Equal(got, c.want) {
			t.Errorf("%v: %v, not %v", c.list, got, c.want)
		}
	}
	r.audited("cluster.members")
}

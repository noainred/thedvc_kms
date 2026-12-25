package account

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/kms"
)

func TestVouch(t *testing.T) {
	admin := kms.Actor{Name: "local-admin", Source: "local"}
	r := newRig(t)
	if has, err := r.d.HasApprover(); err != nil || has {
		t.Fatalf("an approver before there is one: %v", err)
	}
	if by, err := r.d.Vouch(admin, Approved{}, "node.code", "gate-kr-01"); err != nil || by != "" {
		t.Fatalf("%q %v", by, err)
	}
	_, err := r.d.Vouch(admin, Approved{Email: jung, OTP: "123456"}, "node.code", "gate-kr-01")
	want(t, err, ErrInvalid)

	r = ready(t)
	r.join(hanApplies(), jung, park)
	_, err = r.d.Vouch(admin, Approved{}, "node.code", "gate-kr-01")
	want(t, err, ErrInvalid)
	otp := r.otp(jung)
	by, err := r.d.Vouch(admin, Approved{Email: " " + strings.ToUpper(jung), OTP: otp}, "node.code", "gate-kr-01")
	if err != nil || by != jung {
		t.Fatalf("%q %v", by, err)
	}
	_, err = r.d.Vouch(admin, Approved{Email: jung, OTP: otp}, "node.code", "gate-kr-01")
	want(t, err, ErrCode)
	_, err = r.d.Vouch(admin, Approved{Email: han, OTP: r.otp(han)}, "node.code", "gate-kr-01")
	if err == nil {
		t.Fatal("somebody without the right to approve vouched")
	}
	_, err = r.d.Vouch(admin, Approved{Email: "nobody@corp.example", OTP: "123456"}, "node.code", "gate-kr-01")
	want(t, err, ErrDenied)
	// Nothing vouches for what is not on record.
	otp = r.otp(park)
	r.log.Close()
	if _, err = r.d.Vouch(admin, Approved{Email: park, OTP: otp}, "node.code", "gate-kr-01"); err == nil {
		t.Fatal("it went through without a record")
	}
}

func TestNodeEvent(t *testing.T) {
	r := ready(t)
	r.mails = nil
	told := func() (to []string) {
		for _, m := range r.mails {
			to = append(to, m.To)
		}
		slices.Sort(to)
		return to
	}
	at := r.clock
	if err := r.d.NodeEvent(kms.System, NodeNotice{What: NodeCopied, Node: "gate-kr-01", At: at}); err != nil {
		t.Fatal(err)
	}
	if got := told(); !slices.Equal(got, []string{jung, kim, park}) || r.mails[0].Kind != MailNode || r.mails[0].Account != "gate-kr-01" || r.mails[0].Result != NodeCopied {
		t.Fatalf("%v %+v", got, r.mails)
	}
	// Upkeep is for those who look after the servers.
	r.mails = nil
	if err := r.d.NodeEvent(kms.System, NodeNotice{What: NodeEnding, Node: "gate-kr-01", At: at, Until: at.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if got := told(); !slices.Equal(got, []string{kim, park}) {
		t.Fatalf("%v", got)
	}
	// The name in a certificate the key node did not issue is anybody's.
	r.mails = nil
	if err := r.d.NodeEvent(kms.System, NodeNotice{What: NodeUnknown, Node: "gate\r\nBcc: x@evil.example", At: at}); err != nil {
		t.Fatal(err)
	}
	if len(r.mails) == 0 || r.mails[0].Account != "" {
		t.Fatalf("%+v", r.mails)
	}
	r.audited("node.mail")
}

package account

import (
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/kms"
)

var atServer = kms.Actor{Name: "local-admin", Source: "admin socket"}

func (r *rig) emergency(e Emergency) error {
	return r.d.Emergency(atServer, e, r.shares[1:4])
}

func (r *rig) mustEmergency(e Emergency) {
	r.t.Helper()
	if _, err := r.d.PlanEmergency(e); err != nil {
		r.t.Fatalf("plan %+v: %v", e, err)
	}
	if err := r.emergency(e); err != nil {
		r.t.Fatalf("%+v: %v", e, err)
	}
}

// Every approver's address is wrong: nobody reaches the console, so
// nobody can approve the change that would mend it.
func TestEmergencyIP(t *testing.T) {
	r := ready(t)
	sess := r.login(DoorConsole, park, "10.20.1.30")
	r.mails = nil
	e := Emergency{Kind: ChangeIP, Subject: "Park.Sec@corp.example ", IP: "10.20.9.30", Reason: "사무실 이전"}
	p, err := r.d.PlanEmergency(e)
	if err != nil || p.Email != park || p.Need != 3 || p.OldIP != "10.20.1.30" || !p.Approver {
		t.Fatalf("plan: %+v %v", p, err)
	}
	if r.info(park).IP != "10.20.1.30" || len(r.mails) != 0 {
		t.Fatal("the plan did something")
	}
	r.mustEmergency(e)
	if !r.allowed("10.20.9.30") || r.allowed("10.20.1.30") {
		t.Fatal("the list of addresses is not the new one")
	}
	if _, err := r.d.Session(portal, DoorConsole, sess.Session, "10.20.1.30"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("the session at the old address: %v", err)
	}
	// Everybody who watches hears of it, and no mail names an address.
	for _, to := range []string{jung, park, kim} {
		m := r.mail(MailEmergency, to)
		if m.Change != ChangeIP || m.Account != park || m.Reason != "사무실 이전" || !m.Emergency {
			t.Fatalf("mail to %s: %+v", to, m)
		}
	}
	if len(r.mails) != 0 {
		t.Fatalf("mails left: %v", r.mails)
	}
	r.login(DoorConsole, park, "10.20.9.30")
	r.audited(`"action":"sys.quorum","target":"account.emergency ip park.sec@corp.example"`, `"action":"account.emergency"`, `10.20.1.30 -\u003e 10.20.9.30`)
}

func TestEmergencyNeedsTheShares(t *testing.T) {
	r := ready(t)
	r.mails = nil
	e := Emergency{Kind: ChangeIP, Subject: park, IP: "10.20.9.30", Reason: "사무실 이전"}
	other := newRig(t)
	for name, shares := range map[string][][]byte{
		"none":                nil,
		"two":                 r.shares[:2],
		"one three times":     {r.shares[0], r.shares[0], r.shares[0]},
		"another key node's":  other.shares[:3],
		"one of them foreign": {r.shares[0], r.shares[1], other.shares[2]},
	} {
		if err := r.d.Emergency(atServer, e, shares); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if r.info(park).IP != "10.20.1.30" || len(r.mails) != 0 {
		t.Fatal("something was changed without the shares")
	}
	// Each try is in the record, and no share is.
	r.audited(`"action":"sys.quorum","target":"account.emergency ip park.sec@corp.example","outcome":"error"`)
	raw, err := os.ReadFile(filepath.Join(r.dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range r.shares {
		if strings.Contains(string(raw), hex.EncodeToString(s[1:])) {
			t.Fatal("the audit log holds a key share")
		}
	}

	if err := r.core.Seal(kms.System); err != nil {
		t.Fatal(err)
	}
	if err := r.emergency(e); !errors.Is(err, kms.ErrSealed) {
		t.Fatalf("while sealed: %v", err)
	}
	if _, err := r.d.PlanEmergency(e); !errors.Is(err, kms.ErrSealed) {
		t.Fatalf("a plan while sealed: %v", err)
	}
}

func TestEmergencyReset(t *testing.T) {
	r := ready(t)
	sess := r.login(DoorPortal, park, "10.20.1.30")
	r.mails = nil
	r.mustEmergency(Emergency{Kind: ChangeMFAReset, Subject: park, Reason: "결재자 두 명의 휴대폰 분실"})
	if a := r.info(park); a.State != StateActivating || a.MFA || !a.Approver || r.allowed("10.20.1.30") {
		t.Fatalf("after the reset: %+v", a)
	}
	if _, err := r.d.Session(portal, DoorPortal, sess.Session, "10.20.1.30"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("the session after the reset: %v", err)
	}
	m := r.mail(MailMFAReset, park)
	if m.Code == "" || !m.Emergency || len(m.By) != 0 {
		t.Fatalf("the mail with the code: %+v", m)
	}
	r.noMail(MailEmergency, park)
	r.mail(MailEmergency, jung)
	r.mail(MailEmergency, kim)
	r.activate(park, m.Code)
	// Whoever heard of the reset hears that it is finished.
	r.mail(MailActivated, jung)
	r.mail(MailActivated, kim)
	r.login(DoorConsole, park, "10.20.1.30")
}

// The first administrators let their codes run out: nobody is there to
// have a new one sent.
func TestEmergencyAfterAMissedActivation(t *testing.T) {
	r := newRig(t)
	if err := r.d.Bootstrap(atServer, firstAdmins); err != nil {
		t.Fatal(err)
	}
	old := r.mail(MailActivationCode, park).Code
	r.tick(ActivationWindow + time.Hour)
	if _, err := r.d.Sweep(kms.System); err != nil {
		t.Fatal(err)
	}
	if r.state(park) != StateActivating || r.state(jung) != StateActivating {
		t.Fatal("a first administrator was removed: nobody could ever approve anybody")
	}
	if _, err := r.d.ActivationStart(portal, old); !errors.Is(err, ErrCode) {
		t.Fatalf("the old code: %v", err)
	}
	for _, who := range []string{park, jung, kim} {
		r.mustEmergency(Emergency{Kind: ChangeMFAReset, Subject: who, Reason: "활성화 기한이 지남"})
		r.activate(who, r.mail(MailMFAReset, who).Code)
	}
	r.login(DoorConsole, park, "10.20.1.30")
}

func TestEmergencyUnlock(t *testing.T) {
	r := ready(t)
	r.join(yoonApplies(), jung, park)
	if err := r.d.Lock(portal, park, jung, "확인 중"); err != nil {
		t.Fatal(err)
	}
	// Of the two who are left neither can unlock with a lost OTP.
	r.mustEmergency(Emergency{Kind: EmergencyUnlock, Subject: jung, Reason: "남은 결재자의 OTP 분실"})
	if r.state(jung) != StateActivated {
		t.Fatalf("after unlocking: %q", r.state(jung))
	}
	r.mails = nil
	if err := r.emergency(Emergency{Kind: EmergencyUnlock, Subject: jung, Reason: "한 번 더"}); !errors.Is(err, ErrState) {
		t.Fatalf("unlocking what is open: %v", err)
	}
	if len(r.mails) != 0 {
		t.Fatalf("mails about nothing: %v", r.mails)
	}
	if err := r.d.Lock(portal, park, kim, "확인 중"); err != nil {
		t.Fatal(err)
	}
	// A locked account gets no new address and no new code: that would go
	// around the lock.
	for _, e := range []Emergency{{Kind: ChangeIP, Subject: kim, IP: "10.20.9.9", Reason: "x"}, {Kind: ChangeMFAReset, Subject: kim, Reason: "x"}, {Kind: ChangeApprover, Subject: kim, Reason: "x"}} {
		if _, err := r.d.PlanEmergency(e); !errors.Is(err, ErrState) {
			t.Fatalf("plan %+v: %v", e, err)
		}
		if err := r.emergency(e); !errors.Is(err, ErrState) {
			t.Fatalf("%+v: %v", e, err)
		}
	}
}

func TestEmergencyApprover(t *testing.T) {
	r := ready(t)
	r.account()
	r.mails = nil
	r.mustEmergency(Emergency{Kind: ChangeApprover, Subject: han, Reason: "결재자 두 명 퇴사"})
	if a := r.info(han); !a.Approver || len(a.Roles) != 1 {
		t.Fatalf("after giving the right: %+v", a)
	}
	for _, to := range []string{jung, park, kim, han} {
		if m := r.mail(MailEmergency, to); m.Change != ChangeApprover || !m.Grant {
			t.Fatalf("mail to %s: %+v", to, m)
		}
	}
	if err := r.emergency(Emergency{Kind: ChangeApprover, Subject: han, Reason: "x"}); !errors.Is(err, ErrState) {
		t.Fatalf("giving it twice: %v", err)
	}
}

func TestEmergencyRefusals(t *testing.T) {
	r := ready(t)
	r.mails = nil
	for name, c := range map[string]struct {
		e   Emergency
		err error
	}{
		"no reason":         {Emergency{Kind: ChangeIP, Subject: park, IP: "10.20.9.30"}, ErrInvalid},
		"a range":           {Emergency{Kind: ChangeIP, Subject: park, IP: "10.20.0.0/16", Reason: "x"}, ErrInvalid},
		"no address":        {Emergency{Kind: ChangeIP, Subject: park, Reason: "x"}, ErrInvalid},
		"loopback":          {Emergency{Kind: ChangeIP, Subject: park, IP: "127.0.0.1", Reason: "x"}, ErrInvalid},
		"the same address":  {Emergency{Kind: ChangeIP, Subject: park, IP: "10.20.1.30", Reason: "x"}, ErrState},
		"roles":             {Emergency{Kind: ChangeRoles, Subject: park, Reason: "x"}, ErrInvalid},
		"an unused address": {Emergency{Kind: EmergencyUnlock, Subject: park, IP: "10.20.9.30", Reason: "x"}, ErrInvalid},
		"no such account":   {Emergency{Kind: ChangeMFAReset, Subject: "nobody@corp.example", Reason: "x"}, ErrNotFound},
		"nothing":           {Emergency{}, ErrInvalid},
	} {
		if _, err := r.d.PlanEmergency(c.e); !errors.Is(err, c.err) {
			t.Errorf("plan, %s: %v, want %v", name, err, c.err)
		}
		if err := r.emergency(c.e); !errors.Is(err, c.err) {
			t.Errorf("%s: %v, want %v", name, err, c.err)
		}
	}
	if len(r.mails) != 0 {
		t.Fatalf("mails about what was refused: %v", r.mails)
	}
}

func TestWithoutTheAuditLogNoEmergency(t *testing.T) {
	r := ready(t)
	r.mails = nil
	r.log.Close()
	if err := r.emergency(Emergency{Kind: ChangeIP, Subject: park, IP: "10.20.9.30", Reason: "사무실 이전"}); err == nil {
		t.Fatal("done without a record")
	}
	if r.info(park).IP != "10.20.1.30" || len(r.mails) != 0 {
		t.Fatal("something was changed without a record")
	}
}

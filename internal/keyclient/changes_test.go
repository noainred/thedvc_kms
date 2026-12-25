package keyclient_test

import (
	"context"
	"testing"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/keyclient"
	"github.com/noainred/thedvc_kms/internal/kmstest"
)

// Every call the console and the portal make about accounts that exist,
// against a real key node.
func TestAccountsThroughTheClient(t *testing.T) {
	n := start(t)
	admins := n.Approvers()
	jung, park, kim := admins[0], admins[1], admins[2]
	home := map[string]string{jung: "10.20.1.11", park: "10.20.1.12", kim: "10.20.1.13", han.Email: han.IP}
	c := client(t, n, "gate-kr-02")
	ctx := context.Background()

	login := func(email string) keyclient.Person {
		t.Helper()
		tk, err := c.LoginStart(ctx, email, n.Password(email), home[email])
		if err != nil {
			t.Fatal(err)
		}
		code := n.WaitMail(email, `인증번호 · (\d{6})`)
		id, err := c.LoginFinish(ctx, tk, n.NextOTP(email), code, "", home[email])
		if err != nil || id.Email != email {
			t.Fatalf("the login of %s: %v", email, err)
		}
		return keyclient.Person{Session: id.Session, Source: home[email]}
	}
	id := n.Apply(account.Application{Name: han.Name, Email: han.Email, Dept: han.Dept, Phone: han.Phone, IP: han.IP, Role: han.Role, Reason: han.Reason})
	pj, pp := login(jung), login(park)
	// The lists are somebody's to read, not the node's.
	if _, err := c.Accounts(ctx, keyclient.Person{Source: home[jung]}); !keyclient.NoSession(err) {
		t.Fatalf("the accounts without a session: %v", err)
	}
	if list, _, err := c.Requests(ctx, pj); err != nil || len(list) != 1 || len(list[0].Mails) == 0 {
		t.Fatalf("applications: %+v %v", list, err)
	}
	for _, p := range []struct {
		keyclient.Person
		email string
	}{{pj, jung}, {pp, park}} {
		if _, err := c.Approve(ctx, p.Person, id, n.NextOTP(p.email)); err != nil {
			t.Fatal(err)
		}
	}
	n.Activate(han.Email, "Han-User-Pass-1!")
	list, err := c.Accounts(ctx, pj)
	if err != nil || len(list) != 4 {
		t.Fatalf("accounts: %d %v", len(list), err)
	}
	for _, a := range list {
		if !a.MFA || a.RecoveryCodes != account.RecoveryCodes || a.IP != home[a.Email] || a.State != "activated" && a.State != "active" {
			t.Errorf("account: %+v", a)
		}
	}
	if as, err := c.Approvers(ctx, pj); err != nil || len(as) != 3 {
		t.Fatalf("approvers: %d %v", len(as), err)
	}

	// Another role for han: asked for by park, approved by jung and kim.
	rc, err := c.AskChange(ctx, pp, n.NextOTP(park), keyclient.Change{Kind: keyclient.ChangeRoles, Subject: han.Email, Roles: []string{"operator"}, Reason: "담당 변경"})
	if err != nil || rc.Need != 2 || len(rc.Approvers) != 2 {
		t.Fatalf("role change: %+v %v", rc, err)
	}
	if _, err := c.ApproveChange(ctx, pp, rc.ID, n.NextOTP(park)); !keyclient.Denied(err) {
		t.Fatalf("whoever asked approving it: %v", err)
	}
	pk := login(kim)
	if _, err := c.ApproveChange(ctx, pj, rc.ID, n.NextOTP(jung)); err != nil {
		t.Fatal(err)
	}
	if q, err := c.ApproveChange(ctx, pk, rc.ID, n.NextOTP(kim)); err != nil || q.State != "approved" {
		t.Fatalf("the second approval: %+v %v", q, err)
	}
	// Han asks for another IP, and is refused.
	ph := login(han.Email)
	if _, err := c.Changes(ctx, ph); !keyclient.Denied(err) {
		t.Fatalf("the changes for an operator: %v", err)
	}
	if _, err := c.AskChange(ctx, ph, "000000", keyclient.Change{Kind: keyclient.ChangeIP, IP: "10.20.2.44", Reason: "자리 이동"}); !keyclient.Mismatch(err) {
		t.Fatalf("a change with a wrong OTP: %v", err)
	}
	rc, err = c.AskChange(ctx, ph, n.NextOTP(han.Email), keyclient.Change{Kind: keyclient.ChangeIP, IP: "10.20.2.44", Reason: "자리 이동"})
	if err != nil || rc.Need != 1 {
		t.Fatalf("IP change: %+v %v", rc, err)
	}
	if q, err := c.RejectChange(ctx, pj, rc.ID, n.NextOTP(jung), "자리 배정 확인 필요"); err != nil || q.State != "rejected" || q.RejectedBy != jung {
		t.Fatalf("rejection: %+v %v", q, err)
	}
	if cs, err := c.Changes(ctx, pj); err != nil || len(cs) != 2 || cs[0].ID != rc.ID || cs[0].OldIP != han.IP || cs[1].Roles[0] != "operator" {
		t.Fatalf("changes: %+v %v", cs, err)
	}
	if _, err := c.ResendMail(ctx, pp, rc.ID); !keyclient.Conflict(err) {
		t.Fatalf("mails sent again with none failed: %v", err)
	}

	// Han's own account.
	me, err := c.Self(ctx, ph)
	if err != nil || me.Email != han.Email || me.OTPSet == nil || me.RecoverySet == nil || len(me.Changes) != 2 || len(me.Recent) == 0 || !me.Recent[0].OK {
		t.Fatalf("self: %+v %v", me, err)
	}
	act, err := c.OTPStart(ctx, ph, n.NextOTP(han.Email))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.OTPFinish(ctx, ph, "00000x"); !keyclient.Mismatch(err) {
		t.Fatalf("a wrong code of the new app: %v", err)
	}
	if err := c.OTPFinish(ctx, ph, kmstest.OTP(t, act.OTPURI, n.Now())); err != nil {
		t.Fatal(err)
	}
	n.UseOTP(han.Email, act.OTPURI)
	if codes, err := c.NewRecoveryCodes(ctx, ph, n.NextOTP(han.Email)); err != nil || len(codes) != account.RecoveryCodes {
		t.Fatalf("new recovery codes: %d %v", len(codes), err)
	}

	pw := n.Password(han.Email)
	if err := c.ChangePassword(ctx, ph, pw+"x", "Another-Pass-77?", n.NextOTP(han.Email)); !keyclient.Mismatch(err) {
		t.Fatalf("another password with a wrong one: %v", err)
	}
	if err := c.ChangePassword(ctx, ph, pw, pw, n.NextOTP(han.Email)); !keyclient.Invalid(err) || keyclient.Reason(err) != "password.same" {
		t.Fatalf("the same password: %v", err)
	}
	if err := c.ChangePassword(ctx, ph, pw, "Another-Pass-77?", n.NextOTP(han.Email)); err != nil {
		t.Fatal(err)
	}

	// Closing and opening an account.
	if err := c.Lock(ctx, pp, han.Email, "확인 중"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Self(ctx, ph); !keyclient.NoSession(err) {
		t.Fatalf("a session of a locked account: %v", err)
	}
	if err := c.Unlock(ctx, pj, han.Email, n.NextOTP(jung)); err != nil {
		t.Fatal(err)
	}
}

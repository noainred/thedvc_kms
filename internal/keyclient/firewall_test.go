package keyclient_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/keyclient"
)

// What a gate node's firewall asks, and what the console shows of it.
func TestFirewallThroughTheClient(t *testing.T) {
	n := start(t)
	jung := n.Approvers()[0]
	ctx := context.Background()
	fw, gate := client(t, n, "gate-kr-02-fw"), client(t, n, "gate-kr-02")

	first, err := fw.FirewallSync(ctx, "", "")
	if err != nil || len(first.Revision) == 0 || !slices.Contains(first.Console, "10.20.1.11") || slices.Contains(first.Devices, "10.20.1.11") {
		t.Fatalf("the list: %+v %v", first, err)
	}

	// A node that serves pages does not get the list, and the firewall's
	// own certificate gets nothing but the list.
	var ke *keyclient.Error
	if _, err := gate.FirewallSync(ctx, "", ""); !errors.As(err, &ke) || ke.Status != http.StatusForbidden {
		t.Errorf("the list for the console: %v", err)
	}
	if _, err := fw.LoginStart(ctx, jung, n.Password(jung), "10.20.1.11"); !errors.As(err, &ke) || ke.Status != http.StatusForbidden {
		t.Errorf("a login through the firewall: %v", err)
	}

	tk, err := gate.LoginStart(ctx, jung, n.Password(jung), "10.20.1.11")
	if err != nil {
		t.Fatal(err)
	}
	id, err := gate.LoginFinish(ctx, tk, n.NextOTP(jung), n.WaitMail(jung, `인증번호 · (\d{6})`), "", "10.20.1.11")
	if err != nil {
		t.Fatal(err)
	}
	// The OTP above moved the clock on by half a minute.
	if again, err := fw.FirewallSync(ctx, first.Revision, account.RulesChanged); err != nil || again.Revision != first.Revision {
		t.Fatalf("the list again: %+v %v", again, err)
	}
	who := keyclient.Person{Session: id.Session, Source: "10.20.1.11"}
	nodes, err := gate.Firewalls(ctx, who)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("the nodes: %+v %v", nodes, err)
	}
	if f := nodes[0]; f.Name != "gate-kr-02-fw" || !f.Current || f.Lost || f.Seen == nil || f.Applied == nil || f.Restored == nil || !slices.Equal(f.Console, first.Console) {
		t.Errorf("the node: %+v", f)
	}
	if _, err := gate.Firewalls(ctx, keyclient.Person{Source: "10.20.1.11"}); !keyclient.NoSession(err) {
		t.Errorf("the nodes without a session: %v", err)
	}
	list, err := gate.Accounts(ctx, who)
	if err != nil || len(list) == 0 {
		t.Fatal(err)
	}
	for _, a := range list {
		if !slices.Contains(a.Opens, "console") {
			t.Errorf("%s has business at %v", a.Email, a.Opens)
		}
	}
}

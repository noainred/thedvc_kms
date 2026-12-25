package account

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/kms"
)

var fw = kms.Actor{Name: "gate-kr-01-fw", Source: "10.9.0.1:4000"}

func (r *rig) sync(applied, restored string) Doors {
	r.t.Helper()
	l, err := r.d.FirewallSync(fw, applied, restored)
	if err != nil {
		r.t.Fatal(err)
	}
	return l
}

func (r *rig) auditText() string {
	r.t.Helper()
	raw, err := os.ReadFile(filepath.Join(r.dir, "audit.log"))
	if err != nil {
		r.t.Fatal(err)
	}
	return string(raw)
}

func (r *rig) node() FirewallNode {
	r.t.Helper()
	ns, err := r.d.FirewallNodes([]string{fw.Name})
	if err != nil || len(ns) != 1 {
		r.t.Fatal(ns, err)
	}
	return ns[0]
}

// Each door is open to the addresses of those with business there, and
// to nobody before the account is in use.
func TestFirewallDoors(t *testing.T) {
	r := ready(t)
	ip := map[string]string{}
	for _, a := range mustAccounts(t, r) {
		ip[a.Email] = a.IP
	}
	has := func(l []string, s string) bool { return strings.Contains(" "+strings.Join(l, " ")+" ", " "+s+" ") }
	// kim is a device user with the approval right; jung an auditor.
	l, err := r.d.Doors()
	if err != nil {
		t.Fatal(err)
	}
	if !has(l.Console, ip[jung]) || !has(l.Console, ip[kim]) || has(l.Devices, ip[jung]) || !has(l.Devices, ip[kim]) {
		t.Fatalf("the doors: %+v", l)
	}
	hans := hanApplies().IP
	id := r.received().ID
	for _, who := range []string{jung, park} {
		if _, err := r.d.Approve(portal, id, who, r.otp(who)); err != nil {
			t.Fatal(err)
		}
	}
	if l, _ := r.d.Doors(); has(l.Console, hans) {
		t.Fatal("an address was let in before the account was activated")
	}
	r.activate(han, r.mail(MailApproved, han).Code)
	if l, _ := r.d.Doors(); !has(l.Console, hans) || has(l.Devices, hans) {
		t.Fatalf("an operator's address: %+v", l)
	}
	was, _ := r.d.Doors()
	if err := r.d.Lock(portal, park, han, "부서 이동"); err != nil {
		t.Fatal(err)
	}
	now, _ := r.d.Doors()
	if has(now.Console, hans) || now.Revision() == was.Revision() {
		t.Fatal("a locked account's address is still let in")
	}
}

// The key node knows which list a node says it has in force, writes that
// down when it changes and only then, and says who lags behind.
func TestFirewallSync(t *testing.T) {
	r := ready(t)
	if n := r.node(); n.Current || !n.Lost || !n.Seen.IsZero() {
		t.Fatalf("a node never heard from: %+v", n)
	}
	l := r.sync("", "")
	if n := r.node(); n.Current || n.Seen.IsZero() || len(n.Has.Console) != 0 {
		t.Fatalf("a node with nothing in force: %+v", n)
	}
	for i := 0; i < 3; i++ {
		r.clock = r.clock.Add(5 * time.Second)
		r.sync(l.Revision(), "")
	}
	if n := r.node(); !n.Current || len(n.Has.Console) != len(l.Console) {
		t.Fatalf("a node with the list in force: %+v", n)
	}
	if n := strings.Count(r.auditText(), `"action":"firewall.apply"`); n != 1 {
		t.Errorf("%d records of one list put in force", n)
	}

	// The list changes: the node is behind until it says otherwise, and
	// what it still lets in is known.
	r.account()
	if n := r.node(); n.Current || len(n.Has.Console) != len(l.Console) {
		t.Fatalf("a node that is behind: %+v", n)
	}
	next := r.sync(l.Revision(), "")
	r.sync(next.Revision(), "")
	if n := r.node(); !n.Current || len(n.Has.Console) != len(l.Console)+1 {
		t.Fatalf("a node that has caught up: %+v", n)
	}
	r.clock = r.clock.Add(FirewallQuiet)
	if n := r.node(); n.Current || !n.Lost {
		t.Error("a node not heard from counts as up to date")
	}
	// A revision nobody was given says nothing about what is let in.
	r.sync(strings.Repeat("ab", 32), "")
	if n := r.node(); n.Current || len(n.Has.Console) != 0 {
		t.Errorf("a revision that was never given: %+v", n)
	}
	for _, bad := range []string{"x", "abcd", strings.Repeat("AB", 32)} {
		_, err := r.d.FirewallSync(fw, bad, "")
		want(t, err, ErrInvalid)
	}
	_, err := r.d.FirewallSync(fw, "", "eaten")
	want(t, err, ErrInvalid)
	if strings.Contains(r.auditText(), "eaten") {
		t.Error("the refused word is in the audit log")
	}
}

// Rules changed by hand are written down each time; the security
// administrators hear of it, once an hour for one node.
func TestRulesChangedByHand(t *testing.T) {
	r := ready(t)
	r.mails = nil
	r.sync("", RulesChanged)
	if m := r.mail(MailFirewall, park); m.Result != RulesChanged || m.Account != fw.Name {
		t.Fatalf("the mail: %+v", m)
	}
	r.noMail(MailFirewall, jung)
	r.mails = nil
	r.sync("", RulesMissing)
	r.noMail(MailFirewall, park)
	r.clock = r.clock.Add(FirewallMailWait)
	r.sync("", RulesMissing)
	if m := r.mail(MailFirewall, park); m.Result != RulesMissing {
		t.Fatalf("the mail an hour later: %+v", m)
	}
	if n := strings.Count(r.auditText(), `"action":"firewall.restore"`); n != 3 {
		t.Errorf("%d records of three findings", n)
	}
	if n := r.node(); !n.Restored.Equal(r.clock) {
		t.Errorf("when the rules were put back: %+v", n)
	}
}

// Without the audit log a node is told nothing, and keeps what it has.
func TestFirewallSyncNeedsTheAuditLog(t *testing.T) {
	r := ready(t)
	l := r.sync("", "")
	r.log.Close()
	if _, err := r.d.FirewallSync(fw, l.Revision(), ""); err == nil {
		t.Fatal("a list was put in force without a record")
	}
	if n := r.node(); n.Current {
		t.Error("what could not be written down counts")
	}
}

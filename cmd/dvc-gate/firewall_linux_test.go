package main

import (
	"context"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/firewall/firewalltest"
	"github.com/noainred/thedvc_kms/internal/kmstest"
)

// A whole gate node, its firewall in a real kernel: the console answers
// the PCs of those with business there and no other, and stops answering
// one whose account is closed.
func TestFirewall(t *testing.T) {
	if !firewalltest.Apart(t) {
		return
	}
	const jung, park, stranger = "10.20.1.11", "10.20.1.12", "10.20.1.99"
	firewalltest.Loopback(t, jung, park, stranger)
	n := kmstest.Start(t, gate, api.Client{Name: "gate-kr-01-fw", Allow: []string{api.PermAccountsIPs}})
	n.Approvers()
	raw := goodConfig(t, n)
	raw["firewall"].(map[string]string)["nft"] = firewalltest.NFT()
	listen(raw, "0.0.0.0:9444")
	cfg, err := loadConfig(writeConfig(t, raw))
	if err != nil {
		t.Fatal(err)
	}
	pages, stopPages := context.WithCancel(context.Background())
	defer stopPages()
	ready := make(chan string, 1)
	go serve(pages, cfg, ready)
	<-ready

	opens := func(from string) bool {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}, Timeout: 200 * time.Millisecond}
		c, err := d.Dial("tcp", "10.20.1.99:9444")
		if err != nil {
			return false
		}
		c.Close()
		return true
	}
	until := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s did not come to be", what)
			}
		}
	}
	if !opens(stranger) {
		t.Fatal("the test network does not work")
	}

	g, err := guard(cfg, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	g.Every = 50 * time.Millisecond
	shut, told := make(chan bool, 1), g.Ready
	g.Ready = func() {
		told()
		shut <- !opens(jung) && !opens(stranger)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- g.Run(ctx) }()
	if !<-shut {
		t.Fatal("the firewall says it is ready with the port open")
	}
	until("the list", func() bool { return opens(jung) && opens(park) })
	if opens(stranger) || opens("127.0.0.1") {
		t.Fatal("the console is open to a PC that is on no account")
	}

	// A new account's PC is let in once the account is in use, and is out
	// again when the account is closed. The others stay.
	id := n.Apply(account.Application{Name: "한디알", Email: "han.dr@" + kmstest.Domain, Dept: "스토리지운영팀", Phone: "02-555-0131", IP: stranger, Role: account.RoleOperator, Reason: "DR 센터 노드 운영"})
	n.Approve(id, "jung.ciso@"+kmstest.Domain)
	n.Approve(id, "park.sec@"+kmstest.Domain)
	time.Sleep(300 * time.Millisecond)
	if opens(stranger) {
		t.Fatal("the PC of an account that is not activated was let in")
	}
	n.Activate("han.dr@"+kmstest.Domain, "Correct-horse-9!")
	until("the new account's PC", func() bool { return opens(stranger) })
	if err := n.Directory.Lock(kmstest.Admin, "park.sec@"+kmstest.Domain, "han.dr@"+kmstest.Domain, "퇴직"); err != nil {
		t.Fatal(err)
	}
	until("the closed account's PC being out", func() bool { return !opens(stranger) })
	if !opens(park) {
		t.Fatal("the other PCs are out as well")
	}

	// Somebody opens the server's firewall by hand.
	if out, err := exec.Command(firewalltest.NFT(), "flush", "ruleset").CombinedOutput(); err != nil {
		t.Fatalf("nft: %v: %s", err, out)
	}
	until("the rules being back", func() bool { return !opens(stranger) })
	until("the record of it", func() bool { return strings.Contains(n.Audit(), `"action":"firewall.restore"`) })

	// The service stops: the port stays shut, to everybody.
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if opens(park) || opens(stranger) {
		t.Fatal("the port is open with no service to keep it")
	}
	if log := n.Audit(); !strings.Contains(log, `"actor":"gate-kr-01-fw"`) || !strings.Contains(log, `"action":"firewall.apply"`) {
		t.Error("what the firewall had in force is not in the audit log")
	}
}

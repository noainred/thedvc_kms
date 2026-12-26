package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/firewall"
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
	cfg.Firewall.Socket = filepath.Join(t.TempDir(), "door.sock")

	// opens says whether the console starts to speak TLS with a PC.
	opens := func(from string) bool {
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}, Timeout: 200 * time.Millisecond}
		c, err := tls.DialWithDialer(&d, "tcp", "10.20.1.99:9444", &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			return false
		}
		c.Close()
		return true
	}
	// reaches says whether the PC gets as far as the console's port.
	reaches := func(from string) bool {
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

	// Without the firewall service there is no console, and nobody has to
	// think of starting them in the right order.
	if err := serve(t.Context(), cfg, nil); err == nil || !strings.Contains(err.Error(), "9444") {
		t.Fatalf("the console without the firewall service: %v", err)
	}
	plain, err := net.Listen("tcp", "0.0.0.0:9444")
	if err != nil {
		t.Fatal(err)
	}
	if !reaches(stranger) {
		t.Fatal("the test network does not work")
	}

	g, _, err := guard(cfg, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	g.Every = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	door := firewall.DoorAt(cfg.Firewall.Socket, cfg.port)
	go func() { done <- keep(ctx, cfg, g) }()
	until("the firewall service", func() bool { return door.Kept(ctx) == nil })
	if reaches("127.0.0.1") || reaches(stranger) {
		t.Fatal("the firewall says it is ready with the port open")
	}
	plain.Close()

	// A console that was given another port since has nobody to keep it.
	moved := *cfg
	moved.port, moved.Console.Listen = 9445, "0.0.0.0:9445"
	if err := serve(ctx, &moved, nil); !errors.Is(err, firewall.ErrNotKept) {
		t.Fatalf("a console on a port nobody keeps: %v", err)
	}
	if c, err := net.Dial("tcp", "127.0.0.1:9445"); err == nil {
		c.Close()
		t.Fatal("the port nobody keeps is open")
	}

	ready, over := make(chan string, 1), make(chan error, 1)
	go func() { over <- serve(ctx, cfg, ready) }()
	select {
	case <-ready:
	case err := <-over:
		t.Fatal(err)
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

	// Somebody opens the server's firewall by hand. For a moment the port
	// can be reached, and still the console does not speak to a PC that is
	// on no list.
	for range 5 {
		if out, err := exec.Command(firewalltest.NFT(), "flush", "ruleset").CombinedOutput(); err != nil {
			t.Fatalf("nft: %v: %s", err, out)
		}
		if opens(stranger) {
			t.Fatal("the console spoke to a PC on no list while the rules were gone")
		}
	}
	until("the rules being back", func() bool { return !reaches(stranger) })
	until("the record of it", func() bool { return strings.Contains(n.Audit(), `"action":"firewall.restore"`) })

	// The service stops: the port stays shut, to everybody.
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if plain, err = net.Listen("tcp", "0.0.0.0:9444"); err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	if reaches(park) || reaches(stranger) {
		t.Fatal("the port is open with no service to keep it")
	}
	// It was killed with the rules gone: what systemd runs after it shuts
	// the port.
	if out, err := exec.Command(firewalltest.NFT(), "flush", "ruleset").CombinedOutput(); err != nil {
		t.Fatalf("nft: %v: %s", err, out)
	}
	if !reaches(stranger) {
		t.Fatal("this test does not see an open port")
	}
	if err := shut(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if reaches(park) || reaches(stranger) || reaches("127.0.0.1") {
		t.Fatal("the port is open after it was shut")
	}
	broken := *cfg
	broken.Firewall.NFT = "/bin/false"
	if err := shut(context.Background(), &broken); err == nil {
		t.Fatal("a port that was not shut was called shut")
	}
	if log := n.Audit(); !strings.Contains(log, `"actor":"gate-kr-01-fw"`) || !strings.Contains(log, `"action":"firewall.apply"`) {
		t.Error("what the firewall had in force is not in the audit log")
	}
}

package firewall

import (
	"context"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/firewall/firewalltest"
	"github.com/noainred/thedvc_kms/internal/keyclient"
)

func knock(from, to string) error {
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}, Timeout: 300 * time.Millisecond}
	c, err := d.Dial("tcp", to)
	if err == nil {
		c.Close()
	}
	return err
}

func answer(t *testing.T, addr string) string {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				// Echo, for the connection that is cut off later.
				buf := make([]byte, 16)
				for {
					n, err := c.Read(buf)
					if err != nil {
						c.Close()
						return
					}
					c.Write(buf[:n])
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func nftRun(t *testing.T, script string) {
	t.Helper()
	cmd := exec.Command(firewalltest.NFT(), "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("nft: %v: %s", err, out)
	}
}

func TestInTheKernel(t *testing.T) {
	if !firewalltest.Apart(t) {
		return
	}
	firewalltest.Loopback(t)
	ctx := context.Background()
	console, devices, other := answer(t, "127.0.0.1:9444"), answer(t, "127.0.0.1:9443"), answer(t, "127.0.0.1:8080")
	v6 := ""
	if ln, err := net.Listen("tcp", "[::1]:0"); err == nil {
		ln.Close()
		v6 = answer(t, "[::1]:9444")
	} else if firewalltest.Required() {
		t.Fatalf("the IPv6 half cannot be checked: %v", err)
	} else {
		t.Logf("this kernel has no IPv6; the IPv6 half is not checked: %v", err)
	}

	// The server has rules of its own that accept everything, before and
	// after this product's: they must not get anybody past it.
	nftRun(t, `table inet theirs {
		chain a { type filter hook input priority -300; policy accept; accept; }
		chain b { type filter hook input priority 100; policy accept; accept; }
	}`)

	n := &NFT{Path: firewalltest.NFT(), Ports: Ports{Console: 9444, Devices: 9443}}
	if err := n.Apply(ctx, Lists{}); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{console, devices, v6} {
		if addr == "" {
			continue
		}
		from := "127.0.0.1"
		if addr == v6 {
			from = "::1"
		}
		if knock(from, addr) == nil {
			t.Errorf("%s is open with nobody let in", addr)
		}
	}
	if err := knock("127.0.0.9", other); err != nil {
		t.Errorf("a port that is not this product's: %v", err)
	}

	if err := n.Apply(ctx, Lists{Console: ips("127.0.0.11", "127.0.0.12", "127.0.0.11"), Devices: ips("127.0.0.15")}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		from, to string
		in       bool
	}{
		{"127.0.0.11", console, true}, {"127.0.0.12", console, true}, {"127.0.0.13", console, false}, {"127.0.0.1", console, false},
		{"127.0.0.15", console, false}, {"127.0.0.15", devices, true}, {"127.0.0.11", devices, false}, {"::1", v6, false},
	} {
		if c.to == "" {
			continue
		}
		if err := knock(c.from, c.to); (err == nil) != c.in {
			t.Errorf("%s to %s: %v, want in=%v", c.from, c.to, err, c.in)
		}
	}
	if f, err := n.Check(ctx); f != Same || err != nil {
		t.Errorf("the rules as they were left: %q %v", f, err)
	}

	// Somebody who is taken off the list is cut off in the middle.
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.12")}, Timeout: time.Second}
	c, err := d.Dial("tcp", console)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echo := func() error {
		c.SetDeadline(time.Now().Add(400 * time.Millisecond))
		if _, err := c.Write([]byte("x")); err != nil {
			return err
		}
		_, err := c.Read(make([]byte, 1))
		return err
	}
	if err := echo(); err != nil {
		t.Fatalf("an open connection: %v", err)
	}
	if err := n.Apply(ctx, Lists{Console: append(ips("127.0.0.11"), netip.MustParseAddr("::1"))}); err != nil {
		t.Fatal(err)
	}
	if echo() == nil {
		t.Error("a connection went on after its address was taken off the list")
	}
	if v6 != "" {
		if err := knock("::1", v6); err != nil {
			t.Errorf("an IPv6 address on the list: %v", err)
		}
	}
	if err := knock("127.0.0.11", console); err != nil {
		t.Errorf("who stayed on the list: %v", err)
	}
}

func TestRulesChangedInTheKernel(t *testing.T) {
	if !firewalltest.Apart(t) {
		return
	}
	ctx := context.Background()
	n := &NFT{Path: firewalltest.NFT(), Ports: Ports{Console: 9444}}
	if f, err := n.Check(ctx); f != Missing || err != nil {
		t.Fatalf("before the first rules: %q %v", f, err)
	}
	many := Lists{}
	for i := 0; i < 300; i++ {
		many.Console = append(many.Console, netip.AddrFrom4([4]byte{10, 20, byte(i / 250), byte(1 + i%250)}))
	}
	for name, how := range map[string]struct {
		script string
		want   Finding
	}{
		"an address added":      {"add element inet dvc_gate door_console4 { 10.99.0.1 }", Changed},
		"an address taken off":  {"delete element inet dvc_gate door_console4 { 10.20.0.1 }", Changed},
		"a rule put in front":   {"insert rule inet dvc_gate input accept", Changed},
		"the drop taken out":    {"flush chain inet dvc_gate door_console", Changed},
		"another chain":         {"add chain inet dvc_gate extra", Changed},
		"another set":           {"add set inet dvc_gate extra { type ipv4_addr; }", Changed},
		"the policy":            {"add chain inet dvc_gate input { policy drop; }", Changed},
		"the same rules again":  {"flush chain inet dvc_gate door_console\nadd rule inet dvc_gate door_console drop", Changed},
		"the table taken away":  {"delete table inet dvc_gate", Missing},
		"everything taken away": {"flush ruleset", Missing},
		"a table of their own":  {"add table inet theirs", Same},
	} {
		if err := n.Apply(ctx, many); err != nil {
			t.Fatal(err)
		}
		if f, err := n.Check(ctx); f != Same || err != nil {
			t.Fatalf("untouched rules: %q %v", f, err)
		}
		nftRun(t, how.script)
		if f, err := n.Check(ctx); f != how.want || err != nil {
			t.Errorf("%s: found %q %v", name, f, err)
		}
	}
	if err := n.Apply(ctx, many); err != nil {
		t.Fatal(err)
	}
	// Another copy did not write these rules and does not vouch for them.
	if f, _ := (&NFT{Path: firewalltest.NFT(), Ports: n.Ports}).Check(ctx); f != Changed {
		t.Errorf("rules of an earlier run: %q", f)
	}
}

func TestPortsAreChecked(t *testing.T) {
	for _, p := range []Ports{{}, {9444, 9444}} {
		if err := (&NFT{Path: "/bin/true", Ports: p}).Apply(context.Background(), Lists{}); err == nil {
			t.Errorf("%+v was taken", p)
		}
	}
	n := &NFT{Path: "/nonexistent/nft", Ports: Ports{Console: 9444}}
	if err := n.Apply(context.Background(), Lists{}); err == nil {
		t.Error("rules went in without nft")
	}
}

// The kernel says when rules change, whoever changes them, and the table
// is back long before the next look.
func TestWatchTheKernel(t *testing.T) {
	if !firewalltest.Apart(t) {
		return
	}
	firewalltest.Loopback(t)
	console := answer(t, "127.0.0.1:9444")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	changes, err := Watch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	quiet := func() {
		t.Helper()
		select {
		case <-changes:
			t.Fatal("a change was told though nobody changed anything")
		case <-time.After(100 * time.Millisecond):
		}
	}
	quiet()
	nftRun(t, `table inet theirs { chain a { type filter hook input priority 100; }; }`)
	select {
	case <-changes:
	case <-time.After(2 * time.Second):
		t.Fatal("a change was not told")
	}
	for len(changes) > 0 {
		<-changes
	}
	// Looking changes nothing.
	n := &NFT{Path: firewalltest.NFT(), Ports: Ports{Console: 9444}}
	if _, err := n.Check(ctx); err != nil {
		t.Fatal(err)
	}
	quiet()

	k := &node{doors: keyclient.Doors{Console: []string{"127.0.0.11"}, Revision: "one"}}
	ready, done := make(chan bool, 1), make(chan error, 1)
	a := &Agent{Rules: n, Keys: k, Every: time.Hour, Watch: Watch, Logf: t.Logf, Ready: func(context.Context) error { ready <- true; return nil }}
	go func() { done <- a.Run(ctx) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); knock("127.0.0.11", console) != nil; {
		if time.Now().After(end) {
			t.Fatal("the list did not come into force")
		}
	}
	for _, spoil := range []string{"flush ruleset", "delete table inet dvc_gate", "insert rule inet dvc_gate input accept"} {
		time.Sleep(2 * Settle)
		if knock("127.0.0.13", console) == nil {
			t.Fatal("the port is open before anything was done to it")
		}
		nftRun(t, spoil)
		// A knock on a shut port takes its time to fail, so what counts is
		// when the last one that got through was made.
		from, last := time.Now(), time.Duration(0)
		for knock("127.0.0.13", console) == nil {
			if last = time.Since(from); last > 2*time.Second {
				t.Fatalf("after %q the port stays open", spoil)
			}
		}
		t.Logf("%q: a PC on no list got through for %s", spoil, last.Round(100*time.Microsecond))
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

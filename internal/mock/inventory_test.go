package mock

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net/netip"
	"regexp"
	"strings"
	"testing"
)

// The vault's own rule for device and account names (internal/kms).
var vaultName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func TestDefaultSpecIsWhatWasAskedFor(t *testing.T) {
	inv, err := Build(DefaultSpec())
	if err != nil {
		t.Fatal(err)
	}
	if len(inv.Corps) != 40 {
		t.Fatalf("corporations: %d, want 40", len(inv.Corps))
	}
	for _, corp := range inv.Corps {
		got := inv.ByClass(corp.Code)
		for class, want := range map[string]int{
			ClassVM: 200, ClassVHost: 20, ClassPhysical: 100,
			ClassStorage: 6, ClassSANSwitch: 8, ClassNetSwitch: 24, ClassFirewall: 4,
			ClassLoadBalance: 4, ClassBackup: 2, ClassVirtManager: 2, ClassNAS: 2,
		} {
			if got[class].Devices != want {
				t.Fatalf("%s: %d %s, want %d", corp.Code, got[class].Devices, class, want)
			}
		}
	}
	if n := len(inv.Devices); n != 40*372 {
		t.Fatalf("devices: %d, want %d", n, 40*372)
	}
	if n := inv.Accounts(); n != 40*526 {
		t.Fatalf("accounts: %d, want %d", n, 40*526)
	}
}

func TestEveryNameFitsTheVaultAndIsUnique(t *testing.T) {
	// The largest inventory a Spec allows for one corporation, and the
	// last corporation, so that every number is at its widest.
	spec := Spec{
		Corps: MaxCorps, VMs: 3, Hosts: 2, Physical: 2,
		Storage: 1, SANSwitches: 1, NetSwitches: 3, Firewalls: 1, LoadBalances: 1, Backups: 1, VirtManagers: 1, NAS: 1,
	}
	for _, s := range []Spec{spec, {
		Corps: 1, VMs: MaxVMs, Hosts: MaxHosts, Physical: MaxPhysical,
		Storage: MaxOther, SANSwitches: MaxOther, NetSwitches: MaxOther, Firewalls: MaxOther,
		LoadBalances: MaxOther, Backups: MaxOther, VirtManagers: MaxOther, NAS: MaxOther,
	}} {
		inv, err := Build(s)
		if err != nil {
			t.Fatal(err)
		}
		names, addrs := map[string]bool{}, map[string]bool{}
		hosts := map[string]bool{}
		for _, d := range inv.Devices {
			if d.Class == ClassVHost {
				hosts[d.Name] = true
			}
		}
		for _, d := range inv.Devices {
			if !vaultName.MatchString(d.Name) {
				t.Fatalf("device name %q does not fit the vault", d.Name)
			}
			if names[d.Name] {
				t.Fatalf("device name %q is used twice", d.Name)
			}
			names[d.Name] = true
			if !strings.HasPrefix(d.Name, d.Corp+"-") {
				t.Fatalf("device %q does not carry its corporation %q", d.Name, d.Corp)
			}
			a, err := netip.ParseAddr(d.Address)
			if err != nil || !a.IsPrivate() {
				t.Fatalf("device %q has address %q, which is not a private address", d.Name, d.Address)
			}
			if addrs[d.Address] {
				t.Fatalf("address %s is used twice", d.Address)
			}
			addrs[d.Address] = true
			corp, ok := inv.Corp(d.Corp)
			if !ok || !netip.MustParsePrefix(corp.Network).Contains(a) {
				t.Fatalf("device %q (%s) is outside its corporation's network", d.Name, d.Address)
			}
			if (d.Class == ClassVM) != (d.Host != "") {
				t.Fatalf("device %q: only a virtual server has a host", d.Name)
			}
			if d.Host != "" && (!hosts[d.Host] || !strings.HasPrefix(d.Host, d.Corp+"-")) {
				t.Fatalf("virtual server %q runs on %q, which is not a host of its corporation", d.Name, d.Host)
			}
			if len(d.Accounts) == 0 {
				t.Fatalf("device %q has no account", d.Name)
			}
			seen := map[string]bool{}
			for _, acct := range d.Accounts {
				if !vaultName.MatchString(acct.Name) || seen[acct.Name] {
					t.Fatalf("device %q: account %q", d.Name, acct.Name)
				}
				seen[acct.Name] = true
				if acct.Kind != KindPassword && acct.Kind != KindSSHKey {
					t.Fatalf("device %q: account %q has kind %q", d.Name, acct.Name, acct.Kind)
				}
			}
		}
	}
}

func TestBuildIsRepeatable(t *testing.T) {
	spec := Spec{Corps: 3, VMs: 11, Hosts: 2, Physical: 7, Storage: 2, SANSwitches: 2, NetSwitches: 3}
	a, err := Build(spec)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Build(spec)
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if !bytes.Equal(ja, jb) {
		t.Fatal("the same Spec gave two different inventories")
	}
}

func TestSpecCheck(t *testing.T) {
	ok := DefaultSpec()
	for name, change := range map[string]func(*Spec){
		"no corporation":       func(s *Spec) { s.Corps = 0 },
		"too many":             func(s *Spec) { s.Corps = MaxCorps + 1 },
		"negative":             func(s *Spec) { s.Physical = -1 },
		"VMs without a host":   func(s *Spec) { s.Hosts = 0 },
		"too many VMs":         func(s *Spec) { s.VMs = MaxVMs + 1 },
		"too much other stuff": func(s *Spec) { s.NAS = MaxOther + 1 },
	} {
		s := ok
		change(&s)
		if _, err := Build(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	none := Spec{Corps: 1}
	inv, err := Build(none)
	if err != nil || len(inv.Devices) != 0 {
		t.Fatalf("a corporation without devices: %v, %d devices", err, len(inv.Devices))
	}
}

func TestCSVHasOneLinePerAccount(t *testing.T) {
	inv, err := Build(Spec{Corps: 2, VMs: 6, Hosts: 2, Physical: 3, Storage: 1})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := inv.WriteCSV(&buf); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1+inv.Accounts() {
		t.Fatalf("%d lines, want a header and %d accounts", len(rows), inv.Accounts())
	}
	var sum bytes.Buffer
	inv.Summary(&sum)
	if !strings.Contains(sum.String(), "가상화 서버") || !strings.Contains(sum.String(), "합계") {
		t.Fatalf("summary:\n%s", sum.String())
	}
}

func TestGroup(t *testing.T) {
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 21040: "21,040", 1234567: "1,234,567"} {
		if got := group(n); got != want {
			t.Errorf("group(%d) = %q, want %q", n, got, want)
		}
	}
}

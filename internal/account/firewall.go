package account

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// The gate nodes' firewalls keep their doors shut to every address but
// those of accounts with business there. The key node says which these
// are; a small service on each gate node asks for them, over and over,
// and says each time what it has in force. What it says is a claim by
// that node, good for showing which node lags behind and no more.

// Limits on what the nodes' firewalls say. Assumed values.
const (
	FirewallQuiet    = 30 * time.Second // a node not heard from for longer counts as lost
	FirewallMailWait = time.Hour        // between two mails about rules changed by hand on one node
)

// What a node found when its rules were not as it had left them.
const (
	RulesChanged = "changed" // somebody else changed them
	RulesMissing = "missing" // they were gone
)

// Doors lists the addresses each closed door is open to.
type Doors struct {
	Console []string // of accounts with a role for the management console, or the approval right
	Devices []string // of accounts with the role of a device user
}

// DoorDevices is the way to the devices. Nobody logs in there yet: this
// version keeps its list of addresses and no more.
const DoorDevices = "devices"

// opens names the closed doors an account has business at.
func (a *account) opens() []string {
	out := []string{}
	if hasRole(RoleUser)(a) {
		out = append(out, DoorDevices)
	}
	if consoleRole(a) {
		out = append(out, DoorConsole)
	}
	return out
}

// Revision names a list: the same addresses have the same revision.
func (l Doors) Revision() string {
	raw, err := json.Marshal(l)
	if err != nil {
		panic(err) // two lists of strings
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// Doors returns the addresses the firewalls are to let in: those of the
// accounts that have been activated and are not locked. They say nothing
// about whose they are.
func (d *Directory) Doors() (Doors, error) {
	console, devices := map[netip.Addr]bool{}, map[netip.Addr]bool{}
	err := d.store.View(func(tx *storage.Tx) error {
		return each(tx, storage.BucketAccounts, "", func(_ string, a *account) error {
			ip, err := netip.ParseAddr(a.IP)
			if err != nil || !a.usable() {
				return nil
			}
			for _, door := range a.opens() {
				switch door {
				case DoorConsole:
					console[ip] = true
				case DoorDevices:
					devices[ip] = true
				}
			}
			return nil
		})
	})
	sorted := func(set map[netip.Addr]bool) []string {
		all := make([]netip.Addr, 0, len(set))
		for ip := range set {
			all = append(all, ip)
		}
		sort.Slice(all, func(i, j int) bool { return all[i].Less(all[j]) })
		out := make([]string, 0, len(all))
		for _, ip := range all {
			out = append(out, ip.String())
		}
		return out
	}
	return Doors{Console: sorted(console), Devices: sorted(devices)}, err
}

// FirewallNode is what is known of one node's firewall.
type FirewallNode struct {
	Name     string
	Seen     time.Time // when it asked last; zero if it has not since the key node started
	Applied  time.Time // when it first said it has this list in force
	Has      Doors     // what it has in force, as far as is known
	Lost     bool      // it has not been heard from for FirewallQuiet
	Current  bool      // it has the list of now, and is not lost
	Restored time.Time // when it last put back rules somebody else had changed
}

// fwNode is a node's state between two requests. It is kept in memory: a
// node asks every few seconds, so after a restart it is soon known again.
type fwNode struct {
	FirewallNode
	revision string // what the node said it has in force
	given    Doors  // what it was last given
	mailed   time.Time
}

// FirewallSync answers a node's firewall with the addresses to let in.
// applied is the revision of the list it has in force, or "" when it lets
// nobody in; restored says that it found its rules other than it had left
// them and has put them back.
func (d *Directory) FirewallSync(a kms.Actor, applied, restored string) (Doors, error) {
	if raw, err := hex.DecodeString(applied); err != nil || (len(raw) != 0 && len(raw) != sha256.Size) || applied != strings.ToLower(applied) {
		return Doors{}, invalid("the applied revision is not one")
	}
	if restored != "" && restored != RulesChanged && restored != RulesMissing {
		return Doors{}, invalid("%q is not something a firewall finds", restored)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now().UTC()
	list, err := d.Doors()
	if err != nil {
		return Doors{}, err
	}
	n := d.nodes[a.Name]
	if n == nil {
		n = &fwNode{FirewallNode: FirewallNode{Name: a.Name}}
	}
	if restored != "" {
		mail := now.Sub(n.mailed) >= FirewallMailWait
		err := d.change(a, func(tx *storage.Tx) (outcome, error) {
			out := outcome{action: "firewall.restore", target: a.Name, detail: map[string]string{"found": restored}}
			if mail {
				if err := tellSecurity(tx, Mail{Kind: MailFirewall, Account: a.Name, Result: restored, At: now}, &out, ""); err != nil {
					return out, err
				}
			}
			return out, nil
		})
		if err != nil {
			return Doors{}, err
		}
		n.Restored = now
		if mail {
			n.mailed = now
		}
	}
	if applied != n.revision {
		err := d.change(a, func(*storage.Tx) (outcome, error) {
			detail := map[string]string{"revision": "none", "console": "0", "devices": "0"}
			has := Doors{}
			switch applied {
			case "":
			case list.Revision():
				has = list
			case n.given.Revision():
				has = n.given
			default:
				detail["console"], detail["devices"] = "unknown", "unknown"
			}
			if applied != "" {
				detail["revision"] = applied[:16]
			}
			if detail["console"] != "unknown" {
				detail["console"], detail["devices"] = strconv.Itoa(len(has.Console)), strconv.Itoa(len(has.Devices))
			}
			n.Has = has
			return outcome{action: "firewall.apply", target: a.Name, detail: detail}, nil
		})
		if err != nil {
			return Doors{}, err
		}
		n.revision, n.Applied = applied, now
	}
	n.Seen, n.given = now, list
	d.nodes[a.Name] = n
	return list, nil
}

// FirewallNodes returns what is known of the named nodes' firewalls.
func (d *Directory) FirewallNodes(names []string) ([]FirewallNode, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	list, err := d.Doors()
	if err != nil {
		return nil, err
	}
	want, now := list.Revision(), d.now().UTC()
	out := make([]FirewallNode, 0, len(names))
	for _, name := range names {
		n := FirewallNode{Name: name, Lost: true}
		if have := d.nodes[name]; have != nil {
			n = have.FirewallNode
			n.Lost = now.Sub(n.Seen) >= FirewallQuiet
			n.Current = have.revision == want && !n.Lost
		}
		out = append(out, n)
	}
	return out, nil
}

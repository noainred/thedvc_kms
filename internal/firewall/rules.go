// Package firewall keeps a gate node's closed doors shut to every
// address but those the key node names. It writes one nftables table of
// its own and touches no other.
//
// The table only ever refuses. A packet it lets pass still goes through
// the server's other rules, so it cannot open what they close, and
// nothing they accept gets past it: in nftables a packet that one table
// drops is gone, whatever another says.
//
// Not reviewed by an independent party yet.
package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// Table is the name of the table, in the family inet.
const Table = "dvc_gate"

// Lists are the addresses let in, by door.
type Lists struct {
	Console []netip.Addr
	Devices []netip.Addr
}

// Ports are the doors to keep. A port of zero is a door this node does
// not have.
type Ports struct {
	Console uint16
	Devices uint16
}

func (p Ports) check() error {
	if p.Console == 0 && p.Devices == 0 {
		return errors.New("firewall: no port to keep")
	}
	if p.Console == p.Devices {
		return fmt.Errorf("firewall: port %d is given for two doors", p.Console)
	}
	return nil
}

// part is one part of the table, as nft writes it in JSON: one key that
// says what it is, and what it holds.
type part map[string]map[string]any

// parts is the whole table. It is what is loaded and, later, what the
// kernel's table is compared with: there is one description of the
// rules, and not one to write and another to check.
//
// Connections already open are not let through apart from the others, so
// an address that is taken off is cut off at once.
func parts(p Ports, l Lists) []part {
	of := func(kind, name string, more map[string]any) part {
		obj := map[string]any{"family": "inet", "table": Table, "name": name}
		for k, v := range more {
			obj[k] = v
		}
		return part{kind: obj}
	}
	rule := func(chain string, expr ...any) part {
		return part{"rule": {"family": "inet", "table": Table, "chain": chain, "expr": expr}}
	}
	is := func(protocol, field string, right any) any {
		return map[string]any{"match": map[string]any{"op": "==", "right": right,
			"left": map[string]any{"payload": map[string]any{"protocol": protocol, "field": field}}}}
	}
	do := func(verb string, how any) any { return map[string]any{verb: how} }

	out := []part{{"table": {"family": "inet", "name": Table}}}
	// The names carry a prefix: "devices" on its own is a word of nft's.
	var doors, enter []part
	for _, d := range []struct {
		name string
		port uint16
		ips  []netip.Addr
	}{{"door_console", p.Console, l.Console}, {"door_devices", p.Devices, l.Devices}} {
		if d.port == 0 {
			continue
		}
		v4, v6 := []string{}, []string{}
		for _, ip := range tidy(d.ips) {
			if ip.Is4() {
				v4 = append(v4, ip.String())
			} else {
				v6 = append(v6, ip.String())
			}
		}
		set := func(suffix, kind string, ips []string) part {
			s := of("set", d.name+suffix, map[string]any{"type": kind})
			if len(ips) > 0 {
				s["set"]["elem"] = ips
			}
			return s
		}
		out = append(out, set("4", "ipv4_addr", v4), set("6", "ipv6_addr", v6))
		doors = append(doors, of("chain", d.name, nil),
			rule(d.name, is("ip", "saddr", "@"+d.name+"4"), do("return", nil)),
			rule(d.name, is("ip6", "saddr", "@"+d.name+"6"), do("return", nil)),
			// Who knocked goes to the kernel log, at a pace that cannot fill it.
			rule(d.name, do("limit", map[string]any{"rate": 30, "burst": 30, "per": "minute"}),
				do("log", map[string]any{"prefix": fmt.Sprintf("dvc-gate refused %d: ", d.port)})),
			rule(d.name, do("drop", nil)))
		enter = append(enter, rule("input", is("tcp", "dport", d.port), do("jump", map[string]any{"target": d.name})))
	}
	out = append(out, doors...)
	out = append(out, of("chain", "input", map[string]any{"type": "filter", "hook": "input", "prio": -5, "policy": "accept"}))
	return append(out, enter...)
}

// document writes parts the way nft writes and reads them.
func document[T any](parts []T) []byte {
	raw, err := json.Marshal(map[string]any{"nftables": parts})
	if err != nil {
		panic(err) // made of maps, strings and numbers
	}
	return raw
}

// load is what nft is given to put the parts in place of whatever the
// table held, in one transaction: the kernel goes from the old rules to
// the new ones with nothing between.
func load(parts []part) []byte {
	table := parts[0]
	// The first line makes the table if there is none, so that the second
	// has one to delete.
	cmds := []map[string]part{{"add": table}, {"delete": table}}
	for _, p := range parts {
		cmds = append(cmds, map[string]part{"add": p})
	}
	return document(cmds)
}

// tidy sorts the addresses, writes an IPv4 address in an IPv6 one as
// what it is, and leaves out what is there twice.
func tidy(in []netip.Addr) []netip.Addr {
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, ip := range in {
		ip = ip.Unmap()
		if ip.IsValid() && ip.Zone() == "" && !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

// Finding is what Check found.
type Finding string

const (
	Same    Finding = ""        // the rules are as they were left
	Changed Finding = "changed" // somebody else changed them
	Missing Finding = "missing" // they are gone
)

// NFT keeps the table with the nft program. It needs CAP_NET_ADMIN.
type NFT struct {
	Path  string // of nft
	Ports Ports

	want string // what the table has to say
	left table  // the table as it was found after the last Apply
}

// table is what a listing says of the table.
type table struct {
	says    string // everything but the numbers
	numbers string // what the kernel numbered its parts
}

// Apply puts the lists in force, in place of whatever the table held.
func (n *NFT) Apply(ctx context.Context, l Lists) error {
	if err := n.Ports.check(); err != nil {
		return err
	}
	n.want, n.left = "", table{}
	all := parts(n.Ports, l)
	want, _, err := canonical(document(all))
	if err != nil {
		return err
	}
	if _, err := n.run(ctx, load(all), "-j", "-f", "-"); err != nil {
		return err
	}
	n.want = want.says
	// The numbers tell a rule that was taken out and put back from one
	// that stayed. They count only if the table still says what was
	// loaded: somebody may have changed it in the moment between, and
	// that is not to be taken for this product's own.
	is, found, err := n.read(ctx)
	if err != nil {
		return err
	}
	if found && is.says == n.want {
		n.left = is
	}
	return nil
}

// Check compares the table with what the last Apply loaded.
func (n *NFT) Check(ctx context.Context) (Finding, error) {
	is, found, err := n.read(ctx)
	switch {
	case err != nil:
		return Same, err
	case !found:
		return Missing, nil
	case n.want == "" || is.says != n.want || is != n.left:
		return Changed, nil
	}
	return Same, nil
}

// read returns the table as the kernel has it.
func (n *NFT) read(ctx context.Context) (table, bool, error) {
	// Listing a table that is not there is an error like any other, told
	// apart only by its wording. The list of tables says it plainly.
	raw, err := n.run(ctx, nil, "-j", "list", "tables", "inet")
	if err != nil {
		return table{}, false, err
	}
	var tables struct {
		NFTables []struct {
			Table *struct {
				Name string `json:"name"`
			} `json:"table"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &tables); err != nil {
		return table{}, false, fmt.Errorf("firewall: the list of tables could not be read: %w", err)
	}
	found := false
	for _, t := range tables.NFTables {
		found = found || t.Table != nil && t.Table.Name == Table
	}
	if !found {
		return table{}, false, nil
	}
	if raw, err = n.run(ctx, nil, "-j", "list", "table", "inet", Table); err != nil {
		return table{}, false, err
	}
	return canonical(raw)
}

// canonical puts a listing of the table in a form in which the same
// rules read the same, whichever way they were written down. What does
// not change what they mean is left out: the version of nft, the order
// in which things that have a name come, and the order of the addresses
// in a set. The rules of a chain stay in their order.
func canonical(raw []byte) (t table, found bool, err error) {
	bad := func(err error) (table, bool, error) {
		return table{}, false, fmt.Errorf("firewall: the listing could not be read: %w", err)
	}
	var doc struct {
		NFTables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return bad(err)
	}
	var named, numbers []string
	rules := map[string][]string{} // by chain
	for _, item := range doc.NFTables {
		for kind, body := range item {
			if kind == "metainfo" {
				continue
			}
			obj := map[string]any{}
			dec := json.NewDecoder(bytes.NewReader(body))
			dec.UseNumber()
			if err := dec.Decode(&obj); err != nil {
				return bad(err)
			}
			found = found || kind == "table"
			if h, ok := obj["handle"]; ok {
				numbers = append(numbers, fmt.Sprintf("%s %v %v %v", kind, obj["chain"], obj["name"], h))
				delete(obj, "handle")
			}
			if list, ok := obj["elem"].([]any); ok {
				obj["elem"] = addresses(list)
			}
			if chain, ok := obj["chain"].(string); ok && kind == "rule" {
				rules[chain] = append(rules[chain], line(obj))
				continue
			}
			named = append(named, kind+" "+line(obj))
		}
	}
	for chain, list := range rules {
		named = append(named, "rules of "+chain+" "+strings.Join(list, ";"))
	}
	sort.Strings(named)
	return table{says: strings.Join(named, "\n"), numbers: strings.Join(numbers, "\n")}, found, nil
}

// addresses sorts the elements of a set. An address is written one way,
// and anything that is not an address is kept as it is.
func addresses(list []any) []string {
	out := make([]string, 0, len(list))
	for _, v := range list {
		if s, ok := v.(string); ok {
			if ip, err := netip.ParseAddr(s); err == nil {
				out = append(out, ip.String())
				continue
			}
		}
		out = append(out, line(v))
	}
	sort.Strings(out)
	return out
}

// line writes a decoded value as JSON, the keys of its objects sorted.
func line(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err) // it was decoded from JSON
	}
	return string(raw)
}

const nftTimeout = 10 * time.Second

func (n *NFT) run(ctx context.Context, input []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, nftTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, n.Path, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		text := strings.TrimSpace(stderr.String())
		if len(text) > 300 {
			text = text[:300] + " …"
		}
		return nil, fmt.Errorf("firewall: nft: %w: %s", err, text)
	}
	return stdout.Bytes(), nil
}

package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/keyclient"
)

// fake stands in for the kernel's.
type fake struct {
	has    string
	left   string
	fail   func(Lists) error
	broken error
	deaf   bool // what is loaded does not arrive
	writes int
}

func show(l Lists) string { return fmt.Sprint(l.Console, l.Devices) }

func (r *fake) Apply(_ context.Context, l Lists) error {
	r.writes++
	if r.fail != nil {
		if err := r.fail(l); err != nil {
			return err
		}
	}
	r.has, r.left = show(l), show(l)
	if r.deaf {
		r.has = "everybody"
	}
	return nil
}

func (r *fake) Check(context.Context) (Finding, error) {
	switch {
	case r.broken != nil:
		return Same, r.broken
	case r.has == "":
		return Missing, nil
	case r.has != r.left:
		return Changed, nil
	}
	return Same, nil
}

// node stands in for the key node.
type node struct {
	doors keyclient.Doors
	err   error
	heard []string // what it was told, "applied/restored"
}

func (n *node) FirewallSync(_ context.Context, applied, restored string) (keyclient.Doors, error) {
	n.heard = append(n.heard, applied+"/"+restored)
	return n.doors, n.err
}

type agentRig struct {
	*Agent
	t     *fake
	n     *node
	clock time.Time
	log   strings.Builder
}

var shutText = show(Lists{})

func newAgent(t *testing.T) *agentRig {
	r := &agentRig{t: &fake{}, n: &node{doors: keyclient.Doors{Console: []string{"10.20.1.11"}, Devices: []string{"10.20.1.15"}, Revision: "one"}},
		clock: time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC)}
	r.Agent = &Agent{Rules: r.t, Keys: r.n, Every: Every, KeepFor: KeepFor, Now: func() time.Time { return r.clock },
		Logf: func(f string, a ...any) { fmt.Fprintf(&r.log, f+"\n", a...) }}
	if err := r.shut(context.Background()); err != nil {
		t.Fatal(err)
	}
	r.Agent.heard = r.clock
	return r
}

func (r *agentRig) go1(t *testing.T) bool {
	t.Helper()
	again, err := r.round(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return again
}

func ips(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, x := range s {
		out = append(out, netip.MustParseAddr(x))
	}
	return out
}

func TestANewListIsPutInForceAndTold(t *testing.T) {
	r := newAgent(t)
	one := show(Lists{ips("10.20.1.11"), ips("10.20.1.15")})
	if !r.go1(t) || r.t.has != one {
		t.Fatalf("the first list: %s", r.t.has)
	}
	if r.go1(t) {
		t.Fatal("the same list is news a second time")
	}
	if got := strings.Join(r.n.heard, " "); got != "/ one/" {
		t.Fatalf("the key node was told %q", got)
	}
	writes := r.t.writes
	r.go1(t)
	if r.t.writes != writes {
		t.Error("the rules were written with nothing new")
	}
	r.n.doors = keyclient.Doors{Revision: "two"}
	r.go1(t)
	if r.t.has != shutText {
		t.Errorf("the empty list: %s", r.t.has)
	}
}

func TestWithoutTheKeyNodeTheDoorsShut(t *testing.T) {
	r := newAgent(t)
	r.go1(t)
	open := r.t.has
	r.n.err = errors.New("no answer")
	r.clock = r.clock.Add(KeepFor - time.Second)
	r.go1(t)
	if r.t.has != open {
		t.Fatal("the list was dropped at the first missed answer")
	}
	r.clock = r.clock.Add(time.Second)
	r.go1(t)
	if r.t.has != shutText {
		t.Fatalf("the list outlived the key node: %s", r.t.has)
	}
	writes := r.t.writes
	r.go1(t)
	if r.t.writes != writes || strings.Count(r.log.String(), "letting nobody in") != 1 {
		t.Error("shut doors are shut over and over")
	}
	r.n.err = nil
	r.go1(t)
	if r.t.has != open {
		t.Fatal("the list did not come back with the key node")
	}
	if n := len(r.n.heard); r.n.heard[n-1] != "/" {
		t.Errorf("the key node was told %q of shut doors", r.n.heard[n-1])
	}
}

func TestRulesArePutBackAndTold(t *testing.T) {
	for found, spoil := range map[Finding]string{Changed: "everybody", Missing: ""} {
		r := newAgent(t)
		r.go1(t)
		r.go1(t)
		open := r.t.has
		// The key node is away when it happens: it hears of it later.
		r.t.has, r.n.err = spoil, errors.New("no answer")
		r.go1(t)
		if r.t.has != open {
			t.Fatalf("%s rules were left: %q", found, r.t.has)
		}
		r.n.err = nil
		r.go1(t)
		r.go1(t)
		n := len(r.n.heard)
		if r.n.heard[n-2] != "one/"+string(found) || r.n.heard[n-1] != "one/" {
			t.Errorf("the key node was told %q", r.n.heard)
		}
	}
	// Rules that cannot be read are written again.
	r := newAgent(t)
	r.go1(t)
	r.t.broken = errors.New("no such program")
	writes := r.t.writes
	r.go1(t)
	if r.t.writes != writes+1 {
		t.Error("rules that could not be read were left alone")
	}
}

func TestAListThatIsNotOneChangesNothing(t *testing.T) {
	bad := map[string]keyclient.Doors{
		"a network":     {Console: []string{"10.20.1.0/24"}, Revision: "x"},
		"everybody":     {Console: []string{"0.0.0.0"}, Revision: "x"},
		"nft":           {Devices: []string{"10.20.1.1 } ; flush ruleset ; {"}, Revision: "x"},
		"a zone":        {Console: []string{"fe80::1%eth0"}, Revision: "x"},
		"many people":   {Console: []string{"224.0.0.1"}, Revision: "x"},
		"no revision":   {Console: []string{"10.20.1.12"}},
		"a name":        {Console: []string{"localhost"}, Revision: "x"},
		"far too long":  {Console: make([]string, maxAddrs+1), Revision: "x"},
		"half good":     {Console: []string{"10.20.1.12", "?"}, Revision: "x"},
		"empty address": {Console: []string{""}, Revision: "x"},
	}
	for name, d := range bad {
		r := newAgent(t)
		r.go1(t)
		open := r.t.has
		r.n.doors = d
		r.go1(t)
		if r.t.has != open {
			t.Errorf("%s: %s", name, r.t.has)
		}
		// It does not count as an answer either.
		r.clock = r.clock.Add(KeepFor)
		r.go1(t)
		if r.t.has != shutText {
			t.Errorf("%s keeps an old list alive", name)
		}
	}
}

func TestRulesThatCannotBeWritten(t *testing.T) {
	refuse := errors.New("refused")
	// Doors that cannot be shut at the start: nothing is served.
	a := &Agent{Rules: &fake{fail: func(Lists) error { return refuse }}, Keys: &node{}, Logf: t.Logf, Ready: func() { t.Error("ready with open doors") }}
	if err := a.Run(context.Background()); !errors.Is(err, refuse) {
		t.Fatalf("the start: %v", err)
	}
	// Rules that read otherwise than they were loaded: neither.
	a.Rules = &fake{deaf: true}
	if err := a.Run(context.Background()); !errors.Is(err, errStart) {
		t.Fatalf("rules that are not what was loaded: %v", err)
	}
	// A list that cannot be written: nobody is let in, and it is tried again.
	r := newAgent(t)
	r.go1(t)
	r.n.doors = keyclient.Doors{Console: []string{"10.20.1.12"}, Revision: "two"}
	r.t.fail = func(l Lists) error {
		if len(l.Console) > 0 {
			return refuse
		}
		return nil
	}
	r.go1(t)
	if r.t.has != shutText || r.revision != "" {
		t.Fatalf("after a list that could not be written: %s", r.t.has)
	}
	r.t.fail = nil
	r.go1(t)
	if r.t.has != show(Lists{ips("10.20.1.12"), nil}) {
		t.Fatalf("the list was not tried again: %s", r.t.has)
	}
	// Not even shutting works: the agent gives up, loudly.
	r.t.fail = func(Lists) error { return refuse }
	r.t.has = ""
	if _, err := r.round(context.Background()); !errors.Is(err, refuse) {
		t.Fatalf("rules that cannot be put back: %v", err)
	}
}

// Run says it is ready with the doors shut and not before, and leaves
// them shut.
func TestRun(t *testing.T) {
	tb := &fake{}
	n := &node{doors: keyclient.Doors{Console: []string{"10.20.1.11"}, Revision: "one"}}
	ctx, cancel := context.WithCancel(context.Background())
	ready, rounds := false, 0
	a := &Agent{Rules: tb, Keys: n, Every: time.Millisecond, Logf: t.Logf,
		Ready: func() {
			ready = true
			if tb.has != shutText || len(n.heard) != 0 {
				t.Errorf("ready with %s", tb.has)
			}
		},
		Alive: func() {
			if rounds++; rounds == 5 {
				if tb.has == shutText {
					t.Error("nobody is let in while it runs")
				}
				cancel()
			}
		}}
	if err := a.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if !ready || tb.has != shutText {
		t.Fatalf("after the end: ready %v, %s", ready, tb.has)
	}
}

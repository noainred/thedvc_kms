package firewall

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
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

// round is one time round of Run, one thing after the other.
func (r *agentRig) round(ctx context.Context) (bool, error) {
	if _, err := r.look(ctx); err != nil {
		return false, err
	}
	applied, restored := r.tell()
	doors, err := r.Keys.FirewallSync(ctx, applied, restored)
	return r.hear(ctx, doors, err)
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
	a := &Agent{Rules: &fake{fail: func(Lists) error { return refuse }}, Keys: &node{}, Logf: t.Logf, Ready: func(context.Context) error { t.Error("ready with open doors"); return nil }}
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
		Ready: func(context.Context) error {
			ready = true
			if tb.has != shutText || len(n.heard) != 0 {
				t.Errorf("ready with %s", tb.has)
			}
			return nil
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

// kernel is a table that is changed while Run looks after it.
type kernel struct {
	mu sync.Mutex
	fake
}

func (k *kernel) Apply(ctx context.Context, l Lists) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.fake.Apply(ctx, l)
}

func (k *kernel) Check(ctx context.Context) (Finding, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.fake.Check(ctx)
}

func (k *kernel) says(set ...string) string {
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(set) > 0 {
		k.has = set[0]
	}
	return k.has
}

// slow is a key node that answers when it is told to.
type slow struct {
	asked   chan string
	answers chan keyclient.Doors
}

func (s *slow) FirewallSync(ctx context.Context, applied, restored string) (keyclient.Doors, error) {
	select {
	case s.asked <- applied + "/" + restored:
	case <-ctx.Done():
		return keyclient.Doors{}, ctx.Err()
	}
	select {
	case d := <-s.answers:
		return d, nil
	case <-ctx.Done():
		return keyclient.Doors{}, ctx.Err()
	}
}

// Rules that somebody takes away are back as soon as the kernel says so,
// not at the next look, and a key node that takes its time is no reason
// to wait. What happened is told afterwards.
func TestChangedRulesAreSeenAtOnce(t *testing.T) {
	k, n := &kernel{}, &slow{asked: make(chan string), answers: make(chan keyclient.Doors)}
	events := make(chan struct{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	a := &Agent{Rules: k, Keys: n, Every: time.Hour, Settle: 20 * time.Millisecond, Logf: t.Logf, Console: 9444,
		Watch: func(context.Context) (<-chan struct{}, error) { return events, nil }}
	go func() { done <- a.Run(ctx) }()
	doors := keyclient.Doors{Console: []string{"10.20.1.11"}, Revision: "one"}
	hear := func(want string) {
		t.Helper()
		select {
		case got := <-n.asked:
			if got != want {
				t.Fatalf("the key node was told %q, not %q", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("the key node was not asked; %q was to come", want)
		}
	}
	until := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%s did not come to be", what)
			}
		}
	}
	hear("/")
	n.answers <- doors
	hear("one/") // this answer keeps the agent waiting
	open := show(Lists{ips("10.20.1.11"), nil})
	if k.says() != open {
		t.Fatalf("in force: %s", k.says())
	}
	k.says("")
	events <- struct{}{}
	until("the rules being back", func() bool { return k.says() == open })
	// Again, and changes without end: not more looks than there is time for.
	writes := k.writes
	for end := time.Now().Add(200 * time.Millisecond); time.Now().Before(end); {
		k.says("everybody")
		select {
		case events <- struct{}{}:
		default:
		}
		time.Sleep(100 * time.Microsecond)
	}
	until("the rules being back again", func() bool { return k.says() == open })
	k.mu.Lock()
	if n := k.writes - writes; n > 15 {
		t.Errorf("the rules were written %d times in a fifth of a second", n)
	}
	k.mu.Unlock()
	n.answers <- doors
	// The next question is an hour away, so tell it that something changed.
	k.says("")
	events <- struct{}{}
	hear("one/" + string(Missing))
	n.answers <- doors
	cancel()
	if err := <-done; err != nil || k.says() != shutText {
		t.Fatalf("the end: %v, %s", err, k.says())
	}
}

// A kernel that does not tell of changes is looked at every few seconds,
// and the service runs.
func TestWithoutAWatch(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	k := &kernel{}
	rounds := 0
	a := &Agent{Rules: k, Keys: &node{doors: keyclient.Doors{Console: []string{"10.20.1.11"}, Revision: "one"}}, Every: time.Millisecond, Logf: t.Logf,
		Watch: func(context.Context) (<-chan struct{}, error) { return nil, errors.New("not allowed") }}
	a.Alive = func() {
		switch rounds++; {
		case rounds == 5:
			k.says("everybody")
		case rounds == 20:
			if k.says() == "everybody" {
				t.Error("changed rules were not seen")
			}
			cancel()
		}
	}
	if err := a.Run(ctx); err != nil {
		t.Fatal(err)
	}
	// What cannot be made ready is no start.
	refuse := errors.New("no socket")
	a.Ready, a.Alive = func(context.Context) error { return refuse }, nil
	if err := a.Run(context.Background()); !errors.Is(err, refuse) || k.says() != shutText {
		t.Fatalf("a start that failed: %v, %s", err, k.says())
	}
}

// The console is told about the port that is kept and the addresses on
// the list, and about nothing else.
func TestTheConsoleAsks(t *testing.T) {
	r := newAgent(t)
	r.Console = 9444
	socket := filepath.Join(t.TempDir(), "door.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: r.Handler()}
	go srv.Serve(ln)
	ctx := context.Background()
	at := DoorAt(socket, 9444)
	jung, device := netip.MustParseAddr("10.20.1.11"), netip.MustParseAddr("10.20.1.15")
	if err := at.Kept(ctx); err != nil {
		t.Fatalf("the port that is kept: %v", err)
	}
	if err := at.Admit(ctx, jung); !errors.Is(err, ErrNotAdmitted) {
		t.Fatalf("before there is a list: %v", err)
	}
	r.go1(t)
	for _, a := range []netip.Addr{jung, netip.MustParseAddr("::ffff:10.20.1.11")} {
		if err := at.Admit(ctx, a); err != nil {
			t.Fatalf("%s: %v", a, err)
		}
	}
	for _, a := range []netip.Addr{device, netip.MustParseAddr("10.20.1.12"), netip.MustParseAddr("127.0.0.1"), {}} {
		if err := at.Admit(ctx, a); !errors.Is(err, ErrNotAdmitted) {
			t.Errorf("%s: %v", a, err)
		}
	}
	// Another port is nobody's.
	other := DoorAt(socket, 9445)
	if err := other.Kept(ctx); !errors.Is(err, ErrNotKept) {
		t.Errorf("a port that is not kept: %v", err)
	}
	if err := other.Admit(ctx, jung); !errors.Is(err, ErrNotKept) {
		t.Errorf("an address on the list at a port that is not kept: %v", err)
	}
	if kept, in := r.Admits(0, jung); kept || in {
		t.Error("no port at all is kept")
	}
	// Out again with the list.
	r.n.err = errors.New("no answer")
	r.clock = r.clock.Add(KeepFor)
	r.go1(t)
	if err := at.Admit(ctx, jung); !errors.Is(err, ErrNotAdmitted) {
		t.Errorf("after the list ran out: %v", err)
	}
	for _, q := range []string{"", "?port=x", "?port=70000", "?port=9444&from=everybody"} {
		w := httptest.NewRecorder()
		r.Handler().ServeHTTP(w, httptest.NewRequest("GET", doorPath+q, nil))
		if w.Code != http.StatusBadRequest {
			t.Errorf("%q: %d", q, w.Code)
		}
	}
	// A service that is gone lets nobody in.
	srv.Close()
	if at.Kept(ctx) == nil || at.Admit(ctx, jung) == nil {
		t.Error("no answer was taken for a yes")
	}
}

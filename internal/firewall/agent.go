package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/noainred/thedvc_kms/internal/keyclient"
)

// How often the key node is asked, and how long its last answer holds
// when it no longer answers. Assumed values. Nobody can use the pages
// while the key node is away: it is what checks every session.
//
// The rules are looked at as often, and besides at once when the kernel
// says that somebody changed some; then not more often than every Settle,
// so that a server whose other rules change all the time does not keep
// this one busy.
const (
	Every   = 5 * time.Second
	KeepFor = 10 * time.Minute
	Settle  = 200 * time.Millisecond
)

var errStart = errors.New("firewall: the rules could not be made sure of")

// Rules is the table an Agent keeps.
type Rules interface {
	Apply(ctx context.Context, l Lists) error
	Check(ctx context.Context) (Finding, error)
}

// Keys is the key node.
type Keys interface {
	FirewallSync(ctx context.Context, applied, restored string) (keyclient.Doors, error)
}

// Agent keeps the rules in step with the key node.
type Agent struct {
	Rules   Rules
	Keys    Keys
	Every   time.Duration // zero means Every
	KeepFor time.Duration // zero means KeepFor
	Settle  time.Duration // zero means Settle
	// Console is the port of the console that the rules keep. What is
	// served there is told who may come in, see Admits.
	Console uint16
	// Watch, if there is one, says when the server's rules change. It is
	// called once, and what it returns is good until ctx is done.
	Watch func(ctx context.Context) (<-chan struct{}, error)
	// Ready is called once the doors are shut, before anyone is let in.
	// What serves the pages may start then. If it fails, so does the start.
	Ready func(ctx context.Context) error
	// Alive is called every time round.
	Alive func()
	Logf  func(format string, args ...any)
	Now   func() time.Time

	lists    Lists  // in force
	revision string // of the lists in force; "" when nobody is let in
	sound    bool   // the rules were as they should be when last looked at
	restored Finding
	telling  Finding   // what the key node is being told of restored
	heard    time.Time // when the key node answered last
	away     bool      // it did not answer the last time

	// admitted is lists.Console for those who ask from outside Run.
	admitted atomic.Pointer[map[netip.Addr]bool]
}

// Run shuts the doors, and then keeps them open to the addresses the key
// node names until ctx is done. It leaves them shut when it returns, and
// returns an error if it cannot make sure of the rules: whoever started
// it must then stop the pages.
func (a *Agent) Run(ctx context.Context) error {
	if a.Every <= 0 {
		a.Every = Every
	}
	if a.KeepFor <= 0 {
		a.KeepFor = KeepFor
	}
	if a.Settle <= 0 {
		a.Settle = Settle
	}
	if a.Now == nil {
		a.Now = time.Now
	}
	ctx, done := context.WithCancel(ctx)
	defer done()
	// The watch comes before the rules: nothing that happens to them from
	// here on is missed.
	var changes <-chan struct{}
	if a.Watch != nil {
		var err error
		if changes, err = a.Watch(ctx); err != nil {
			a.Logf("firewall: the kernel does not tell of changed rules, looking every %s only: %v", a.Every, err)
		}
	}
	if err := a.shut(ctx); err != nil {
		return fmt.Errorf("the doors could not be shut at the start: %w", err)
	}
	// What was loaded has to be what is there. If it is not, this nft
	// does not say what this program expects it to, or somebody is
	// changing the rules this very moment: neither is a start.
	if found, err := a.Rules.Check(ctx); err != nil || found != Same {
		return fmt.Errorf("the rules are not what was loaded a moment ago (%q): %w", found, errors.Join(errStart, err))
	}
	defer func() {
		// The context is done by now; shutting takes one of its own.
		if err := a.shut(context.Background()); err != nil {
			a.Logf("firewall: the doors could not be shut at the end: %v", err)
		}
	}()
	a.heard = a.Now()
	if a.Ready != nil {
		if err := a.Ready(ctx); err != nil {
			return err
		}
	}

	// The key node is asked apart from the rules: one that is slow to
	// answer does not keep anyone from looking at them.
	type answer struct {
		doors keyclient.Doors
		err   error
	}
	answers := make(chan answer, 1)
	asking := false
	ask := func() {
		if asking {
			return
		}
		asking = true
		applied, restored := a.tell()
		go func() {
			doors, err := a.Keys.FirewallSync(ctx, applied, restored)
			answers <- answer{doors, err}
		}()
	}
	var looked time.Time
	look := func() error {
		again, err := a.look(ctx)
		looked = time.Now()
		if again {
			ask() // say at once that they were changed
		}
		return err
	}

	tick := time.NewTicker(a.Every)
	defer tick.Stop()
	var settle <-chan time.Time
	err := look()
	ask()
	for err == nil {
		if a.Alive != nil {
			a.Alive()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			err = look()
			ask()
		case <-changes:
			if settle == nil {
				settle = time.After(a.Settle - time.Since(looked))
			}
		case <-settle:
			settle = nil
			err = look()
		case got := <-answers:
			asking = false
			var again bool
			if again, err = a.hear(ctx, got.doors, got.err); err == nil && again {
				// Say at once what is in force now, once it was found so.
				err = look()
				ask()
			}
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// Admits reports whether the rules are kept for the console's port, and
// whether an address may reach it. The console asks for every connection:
// the rules in the kernel are the first line and this is the second, for
// the moment in which somebody took the rules away.
func (a *Agent) Admits(port uint16, from netip.Addr) (kept, admitted bool) {
	if port == 0 || port != a.Console {
		return false, false
	}
	in := a.admitted.Load()
	return true, in != nil && (*in)[from.Unmap()]
}

func (a *Agent) inForce(l Lists, revision string) {
	a.lists, a.revision = l, revision
	in := make(map[netip.Addr]bool, len(l.Console))
	for _, ip := range l.Console {
		in[ip] = true
	}
	a.admitted.Store(&in)
}

func (a *Agent) shut(ctx context.Context) error {
	a.inForce(Lists{}, "")
	return a.Rules.Apply(ctx, Lists{})
}

// look looks at the rules and puts them back if they are not as they
// were left. It reports whether that is news for the key node.
func (a *Agent) look(ctx context.Context) (news bool, err error) {
	if a.revision != "" && a.Now().Sub(a.heard) >= a.KeepFor {
		a.Logf("firewall: no list for %s, letting nobody in until there is one", a.KeepFor)
		if err := a.shut(ctx); err != nil {
			return false, fmt.Errorf("the doors could not be shut: %w", err)
		}
	}
	found, err := a.Rules.Check(ctx)
	a.sound = found == Same && err == nil
	if a.sound || ctx.Err() != nil {
		return false, nil
	}
	if err != nil {
		a.Logf("firewall: the rules could not be read, putting them in again: %v", err)
	}
	if found != Same {
		a.Logf("firewall: the rules are not as they were left (%s), putting them back", found)
		a.restored = found
	}
	if err := a.Rules.Apply(ctx, a.lists); err != nil {
		return false, fmt.Errorf("the rules could not be put back: %w", err)
	}
	// Whoever changed them may be at it still. The list is called in
	// force only if it was found so.
	f, err := a.Rules.Check(ctx)
	a.sound = f == Same && err == nil
	return found != Same, nil
}

// tell is what the key node is told next: the list that was found in
// force, and what happened to the rules since it was told last.
func (a *Agent) tell() (applied, restored string) {
	if a.sound {
		applied = a.revision
	}
	a.telling, a.restored = a.restored, Same
	return applied, string(a.telling)
}

// hear takes the key node's answer and puts a new list in force. It
// reports whether it did.
func (a *Agent) hear(ctx context.Context, doors keyclient.Doors, err error) (news bool, _ error) {
	var lists Lists
	if err == nil {
		lists, err = parse(doors)
	}
	if err != nil {
		if a.restored == Same {
			a.restored = a.telling // it did not hear of it
		}
		if !a.away && ctx.Err() == nil {
			a.away = true
			a.Logf("firewall: no list from the key node: %v", err)
		}
		return false, nil
	}
	if a.away {
		a.away = false
		a.Logf("firewall: the key node answers again")
	}
	a.heard = a.Now()
	if doors.Revision == a.revision {
		return false, nil
	}
	if err := a.Rules.Apply(ctx, lists); err != nil {
		// Whatever is in force now, it is not known to be right.
		if err := a.shut(ctx); err != nil {
			return false, fmt.Errorf("a new list could not be put in force and the doors could not be shut: %w", err)
		}
		a.Logf("firewall: a new list could not be put in force, letting nobody in: %v", err)
		return false, nil
	}
	a.inForce(lists, doors.Revision)
	a.Logf("firewall: in force: %d addresses for the console, %d for the devices", len(lists.Console), len(lists.Devices))
	return true, nil
}

// maxAddrs bounds one list. A list beyond it is not one of this product.
const maxAddrs = 10000

// parse takes the lists for addresses, all of them or none: a list with
// something else in it is not to be trusted for the rest.
func parse(d keyclient.Doors) (Lists, error) {
	if len(d.Revision) == 0 {
		return Lists{}, errors.New("firewall: the list has no revision")
	}
	one := func(in []string) ([]netip.Addr, error) {
		if len(in) > maxAddrs {
			return nil, fmt.Errorf("firewall: a list of %d addresses", len(in))
		}
		out := make([]netip.Addr, 0, len(in))
		for _, s := range in {
			ip, err := netip.ParseAddr(s)
			if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
				return nil, errors.New("firewall: the list holds something that is not an address of a PC")
			}
			out = append(out, ip.Unmap())
		}
		return out, nil
	}
	var l Lists
	var err error
	if l.Console, err = one(d.Console); err != nil {
		return Lists{}, err
	}
	if l.Devices, err = one(d.Devices); err != nil {
		return Lists{}, err
	}
	return l, nil
}

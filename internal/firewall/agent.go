package firewall

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/noainred/thedvc_kms/internal/keyclient"
)

// How often the key node is asked, and how long its last answer holds
// when it no longer answers. Assumed values. Nobody can use the pages
// while the key node is away: it is what checks every session.
const (
	Every   = 5 * time.Second
	KeepFor = 10 * time.Minute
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
	// Ready is called once the doors are shut, before anyone is let in.
	// What serves the pages may start then.
	Ready func()
	// Alive is called every time round.
	Alive func()
	Logf  func(format string, args ...any)
	Now   func() time.Time

	lists    Lists  // in force
	revision string // of the lists in force; "" when nobody is let in
	restored Finding
	heard    time.Time // when the key node answered last
	away     bool      // it did not answer the last time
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
	if a.Now == nil {
		a.Now = time.Now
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
		a.Ready()
	}
	tick := time.NewTicker(a.Every)
	defer tick.Stop()
	for {
		again, err := a.round(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return err
		}
		if a.Alive != nil {
			a.Alive()
		}
		if again {
			continue // say at once what is in force now
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

func (a *Agent) shut(ctx context.Context) error {
	a.lists, a.revision = Lists{}, ""
	return a.Rules.Apply(ctx, Lists{})
}

// round looks at the rules, asks the key node, and puts a new list in
// force. It reports whether there is something new to tell.
func (a *Agent) round(ctx context.Context) (again bool, err error) {
	applied := a.revision
	found, err := a.Rules.Check(ctx)
	if err != nil && ctx.Err() == nil {
		a.Logf("firewall: the rules could not be read, putting them in again: %v", err)
	}
	if found != Same || err != nil {
		if found != Same {
			a.Logf("firewall: the rules are not as they were left (%s), putting them back", found)
			a.restored = found
		}
		if err := a.Rules.Apply(ctx, a.lists); err != nil {
			return false, fmt.Errorf("the rules could not be put back: %w", err)
		}
		// Whoever changed them may be at it still. The list is called in
		// force only if it was found so.
		if f, err := a.Rules.Check(ctx); f != Same || err != nil {
			applied = ""
		}
	}
	doors, err := a.Keys.FirewallSync(ctx, applied, string(a.restored))
	var lists Lists
	if err == nil {
		lists, err = parse(doors)
	}
	if err != nil {
		if ctx.Err() != nil {
			return false, nil
		}
		if !a.away {
			a.away = true
			a.Logf("firewall: no list from the key node: %v", err)
		}
		if a.revision != "" && a.Now().Sub(a.heard) >= a.KeepFor {
			a.Logf("firewall: no list for %s, letting nobody in until there is one", a.KeepFor)
			if err := a.shut(ctx); err != nil {
				return false, fmt.Errorf("the doors could not be shut: %w", err)
			}
		}
		return false, nil
	}
	if a.away {
		a.away = false
		a.Logf("firewall: the key node answers again")
	}
	a.heard, a.restored = a.Now(), Same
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
	a.lists, a.revision = lists, doors.Revision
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

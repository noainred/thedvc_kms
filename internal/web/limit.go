package web

import (
	"net/netip"
	"sync"
	"time"
)

// A Limiter bounds what one address may ask for. It is a second line:
// the key node counts wrong passwords and codes itself. This one keeps a
// single PC from making the key node send mail, do password work or look
// up sessions without end, and from taking up every connection to it.
//
// An IPv6 network is counted as well as the address, more generously:
// one PC can hold a whole network of addresses, and yet the PCs next to
// each other in it are not to pay for one another.
type Limiter struct {
	mu   sync.Mutex
	now  func() time.Time
	seen map[place]*count
}

// place is what is counted: an address or a network, and what of it.
type place struct {
	at   netip.Prefix
	kind kind
}

type kind int

const (
	forms kind = iota
	pages
	working
)

type count struct {
	left float64 // of the allowance; for working, how many are at it
	seen time.Time
}

// The numbers are assumed, not measured: 30 forms at once, then one more
// every 20 seconds; 120 pages at once, then two more every second; six
// requests being worked on at a time, as many as a browser sends.
const (
	LimitBurst   = 30
	LimitRefill  = 20 * time.Second
	PageBurst    = 120
	PageRefill   = time.Second / 2
	AtOnce       = 6
	networkShare = 10 // how much more an IPv6 network may than an address
	limitEntries = 100000
)

var allowance = map[kind]struct {
	burst  float64
	refill time.Duration
}{forms: {LimitBurst, LimitRefill}, pages: {PageBurst, PageRefill}}

func NewLimiter(now func() time.Time) *Limiter {
	return &Limiter{now: now, seen: map[place]*count{}}
}

// Form reports whether the address may send one more form, Page whether
// it may load one more page.
func (l *Limiter) Form(a netip.Addr) bool { return l.take(a, forms) }
func (l *Limiter) Page(a netip.Addr) bool { return l.take(a, pages) }

// parts are the network of an address, if it has one that counts, and
// the address: the network first, so that an address made up a moment
// ago is not even remembered when its network has used up its share.
func parts(a netip.Addr) []netip.Prefix {
	a = a.Unmap().WithZone("")
	out := []netip.Prefix{netip.PrefixFrom(a, a.BitLen())}
	if a.Is6() {
		if p, err := a.Prefix(64); err == nil {
			out = []netip.Prefix{p, out[0]}
		}
	}
	return out
}

func share(p netip.Prefix) float64 {
	if p.IsSingleIP() {
		return 1
	}
	return networkShare
}

func (l *Limiter) take(a netip.Addr, k kind) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, may := l.now(), allowance[k]
	var from []*count
	for _, p := range parts(a) {
		c := l.of(place{p, k}, now, may.burst*share(p))
		if c == nil {
			return false
		}
		c.left = min(may.burst*share(p), c.left+share(p)*now.Sub(c.seen).Seconds()/may.refill.Seconds())
		c.seen = now
		if c.left < 1 {
			return false
		}
		from = append(from, c)
	}
	for _, c := range from {
		c.left--
	}
	return true
}

// of finds the count of a place or starts one. When there are too many
// addresses to keep count of, new ones are refused rather than let by
// without being counted.
func (l *Limiter) of(p place, now time.Time, start float64) *count {
	if c := l.seen[p]; c != nil {
		return c
	}
	if len(l.seen) >= limitEntries {
		l.prune(now)
	}
	if len(l.seen) >= limitEntries {
		return nil
	}
	c := &count{left: start, seen: now}
	l.seen[p] = c
	return c
}

// prune forgets the places whose count is back to where it started.
func (l *Limiter) prune(now time.Time) {
	for p, c := range l.seen {
		may, ok := allowance[p.kind]
		if ok && c.left+share(p.at)*now.Sub(c.seen).Seconds()/may.refill.Seconds() >= may.burst*share(p.at) {
			delete(l.seen, p)
		}
	}
}

// Begin counts a request that is being worked on. It reports whether the
// address may have one more, and returns what to call when it is done.
func (l *Limiter) Begin(a netip.Addr) (done func(), ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	var from []place
	for _, p := range parts(a) {
		at := place{p, working}
		c := l.of(at, now, 0)
		if c == nil || c.left >= AtOnce*share(p) {
			l.drop(at)
			for _, f := range from {
				l.drop(f)
			}
			return nil, false
		}
		from = append(from, at)
	}
	for _, f := range from {
		l.seen[f].left++
	}
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		for _, f := range from {
			l.seen[f].left--
			l.drop(f)
		}
	}, true
}

// drop forgets a place nobody works for any more.
func (l *Limiter) drop(p place) {
	if c := l.seen[p]; c != nil && c.left <= 0 {
		delete(l.seen, p)
	}
}

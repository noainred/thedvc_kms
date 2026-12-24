package portal

import (
	"net/netip"
	"sync"
	"time"
)

// A limiter bounds how many forms one address may send. It is a second
// line: the key node counts wrong codes itself and discards a code after
// five. This one keeps a single PC from making the key node send mail
// or do password work without end.
//
// The numbers are assumed, not measured: 30 forms at once, then one more
// every 20 seconds.
type limiter struct {
	mu      sync.Mutex
	now     func() time.Time
	buckets map[netip.Addr]*bucket
}

type bucket struct {
	tokens float64
	seen   time.Time
}

const (
	limitBurst   = 30
	limitRefill  = 20 * time.Second
	limitEntries = 100000
)

func newLimiter(now func() time.Time) *limiter {
	return &limiter{now: now, buckets: map[netip.Addr]*bucket{}}
}

// allow reports whether the address may send one more form.
func (l *limiter) allow(a netip.Addr) bool {
	if a.Is6() && !a.Is4In6() {
		// One PC can hold a whole IPv6 network: count the network.
		if p, err := a.Prefix(64); err == nil {
			a = p.Addr()
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b := l.buckets[a]
	if b == nil {
		if len(l.buckets) >= limitEntries {
			l.prune(now)
		}
		if len(l.buckets) >= limitEntries {
			// Too many addresses to keep count of: refuse new ones
			// rather than stop counting.
			return false
		}
		b = &bucket{tokens: limitBurst, seen: now}
		l.buckets[a] = b
	}
	b.tokens += now.Sub(b.seen).Seconds() / limitRefill.Seconds()
	if b.tokens > limitBurst {
		b.tokens = limitBurst
	}
	b.seen = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// prune forgets the addresses whose count is back to full.
func (l *limiter) prune(now time.Time) {
	for a, b := range l.buckets {
		if b.tokens+now.Sub(b.seen).Seconds()/limitRefill.Seconds() >= limitBurst {
			delete(l.buckets, a)
		}
	}
}

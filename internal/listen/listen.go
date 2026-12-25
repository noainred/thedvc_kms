// Package listen stands between a listening socket and the server behind
// it. It decides, before anything a peer sends is read, whether there is
// room for one more connection, and whether this peer may have one.
//
// Not reviewed by an independent party yet.
package listen

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"
)

// The most connections open at one time, in all and from one address. A
// browser opens six at a time to one server. Assumed values, not
// measured ones.
const (
	Total   = 1024
	PerAddr = 32
	// A PC with IPv6 has as many addresses as it likes, all in one
	// network: the network is counted as well, more generously.
	perNet = 4
)

// admitWait is how long the question whether a peer may come in can take.
// No answer is a no.
const admitWait = 2 * time.Second

// tellEvery is how often it is said that connections are turned away.
const tellEvery = time.Minute

// Door is what a listener is wrapped in.
type Door struct {
	// Total is the most connections at one time, PerAddr the most from
	// one address. Zero means the values of this package.
	Total, PerAddr int
	// Admit, if there is one, is asked about the address of every
	// connection before anything is read from it. An error closes it.
	Admit func(ctx context.Context, from netip.Addr) error
	Logf  func(format string, args ...any)

	now func() time.Time // a test's clock

	mu     sync.Mutex
	open   int
	by     map[netip.Prefix]int
	turned int       // turned away since it was last said
	why    string    // the reason for the last of them
	told   time.Time // when it was last said
}

// Wrap returns the listener with the door in front of it.
func (d *Door) Wrap(ln net.Listener) net.Listener {
	if d.Total <= 0 {
		d.Total = Total
	}
	if d.PerAddr <= 0 {
		d.PerAddr = PerAddr
	}
	if d.now == nil {
		d.now = time.Now
	}
	d.by = map[netip.Prefix]int{}
	return &listener{Listener: ln, door: d}
}

type listener struct {
	net.Listener
	door *Door
}

// Accept returns the next connection there is room for. The others are
// closed at once: a server that keeps them waiting has no room either.
func (l *listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		from, ok := address(c)
		if !ok {
			c.Close()
			continue
		}
		if why := l.door.enter(from); why != "" {
			c.Close()
			l.door.turnedAway(why)
			continue
		}
		return &conn{Conn: c, door: l.door, from: from}, nil
	}
}

func address(c net.Conn) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap().WithZone(""), true
}

// places are what a connection from an address is counted under: the
// address itself, and for IPv6 its network.
func places(from netip.Addr) []netip.Prefix {
	out := []netip.Prefix{netip.PrefixFrom(from, from.BitLen())}
	if from.Is6() {
		if p, err := from.Prefix(64); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// enter counts a connection, or says why there is no room for it.
func (d *Door) enter(from netip.Addr) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.open >= d.Total {
		return "too many connections"
	}
	at := places(from)
	for i, p := range at {
		if most := d.PerAddr * (1 + i*(perNet-1)); d.by[p] >= most {
			return "too many connections from one address"
		}
	}
	d.open++
	for _, p := range at {
		d.by[p]++
	}
	return ""
}

func (d *Door) leave(from netip.Addr) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.open--
	for _, p := range places(from) {
		if d.by[p]--; d.by[p] <= 0 {
			delete(d.by, p)
		}
	}
}

// turnedAway writes a line now and then, not one for each: whoever is
// knocking must not be able to fill the log. No address is in it; for
// that there is the kernel's log and the network's own.
func (d *Door) turnedAway(why string) {
	d.mu.Lock()
	d.turned++
	d.why = why
	now := d.now()
	if !d.told.IsZero() && now.Sub(d.told) < tellEvery {
		d.mu.Unlock()
		return
	}
	n := d.turned
	d.turned, d.told = 0, now
	d.mu.Unlock()
	if d.Logf != nil {
		d.Logf("connections turned away: %d (%s)", n, why)
	}
}

// conn is a connection that has been counted. Whether its peer may come
// in is asked at the first read, in the goroutine that serves it, so
// that one slow answer keeps nobody else waiting.
type conn struct {
	net.Conn
	door *Door
	from netip.Addr

	ask   sync.Once
	no    error
	close sync.Once
}

var errTurnedAway = errors.New("listen: this peer is not let in")

func (c *conn) admitted() error {
	c.ask.Do(func() {
		if c.door.Admit == nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), admitWait)
		defer cancel()
		if err := c.door.Admit(ctx, c.from); err != nil {
			c.no = errTurnedAway
			c.door.turnedAway(err.Error())
			c.Close()
		}
	})
	return c.no
}

func (c *conn) Read(b []byte) (int, error) {
	if err := c.admitted(); err != nil {
		return 0, err
	}
	return c.Conn.Read(b)
}

func (c *conn) Write(b []byte) (int, error) {
	if err := c.admitted(); err != nil {
		return 0, err
	}
	return c.Conn.Write(b)
}

func (c *conn) Close() error {
	c.close.Do(func() { c.door.leave(c.from) })
	return c.Conn.Close()
}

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
	"slices"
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

// Being full is not the same for everybody. Whoever comes to a full server
// and has fewer connections than another gets the place of the oldest
// connection of the one who has the most. A handful of addresses can then
// not keep out all the others by holding every place: it takes as many
// addresses as there are places. Peers that have shown who they are (Vouch)
// do not lose a place to anybody.

// knownFor is how long an address stays known after its last Vouch.
const (
	knownFor  = 12 * time.Hour
	knownMost = 10000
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
	open   []*conn // oldest first
	by     map[netip.Prefix]int
	known  map[netip.Addr]time.Time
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
	d.by, d.known = map[netip.Prefix]int{}, map[netip.Addr]time.Time{}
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
		in := &conn{Conn: c, door: l.door, from: from}
		out, why := l.door.enter(in)
		if out != nil {
			out.Conn.Close()
		}
		if why != "" {
			l.door.turnedAway(why)
		}
		if out == nil && why != "" {
			c.Close()
			continue
		}
		return in, nil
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

// enter counts a connection, or says why there is no room for it. There
// may be room because another one, which is returned, has to go.
func (d *Door) enter(c *conn) (out *conn, why string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	at := places(c.from)
	seen, known := d.known[c.from]
	known = known && d.now().Sub(seen) < knownFor
	switch {
	case d.by[at[0]] >= d.PerAddr:
		return nil, "too many connections from one address"
	case len(at) > 1 && !known && d.by[at[1]] >= d.PerAddr*perNet:
		why = "too many connections from one IPv6 network"
		if out = d.victim(c.from, known, at[1]); out == nil {
			return nil, why
		}
	case len(d.open) >= d.Total:
		why = "too many connections"
		if out = d.victim(c.from, known, netip.Prefix{}); out == nil {
			return nil, why
		}
	}
	if out != nil {
		d.remove(out)
	}
	d.open = append(d.open, c)
	for _, p := range at {
		d.by[p]++
	}
	return out, why
}

// victim finds the connection that has to go for one from the address: the
// oldest of whoever holds the most, in all or in one network. There is
// none if nobody holds more than the address would then.
func (d *Door) victim(from netip.Addr, known bool, in netip.Prefix) *conn {
	// Within a network the addresses are compared. Otherwise a network
	// weighs as much as an address with its part of the network's share.
	weigh := func(a netip.Addr) int {
		at := places(a)
		n := d.by[at[0]]
		if !in.IsValid() && len(at) > 1 {
			n = max(n, (d.by[at[1]]+perNet-1)/perNet)
		}
		return n
	}
	most := weigh(from) + 1
	if known {
		most = 0 // it comes before anybody who has not shown who they are
	}
	var worst *conn
	for _, c := range d.open {
		if c.vouched || in.IsValid() && !in.Contains(c.from) {
			continue
		}
		if n := weigh(c.from); n > most {
			worst, most = c, n
		}
	}
	return worst
}

// remove takes a connection off the count. The second time it does nothing.
func (d *Door) remove(c *conn) {
	i := slices.Index(d.open, c)
	if i < 0 {
		return
	}
	d.open = slices.Delete(d.open, i, i+1)
	for _, p := range places(c.from) {
		if d.by[p]--; d.by[p] <= 0 {
			delete(d.by, p)
		}
	}
}

type key struct{}

// Context is for http.Server.ConnContext: with it Vouch finds the
// connection a request came in on.
func Context(ctx context.Context, c net.Conn) context.Context {
	if t, ok := c.(interface{ NetConn() net.Conn }); ok {
		c = t.NetConn()
	}
	if c, ok := c.(*conn); ok {
		return context.WithValue(ctx, key{}, c)
	}
	return ctx
}

// Vouch says that whoever sent this request has shown who they are, with a
// certificate or a login. Their connection keeps its place, and their
// address is not made to pay for its neighbours for some hours.
func Vouch(ctx context.Context) {
	c, ok := ctx.Value(key{}).(*conn)
	if !ok {
		return
	}
	d := c.door
	d.mu.Lock()
	defer d.mu.Unlock()
	c.vouched = true
	now := d.now()
	if _, ok := d.known[c.from]; !ok && len(d.known) >= knownMost {
		for a, seen := range d.known {
			if now.Sub(seen) >= knownFor {
				delete(d.known, a)
			}
		}
		if len(d.known) >= knownMost {
			return
		}
	}
	d.known[c.from] = now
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

	vouched bool // under the door's lock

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
	c.close.Do(func() {
		c.door.mu.Lock()
		defer c.door.mu.Unlock()
		c.door.remove(c)
	})
	return c.Conn.Close()
}

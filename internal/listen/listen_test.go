package listen

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// pipe is a listener that hands out what a test gives it.
type pipe struct{ c chan net.Conn }

func (p pipe) Accept() (net.Conn, error) {
	c, ok := <-p.c
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}
func (p pipe) Close() error   { close(p.c); return nil }
func (p pipe) Addr() net.Addr { return &net.TCPAddr{} }

type from struct {
	net.Conn
	addr   string
	closed bool
	mu     sync.Mutex
}

func (f *from) RemoteAddr() net.Addr {
	if f.addr == "" {
		return &net.UnixAddr{Name: "@", Net: "unix"}
	}
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(f.addr), 50000))
}
func (f *from) Close() error { f.mu.Lock(); defer f.mu.Unlock(); f.closed = true; return nil }
func (f *from) gone() bool   { f.mu.Lock(); defer f.mu.Unlock(); return f.closed }

func TestOnlySoManyConnections(t *testing.T) {
	var said []string
	clock := time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC)
	d := &Door{Total: 12, PerAddr: 2, now: func() time.Time { return clock }, Logf: func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }}
	p := pipe{make(chan net.Conn, 64)}
	ln := d.Wrap(p)
	// knock says whether a connection from the address was let through.
	knock := func(addr string) net.Conn {
		t.Helper()
		c := &from{addr: addr}
		last := &from{addr: "192.0.2.1"} // so that Accept returns either way
		p.c <- c
		p.c <- last
		got, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		if got.(*conn).Conn == net.Conn(last) {
			if !c.gone() {
				t.Error("a connection there is no room for was left open")
			}
			got.Close()
			return nil
		}
		got2, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		got2.Close()
		return got
	}
	a, b := knock("10.20.1.11"), knock("10.20.1.11")
	if a == nil || b == nil || knock("10.20.1.11") != nil {
		t.Fatal("one address has not two connections and no more")
	}
	// An IPv4 address in an IPv6 one is the same address.
	if knock("::ffff:10.20.1.11") != nil {
		t.Error("the same address in another spelling got one more")
	}
	if c := knock("10.20.1.12"); c == nil {
		t.Error("another address was turned away as well")
	} else {
		c.Close()
		c.Close() // twice is once
	}
	a.Close()
	if a = knock("10.20.1.11"); a == nil {
		t.Error("a connection that is over still counts")
	}
	// One IPv6 network: two for an address, eight for all of it.
	var six []net.Conn
	for i := 1; i <= 4; i++ {
		for j := 0; j < 2; j++ {
			c := knock(fmt.Sprintf("2001:db8:1::%d", i))
			if c == nil {
				t.Fatalf("address %d of the network, connection %d", i, j)
			}
			six = append(six, c)
		}
	}
	// The network has its share: the next address in it gets the place of
	// one that has two, the oldest first, and nothing beyond that.
	five := knock("2001:db8:1::5")
	if five == nil || !gone(six[0]) || gone(six[1]) {
		t.Fatal("a newcomer in a network that has its share")
	}
	if knock("2001:db8:1::5") != nil {
		t.Error("a second one for the newcomer, though nobody has more than two")
	}
	five.Close()
	for _, c := range six {
		c.Close()
	}
	b.Close()
	a.Close()
	if len(d.open) != 0 || len(d.by) != 0 {
		t.Fatalf("all are gone, and %d are counted: %v", len(d.open), d.by)
	}
	// Not one line for each.
	if len(said) != 1 || !strings.Contains(said[0], "one address") {
		t.Errorf("the log: %q", said)
	}
	clock = clock.Add(tellEvery)
	d.turnedAway("too many connections")
	if len(said) != 2 || strings.Contains(strings.Join(said, ""), "10.20") {
		t.Errorf("the log a minute later: %q", said)
	}
	// A peer without an address is nobody.
	p.c <- &from{}
	p.c <- &from{addr: "10.20.1.14"}
	if got, err := ln.Accept(); err != nil || got.(*conn).from.String() != "10.20.1.14" {
		t.Errorf("a peer without an address: %v %v", got, err)
	}
}

func gone(c net.Conn) bool { return c.(*conn).Conn.(*from).gone() }

// A few addresses cannot keep out everybody else by holding every place.
func TestAFullHouse(t *testing.T) {
	clock := time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC)
	d := &Door{Total: 8, PerAddr: 4, now: func() time.Time { return clock }}
	d.Wrap(nil)
	come := func(addr string) *conn {
		c := &conn{Conn: &from{addr: addr}, door: d, from: netip.MustParseAddr(addr)}
		out, why := d.enter(c)
		if out != nil {
			out.Conn.Close()
		} else if why != "" {
			return nil
		}
		return c
	}
	var a, b []*conn
	for i := 0; i < 4; i++ {
		a, b = append(a, come("10.66.0.1")), append(b, come("10.66.0.2"))
	}
	node := come("10.20.1.5")
	if node == nil || !gone(a[0]) || gone(b[0]) {
		t.Fatal("two addresses hold every place and keep the third out")
	}
	// It gets a second, and then the others hold three: nobody gains from
	// taking places from one another.
	if come("10.20.1.5") == nil || come("10.20.1.5") != nil || len(d.open) != 8 {
		t.Fatalf("places taken: %v", d.by)
	}
	// Whoever has shown who they are keeps the place, and the next time
	// comes before anybody who has not.
	Vouch(Context(context.Background(), node))
	Vouch(context.Background()) // a request on something else
	for _, addr := range []string{"10.66.0.3", "10.66.0.4", "10.66.0.5", "10.66.0.6", "10.66.0.7", "10.66.0.8", "10.66.0.9"} {
		come(addr)
	}
	if gone(node) {
		t.Fatal("a peer that is known lost its place")
	}
	if d.by[places(node.from)[0]] != 1 {
		t.Fatalf("places taken: %v", d.by)
	}
	if come("10.66.0.77") != nil {
		t.Fatal("one more, though everybody has one")
	}
	again := come("10.20.1.5")
	if again == nil || len(d.open) != 8 {
		t.Fatal("a known address is kept out by unknown ones")
	}
	clock = clock.Add(knownFor)
	if come("10.20.1.5") != nil {
		t.Fatal("known for ever")
	}
	// If everybody there is known, there is no room.
	for _, c := range d.open {
		Vouch(Context(context.Background(), c))
	}
	if come("10.20.1.6") != nil {
		t.Fatal("a known peer lost its place")
	}
	for _, c := range slices.Clone(d.open) {
		c.Close()
		c.Close()
	}
	if len(d.open) != 0 || len(d.by) != 0 {
		t.Fatalf("all are gone, and %d are counted: %v", len(d.open), d.by)
	}
	// A network of IPv6 addresses is one.
	for i := 1; i <= 8; i++ {
		come(fmt.Sprintf("2001:db8:1::%d", i))
	}
	if come("10.20.1.7") == nil || len(d.open) != 8 {
		t.Fatal("a PC with many addresses keeps the others out")
	}
	for i := 0; i < knownMost+10; i++ {
		c := &conn{door: d, from: netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})}
		Vouch(context.WithValue(context.Background(), key{}, c))
	}
	if len(d.known) > knownMost {
		t.Fatalf("%d addresses are known", len(d.known))
	}
}

func TestThePeerIsAskedAboutFirst(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	slow, asked := make(chan bool), make(chan netip.Addr, 8)
	var answer error
	d := &Door{Logf: t.Logf, Admit: func(ctx context.Context, from netip.Addr) error {
		asked <- from
		if _, ok := ctx.Deadline(); !ok {
			t.Error("the question has no end")
		}
		<-slow
		return answer
	}}
	ln := d.Wrap(inner)
	defer ln.Close()
	served := make(chan string, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 5)
				if _, err := io.ReadFull(c, buf); err != nil {
					served <- "not read"
					if _, err := c.Write([]byte("x")); err == nil {
						served <- "but written to"
					}
					return
				}
				served <- string(buf)
			}()
		}
	}()
	dial := func() net.Conn {
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte("hello"))
		return c
	}
	// Two peers at once: the second is asked about while the first waits.
	one, two := dial(), dial()
	defer one.Close()
	defer two.Close()
	for range 2 {
		if a := <-asked; a.String() != "127.0.0.1" {
			t.Fatalf("asked about %s", a)
		}
	}
	slow <- true
	slow <- true
	if a, b := <-served, <-served; a != "hello" || b != "hello" {
		t.Fatalf("those let in: %q %q", a, b)
	}
	answer = errors.New("not on the list")
	three := dial()
	defer three.Close()
	<-asked
	slow <- true
	if got := <-served; got != "not read" {
		t.Fatalf("a peer that is not let in was read: %q", got)
	}
	three.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := three.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Errorf("a peer that is not let in got an answer: %d %v", n, err)
	}
	select {
	case s := <-served:
		t.Errorf("a peer that is not let in was %s", s)
	default:
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.by) > 1 {
		t.Errorf("connections that are over still count: %v", d.by)
	}
}

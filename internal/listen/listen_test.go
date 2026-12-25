package listen

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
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
	if knock("2001:db8:1::5") != nil {
		t.Error("one IPv6 network got more than its share")
	}
	// That makes ten. Two more, and then nobody gets in, whoever it is.
	for i, want := range []string{"", "", "too many connections"} {
		if why := d.enter(netip.AddrFrom4([4]byte{10, 20, 1, byte(20 + i)})); why != want {
			t.Fatalf("connection %d in all: %q", 11+i, why)
		}
	}
	d.leave(netip.MustParseAddr("10.20.1.20"))
	d.leave(netip.MustParseAddr("10.20.1.21"))
	for _, c := range six {
		c.Close()
	}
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

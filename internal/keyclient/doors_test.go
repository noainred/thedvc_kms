package keyclient

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/kmstest"
)

func asks(c *Client) error {
	req, _ := http.NewRequest("GET", c.base+"/v1/sys/status", nil)
	return c.do(req, nil)
}

// Of three addresses one is the key node's: whichever it is, it is found.
func TestTheOneThatLeads(t *testing.T) {
	n := kmstest.Start(t, api.Client{Name: "gate-kr-01", Allow: []string{api.PermStatus}})
	cert, key := n.ClientCert("gate-kr-01")
	closed := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		return ln.Addr().String()
	}
	// One that takes the connection and says nothing, as a server does
	// whose disk is gone.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	silent := ln.Addr().String()
	for name, list := range map[string][]string{
		"the first": {n.Addr, closed(), closed()}, "the last": {closed(), closed(), n.Addr}, "behind a silent one": {silent, closed(), n.Addr}, "alone": {n.Addr},
	} {
		c, err := New(Config{Addresses: list, CAFile: n.CAFile, CertFile: cert, KeyFile: key})
		if err != nil {
			t.Fatal(err)
		}
		began := time.Now()
		if err := asks(c); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if took := time.Since(began); took > 3*time.Second {
			t.Errorf("%s: it took %v", name, took)
		}
		// And it is known from then on.
		c.http.CloseIdleConnections()
		began = time.Now()
		if err := asks(c); err != nil || time.Since(began) > nextDoor {
			t.Errorf("%s, once more: %v after %v", name, err, time.Since(began))
		}
	}
	c, err := New(Config{Addresses: []string{closed(), silent, closed()}, CAFile: n.CAFile, CertFile: cert, KeyFile: key})
	if err != nil {
		t.Fatal(err)
	}
	if err := asks(c); !Unavailable(err) {
		t.Errorf("nobody is there: %v", err)
	}
	// One that shows a certificate of another CA is not believed, wherever
	// it stands.
	otherCert, otherKey := n.OtherCA("127.0.0.1")
	pair, err := tls.LoadX509KeyPair(otherCert, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	false_, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{pair}})
	if err != nil {
		t.Fatal(err)
	}
	defer false_.Close()
	var got atomic.Int32
	go http.Serve(false_, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { got.Add(1) }))
	c, err = New(Config{Addresses: []string{false_.Addr().String(), n.Addr}, CAFile: n.CAFile, CertFile: cert, KeyFile: key})
	if err != nil {
		t.Fatal(err)
	}
	if err := asks(c); err != nil || got.Load() != 0 {
		t.Errorf("with one that is not the key node: %v, and it was asked %d times", err, got.Load())
	}
	for name, cfg := range map[string]Config{"both": {Address: n.Addr, Addresses: []string{n.Addr}}, "none": {}, "no port": {Addresses: []string{n.Addr, "kms-kr-02"}}} {
		cfg.CAFile, cfg.CertFile, cfg.KeyFile = n.CAFile, cert, key
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The server of the key node is gone from one moment to the next: nothing
// comes on the connection any more, not even that it is closed. Requests
// find the one that took over within seconds.
func TestTheServerIsGone(t *testing.T) {
	n := kmstest.Start(t, api.Client{Name: "gate-kr-01", Allow: []string{api.PermStatus}})
	cert, key := n.ClientCert("gate-kr-01")
	front := newWire(t, n.Addr)
	next := newWire(t, n.Addr)
	c, err := New(Config{Addresses: []string{front.addr, next.addr}, CAFile: n.CAFile, CertFile: cert, KeyFile: key, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := asks(c); err != nil {
		t.Fatal(err)
	}
	if next.taken.Load() != 0 {
		t.Fatal("it went to the second one first")
	}
	front.cut.Store(true)
	began := time.Now()
	for asks(c) != nil {
		if time.Since(began) > 15*time.Second {
			t.Fatal("requests still go to the one that is gone")
		}
	}
	t.Logf("found after %v", time.Since(began))
	if next.taken.Load() == 0 {
		t.Error("nobody came to the second one")
	}
}

// wire passes connections on until it is cut. Then nothing comes through,
// and nobody hears of it.
type wire struct {
	addr  string
	cut   atomic.Bool
	taken atomic.Int32
}

func newWire(t *testing.T, to string) *wire {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(func() { stop(); ln.Close() })
	w := &wire{addr: ln.Addr().String()}
	pass := func(to, from net.Conn) {
		b := make([]byte, 16<<10)
		for {
			n, err := from.Read(b)
			if w.cut.Load() {
				<-ctx.Done()
			}
			if err != nil {
				to.Close()
				return
			}
			to.Write(b[:n])
		}
	}
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			w.taken.Add(1)
			if w.cut.Load() {
				continue // nobody answers
			}
			out, err := net.Dial("tcp", to)
			if err != nil {
				in.Close()
				continue
			}
			go pass(out, in)
			go pass(in, out)
		}
	}()
	return w
}

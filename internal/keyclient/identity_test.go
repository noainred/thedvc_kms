package keyclient

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/kmstest"
)

// After a change of the certificate no request goes out on a connection of
// before, although the client is never idle.
func TestNoRequestOnAConnectionOfBefore(t *testing.T) {
	var gen atomic.Int64 // counted up at every change
	var now atomic.Int64 // and then this one, when the client knows
	var born sync.Map    // which one a connection was made under, by its address
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		made, _ := born.Load(r.RemoteAddr)
		sent, _ := strconv.ParseInt(r.Header.Get("Gen"), 10, 64)
		if made.(int64) < sent {
			http.Error(w, "stale", http.StatusTeapot)
			return
		}
		time.Sleep(time.Millisecond)
	}))
	defer srv.Close()
	c := &conns{}
	c.now.Store(&http.Transport{MaxConnsPerHost: 8, MaxIdleConnsPerHost: 8, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		at := gen.Load()
		conn, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err == nil {
			born.Store(conn.LocalAddr().String(), at)
		}
		return conn, err
	}})
	client := &http.Client{Transport: c}
	var asked, stale atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				req, _ := http.NewRequest("GET", srv.URL, nil)
				req.Header.Set("Gen", strconv.FormatInt(now.Load(), 10))
				resp, err := client.Do(req)
				if err != nil {
					t.Error(err)
					return
				}
				resp.Body.Close()
				asked.Add(1)
				if resp.StatusCode == http.StatusTeapot {
					stale.Add(1)
				}
			}
		})
	}
	for range 50 {
		for before := asked.Load(); asked.Load() < before+10 && !t.Failed(); {
			time.Sleep(time.Millisecond)
		}
		is := gen.Add(1)
		c.renew()
		now.Store(is)
	}
	close(stop)
	wg.Wait()
	if stale.Load() != 0 {
		t.Fatalf("%d of %d requests went out on a connection of before", stale.Load(), asked.Load())
	}
}

func TestIdentity(t *testing.T) {
	n := kmstest.StartIssuing(t, api.Client{Name: "gate-kr-01", Allow: []string{api.PermStatus}})
	path := filepath.Join(t.TempDir(), "node.pem")
	c, err := New(Config{Address: n.Addr, Identity: path})
	if err != nil {
		t.Fatalf("a node that is not enrolled yet has to be able to start: %v", err)
	}
	ask := func() error {
		req, _ := http.NewRequest("GET", c.base+"/v1/sys/status", nil)
		return c.do(req, nil)
	}
	if err := ask(); !Unavailable(err) {
		t.Fatalf("not enrolled: %v", err)
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { c.Upkeep(ctx, t.Logf); close(done) }()
	n.EnrollAt("gate-kr-01", path)
	for end := time.Now().Add(15 * time.Second); ask() != nil; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the certificate was not taken up: %v", ask())
		}
	}
	if name, _ := c.Name(); name != "gate-kr-01" {
		t.Fatalf("it is %q", name)
	}
	// The way a certificate is renewed.
	is, err := c.renew(t.Context(), []byte("noise"))
	if !Invalid(err) || is.Name != "" {
		t.Fatalf("%v", err)
	}
	if err := n.Nodes.Revoke(kmstest.Admin, "gate-kr-01", "x", ""); err != nil {
		t.Fatal(err)
	}
	if err := ask(); !Unavailable(err) || Reason(err) != api.ReasonNode {
		t.Fatalf("shut out: %v", err)
	}
	stop()
	<-done

	if _, err := New(Config{Address: n.Addr, Identity: path, CAFile: n.CAFile}); err == nil {
		t.Fatal("two ways to be certified")
	}
	os.WriteFile(path, []byte("noise"), 0o600)
	if _, err := New(Config{Address: n.Addr, Identity: path}); err == nil {
		t.Fatal("a file that is broken")
	}
	plain := &Client{}
	plain.Upkeep(t.Context(), t.Logf) // returns at once
}

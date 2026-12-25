package main

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/storage"
)

// The tests here are what two independent reviews found wrong.

func (o *one) log() string {
	o.t.Helper()
	raw, err := os.ReadFile(filepath.Join(o.dir, "audit", "audit.log"))
	if err != nil {
		o.t.Fatal(err)
	}
	return string(raw)
}

// One that was taken out while it was off must not become a second
// original beside a cluster that works, not even for the holders of the
// shares.
func TestClusterRemovedIsNotPromoted(t *testing.T) {
	list, shares := together(t, nil)
	a := leads(t, list...)
	var c *one
	for _, o := range list {
		if o != a {
			c = o
		}
	}
	c.stop()
	waitFor(t, "it is out", func() bool { _, err := a.run([]string{"고장", "yes"}, "remove", c.name); return err == nil })
	a.must("PUT", "/v1/vault/stg-01/root", map[string]string{"value": "RGV2aWNlLXBhc3N3b3JkLTEh", "kind": "password"}, nil)
	c.up()
	waitFor(t, "it says that it was taken out", func() bool {
		text, err := c.run(nil, "status")
		return err == nil && strings.Contains(text, "was taken out")
	})
	if _, err := c.run(append([]string{"x", "promote"}, shares[:3]...), "promote"); err == nil {
		t.Fatal("there are two originals")
	}
	// It may have heard of the one that leads just before it was out.
	if c.cluster().View.Leader == c.name {
		t.Error("it leads")
	}
	if _, err := secretOf(c, "stg-01"); err == nil {
		t.Error("it gives out what is stored")
	}
}

// Sealing works at once and always, whoever leads or does not. The record
// comes as soon as there is somebody who can make it.
func TestClusterSealAlone(t *testing.T) {
	list, _ := together(t, nil)
	c := list[2]
	leads(t, list...)
	list[0].stop()
	list[1].stop()
	waitFor(t, "nobody leads", func() bool { return c.cluster().View.Leader == "" })
	done := make(chan error, 1)
	go func() { done <- c.a.do("POST", "/v1/sys/seal", nil, nil) }()
	from := time.Now()
	waitFor(t, "it is sealed", func() bool { return c.sealed() })
	if d := time.Since(from); d > 12*time.Second {
		t.Errorf("that took %v", d)
	}
	if err := <-done; err == nil || !strings.Contains(err.Error(), "is sealed, but") {
		t.Errorf("it says: %v", err)
	}
	c.stop()
	for _, o := range list {
		o.up()
	}
	l := leads(t, list...)
	waitFor(t, "it is on record", func() bool { return strings.Contains(l.log(), `"sys.seal"`) })
}

// An ordinary stop while people work does not leave anything at a key node
// that the others do not have.
func TestClusterStopsUnderWork(t *testing.T) {
	list, shares := together(t, nil)
	for range 3 {
		l := leads(t, list...)
		var all sync.WaitGroup
		var quit atomic.Bool
		for range 6 {
			all.Go(func() {
				for !quit.Load() {
					for _, s := range shares[:3] {
						l.a.do("POST", "/v1/sys/unseal", map[string]string{"share": s}, nil)
					}
					l.a.do("PUT", "/v1/vault/stg-01/root", map[string]string{"value": "x", "kind": "password"}, nil)
				}
			})
		}
		time.Sleep(200 * time.Millisecond)
		l.stop()
		quit.Store(true)
		all.Wait()
		l.up()
		now := leads(t, list...)
		waitFor(t, "it follows", func() bool {
			v := l.cluster().View
			if v.Halted != "" {
				t.Fatalf("%s cannot follow after an ordinary stop: %s", l.name, v.Halted)
			}
			return v.Leader == now.name
		})
		waitFor(t, "all have the same", func() bool { return l.log() == now.log() })
		if l.sealed() {
			l.unsealsWith(shares)
		}
	}
}

// The same for work that the leader began and nobody waits for.
func TestClusterLateWork(t *testing.T) {
	list, _ := together(t, nil)
	l := leads(t, list...)
	l.stop()
	var st *storage.Store
	openStore = func(p string) (*storage.Store, error) { s, err := storage.Open(p); st = s; return s, err }
	l.up()
	openStore = storage.Open
	leads(t, list...)
	var n atomic.Int32
	var quit atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		for !quit.Load() {
			if st.Update(func(tx *storage.Tx) error { return tx.Put(storage.BucketSys, "late", []byte("{}")) }) == nil {
				n.Add(1)
			}
		}
	}()
	time.Sleep(200 * time.Millisecond)
	l.stop()
	quit.Store(true)
	<-done
	if n.Load() != 0 {
		t.Errorf("%d changes at one that does not lead", n.Load())
	}
	l.up()
	now := leads(t, list...)
	now.must("PUT", "/v1/vault/stg-01/root", map[string]string{"value": "eA==", "kind": "password"}, nil)
	waitFor(t, "it follows", func() bool { v := l.cluster().View; return v.Leader == now.name && l.log() == now.log() })
	if h := l.cluster().View.Halted; h != "" {
		t.Error(h)
	}
}

// That somebody wanted a second original is on record where the first one
// is, and so are the shares that were tried.
func TestClusterRefusedPromotionIsRecorded(t *testing.T) {
	list, shares := together(t, nil)
	a := leads(t, list...)
	f := list[0]
	if f == a {
		f = list[1]
	}
	if err := f.a.do("POST", "/v1/cluster/promote", map[string]any{"reason": "시험", "shares": shares[:3]}, nil); err == nil {
		t.Fatal("promoted beside one that leads")
	}
	waitFor(t, "it is on record", func() bool {
		return strings.Contains(a.log(), `"cluster.promote.refused"`) && strings.Contains(a.log(), "시험")
	})
	if strings.Contains(a.log(), shares[0]) {
		t.Error("the record holds a share")
	}
}

// The first one is taken out and comes back while another one leads, as
// people do it. There is one original all the time.
func TestClusterFounderComesBack(t *testing.T) {
	list, shares := together(t, nil)
	a := list[0]
	leads(t, list...)
	waitFor(t, "another one leads", func() bool {
		if v := leads(t, list...); v != a {
			return true
		}
		a.a.do("POST", "/v1/cluster/hand-over", map[string]any{}, nil)
		return false
	})
	b := leads(t, list[1:]...)
	waitFor(t, "it is out", func() bool { _, err := b.run([]string{"교체", "yes"}, "remove", a.name); return err == nil })
	b.bring(a, shares, "-discard")
	waitFor(t, "it follows", func() bool { return a.cluster().View.Leader == b.name && a.log() == b.log() })
	secret := map[string]string{"value": "QUFBQQ==", "kind": "password"}
	if err := a.a.do("PUT", "/v1/vault/stg-01/root", secret, nil); err == nil {
		t.Fatal("two originals")
	}
	b.must("PUT", "/v1/vault/stg-01/root", secret, nil)
}

// The only key node of a cluster keeps its own log when it gives up its
// keys, and that says so and why.
func TestClusterOnlyOneGivesUp(t *testing.T) {
	var own, theirs struct {
		Shares []string `json:"shares"`
	}
	alone := func(name string, shares any, list *[]string) *one {
		o := newOne(t, name, nil)
		o.must("POST", "/v1/sys/init", map[string]int{"shares": 5, "threshold": 3}, shares)
		o.unseal(*list)
		if text, err := o.run([]string{"x", "yes"}, "begin"); err != nil {
			t.Fatal(err, text)
		}
		leads(t, o)
		return o
	}
	a, b := alone("kms-kr-01", &own, &own.Shares), alone("kms-kr-08", &theirs, &theirs.Shares)
	text, err := b.run([]string{"노드 추가", "yes"}, "invite")
	if err != nil {
		t.Fatal(err, text)
	}
	code := codeIn.FindStringSubmatch(text)[1]
	if text, err := a.run([]string{"discard", "하나로 합침", "yes", code}, "join", "-discard", b.addr); err != nil {
		t.Fatal(err, text)
	}
	waitFor(t, "it is on record there", func() bool { return strings.Contains(b.log(), `"cluster.discard"`) })
	kept, err := filepath.Glob(filepath.Join(a.dir, "audit", "audit.log.*"))
	if err != nil || len(kept) != 1 {
		t.Fatalf("its own log: %v %v", kept, err)
	}
	if raw, err := os.ReadFile(kept[0]); err != nil || !strings.Contains(string(raw), `"cluster.discard"`) || !strings.Contains(string(raw), "하나로 합침") {
		t.Errorf("its own log does not say why: %v", err)
	}
}

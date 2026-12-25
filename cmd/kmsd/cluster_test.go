package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/audit"
)

// one is one of several key nodes of a test.
type one struct {
	t            *testing.T
	name, dir    string
	addr, config string
	a            *admin
	stop         func()
}

func newOne(t *testing.T, name string, more map[string]any) *one {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	o := &one{t: t, name: name, dir: t.TempDir(), addr: ln.Addr().String()}
	ln.Close()
	cfg := map[string]any{"region": "kr", "data_dir": filepath.Join(o.dir, "data"), "audit_dir": filepath.Join(o.dir, "audit"),
		"cluster": map[string]any{"name": name, "address": o.addr}}
	for k, v := range more {
		cfg[k] = v
	}
	o.config = writeConfig(t, cfg)
	o.up()
	return o
}

func (o *one) up() { o.t.Helper(); o.a, o.stop = start(o.t, o.config) }

func (o *one) must(method, path string, in, out any) {
	o.t.Helper()
	if err := o.a.do(method, path, in, out); err != nil {
		o.t.Fatalf("%s: %s %s: %v", o.name, method, path, err)
	}
}

func (o *one) unseal(shares []string) {
	o.t.Helper()
	for _, s := range shares[:3] {
		o.must("POST", "/v1/sys/unseal", map[string]string{"share": s}, nil)
	}
}

func (o *one) sealed() bool {
	var st status
	return o.a.do("GET", "/v1/sys/status", nil, &st) == nil && st.Sealed
}

func (o *one) cluster() (st api.ClusterStatus) {
	o.t.Helper()
	o.must("GET", "/v1/cluster", nil, &st)
	return st
}

func (o *one) run(in []string, args ...string) (string, error) {
	var out bytes.Buffer
	err := clusterCmd(o.a, args, piped(o.t, in...), &out)
	return out.String(), err
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(40 * time.Second); !f(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("still not: %s", what)
		}
	}
}

var codeIn = regexp.MustCompile(`Code: (\S+)`)

// together makes three key nodes that work as one, all of them unsealed.
func together(t *testing.T, more map[string]any) (list []*one, shares []string) {
	t.Helper()
	first := newOne(t, "kms-kr-01", more)
	var out struct {
		Shares []string `json:"shares"`
	}
	first.must("POST", "/v1/sys/init", map[string]int{"shares": 5, "threshold": 3}, &out)
	first.unseal(out.Shares)
	if text, err := first.run([]string{"한 대가 죽어도 계속되게", "yes"}, "begin"); err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if first.sealed() {
		t.Error("beginning a cluster sealed the key node")
	}
	waitFor(t, "the first one leads", func() bool { return first.cluster().View.Leader == first.name })
	list = append(list, first)
	for _, name := range []string{"kms-kr-02", "kms-kr-03"} {
		list = append(list, first.bring(newOne(t, name, more), out.Shares))
	}
	waitFor(t, "all three vote", func() bool {
		n := 0
		for _, m := range first.cluster().View.Members {
			if m.Voter && m.Status != nil && !m.Status.Sealed {
				n++
			}
		}
		return n == 3
	})
	return list, out.Shares
}

// bring lets another one join and unseals it.
func (o *one) bring(n *one, shares []string, flags ...string) *one {
	o.t.Helper()
	text, err := o.run([]string{"노드 추가", "yes"}, "invite")
	if err != nil {
		o.t.Fatalf("%v\n%s", err, text)
	}
	in := []string{codeIn.FindStringSubmatch(text)[1]}
	if len(flags) > 0 {
		in = append([]string{"discard", "고장 뒤 다시 참여"}, in...)
	}
	if text, err := n.run(in, append(append([]string{"join"}, flags...), o.addr)...); err != nil {
		o.t.Fatalf("%s: %v\n%s", n.name, err, text)
	}
	waitFor(o.t, n.name+" knows of the key shares", func() bool {
		var st status
		return n.a.do("GET", "/v1/sys/status", nil, &st) == nil && st.Initialized
	})
	n.unseal(shares)
	return n
}

func leads(t *testing.T, list ...*one) (l *one) {
	t.Helper()
	waitFor(t, "somebody leads", func() bool {
		for _, o := range list {
			// It answers for them only once it does the work.
			if o.a.do("GET", "/v1/sys/backup", nil, nil) == nil {
				l = o
				return true
			}
		}
		return false
	})
	return l
}

func secretOf(o *one, device string) (string, error) {
	var out struct{ Value string }
	err := o.a.do("GET", "/v1/vault/"+device+"/root", nil, &out)
	return out.Value, err
}

func TestClusterEndToEnd(t *testing.T) {
	list, shares := together(t, nil)
	a := leads(t, list...)
	secret := map[string]string{"value": "RGV2aWNlLXBhc3N3b3JkLTEh", "kind": "password"}
	a.must("PUT", "/v1/vault/stg-01/root", secret, nil)
	a.must("POST", "/v1/keys", map[string]string{"name": "app-1", "type": "aes256-gcm"}, nil)
	var rest []*one
	for _, o := range list {
		if o == a {
			continue
		}
		rest = append(rest, o)
		if err := o.a.do("PUT", "/v1/vault/stg-01/root", secret, nil); err == nil || !strings.Contains(err.Error(), a.name) {
			t.Errorf("%s, which does not lead, answered: %v", o.name, err)
		}
		if text, err := o.run(nil, "status"); err != nil || !strings.Contains(text, a.name+" leads; 3 of 3 are well") {
			t.Errorf("the status there: %v\n%s", err, text)
		}
	}
	if text, err := a.run(nil, "status"); err != nil || strings.Contains(text, "not that of the leader") || strings.Contains(text, "NOT ANSWER") {
		t.Errorf("the status: %v\n%s", err, text)
	}

	// The server that worked is gone.
	a.stop()
	b := leads(t, rest...)
	if v, err := secretOf(b, "stg-01"); err != nil || v != secret["value"] {
		t.Fatalf("at the one that took over: %q, %v", v, err)
	}
	b.must("POST", "/v1/keys", map[string]string{"name": "app-2", "type": "aes256-gcm"}, nil)
	b.must("PUT", "/v1/vault/stg-02/root", secret, nil)
	a.up()
	if !a.sealed() {
		t.Error("it came back unsealed")
	}
	a.unseal(shares)
	waitFor(t, "it is well again", func() bool { text, _ := b.run(nil, "status"); return strings.Contains(text, "3 of 3 are well") })

	// The lead goes back, on purpose.
	waitFor(t, "it can take over", func() bool { _, err := b.run(nil, "hand-over", a.name); return err == nil })
	waitFor(t, "it leads", func() bool { st := a.cluster(); return st.View.Full && st.View.Leader == a.name })
	if v, err := secretOf(a, "stg-02"); err != nil || v != secret["value"] {
		t.Fatalf("at the one that is back: %q, %v", v, err)
	}

	// Sealed, it is of no use, and one that is open takes over.
	a.must("POST", "/v1/sys/seal", nil, nil)
	b = leads(t, rest...)
	a.unseal(shares)

	// All of them hold one and the same log.
	for _, o := range list {
		o.stop()
	}
	var logs [][]byte
	for _, o := range list {
		raw, err := os.ReadFile(filepath.Join(o.dir, "audit", "audit.log"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := audit.Verify(bytes.NewReader(raw), nil); err != nil {
			t.Errorf("the log of %s: %v", o.name, err)
		}
		logs = append(logs, raw)
	}
	short := min(len(logs[0]), len(logs[1]), len(logs[2]))
	if !bytes.Equal(logs[0][:short], logs[1][:short]) || !bytes.Equal(logs[0][:short], logs[2][:short]) {
		t.Error("the logs are not the same")
	}
	for _, action := range []string{"cluster.begin", "cluster.invite", "cluster.join", "cluster.member.vote", "cluster.leader", "cluster.hand-over", "sys.seal"} {
		if !bytes.Contains(logs[0], []byte(`"`+action+`"`)) {
			t.Errorf("%s is not on record", action)
		}
	}
	if !bytes.Contains(logs[0], []byte(`"source":"kms-kr-02 admin socket"`)) {
		t.Error("the record of unsealing the second one does not say where it was")
	}
	if n := bytes.Count(logs[0], []byte(`"action":"sys.unseal","`)); n < 5 {
		t.Errorf("%d unseals are on record", n)
	}

	// None of them runs by itself, or is put back from a backup.
	cfg, err := loadConfig(a.config)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Cluster = nil
	if err := serve(t.Context(), cfg, nil); err == nil || !strings.Contains(err.Error(), "in a cluster") {
		t.Errorf("without its part of the configuration: %v", err)
	}
}

func TestClusterCommands(t *testing.T) {
	plain := &one{t: t, name: "plain", dir: t.TempDir()}
	plain.config = writeConfig(t, map[string]any{"region": "kr", "data_dir": filepath.Join(plain.dir, "data")})
	plain.up()
	for _, args := range [][]string{{"begin"}, {"invite"}, {"join", "10.0.0.1:8201"}, {"remove", "x"}, {"hand-over"}} {
		if _, err := plain.run([]string{"x", "yes", "x"}, args...); err == nil || !strings.Contains(err.Error(), "configuration") {
			t.Errorf("%v on a key node that is by itself: %v", args, err)
		}
	}
	if text, err := plain.run(nil, "status"); err != nil || !strings.Contains(text, "none") {
		t.Errorf("%v\n%s", err, text)
	}
	list, shares := together(t, nil)
	a := leads(t, list...)
	if _, err := a.run([]string{"x", "yes"}, "begin"); err == nil {
		t.Error("a cluster was begun twice")
	}
	if _, err := a.run([]string{"노드 추가", "no"}, "invite"); err == nil {
		t.Error("a code was made although nobody said yes")
	}
	if _, err := a.run([]string{"", "yes"}, "invite"); err == nil {
		t.Error("a code was made without a reason")
	}
	if _, err := a.run([]string{"그냥", "yes"}, "remove", a.name); err == nil {
		t.Error("the one that leads was taken out")
	}
	// One with keys of its own does not give them up unasked.
	own := newOne(t, "kms-kr-04", nil)
	var its struct {
		Shares []string `json:"shares"`
	}
	own.must("POST", "/v1/sys/init", map[string]int{"shares": 5, "threshold": 3}, &its)
	text, err := a.run([]string{"노드 추가", "yes"}, "invite")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(text, "Code: ") != 1 || !strings.Contains(text, "kmsd cluster join "+a.addr) {
		t.Errorf("the invitation:\n%s", text)
	}
	code := codeIn.FindStringSubmatch(text)[1]
	if _, err := own.run([]string{code}, "join", a.addr); err == nil || !strings.Contains(err.Error(), "keys of its own") {
		t.Errorf("it joined and lost its keys: %v", err)
	}
	if _, err := own.run([]string{"yes", code}, "join", "-discard", a.addr); err == nil {
		t.Error("its keys were given up on a yes")
	}
	if _, err := own.run([]string{"discard", "하나로 합침", "yes", code}, "join", "-discard", a.addr); err == nil || !strings.Contains(err.Error(), "sealed") {
		t.Errorf("a sealed key node gave up its keys: %v", err)
	}
	own.unseal(its.Shares)
	if _, err := own.run([]string{"discard", " ", "yes", code}, "join", "-discard", a.addr); err == nil {
		t.Error("its keys were given up without a reason")
	}
	if text, err := own.run([]string{"discard", "하나로 합침", "yes", code}, "join", "-discard", a.addr); err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	// It is the last thing in its own log, which is kept, and in the log of
	// the cluster.
	waitFor(t, "it is on record that it gave up its keys", func() bool { return strings.Contains(a.log(), `"cluster.discard"`) })
	kept, err := filepath.Glob(filepath.Join(own.dir, "audit", "audit.log.*"))
	if err != nil || len(kept) != 1 {
		t.Fatalf("its own log: %v %v", kept, err)
	}
	if raw, err := os.ReadFile(kept[0]); err != nil || !strings.Contains(string(raw), `"cluster.discard"`) || !strings.Contains(string(raw), "하나로 합침") {
		t.Errorf("its own log does not say why: %v", err)
	}
	own.unsealsWith(shares)
	// Taken out, it says so and does nothing.
	if _, err := a.run([]string{"교체", "yes"}, "remove", own.name); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "it knows", func() bool { text, _ := own.run(nil, "status"); return strings.Contains(text, "was taken out") })
	if err := own.a.do("GET", "/v1/keys", nil, nil); err == nil {
		t.Error("one that was taken out works")
	}
	// And comes back.
	a.bring(own, shares, "-discard")
	waitFor(t, "it is one of them again", func() bool { text, _ := own.run(nil, "status"); return strings.Contains(text, "3 of 3 are well") })
}

func (o *one) unsealsWith(shares []string) {
	o.t.Helper()
	waitFor(o.t, o.name+" opens with the key shares of the cluster", func() bool {
		for i, s := range shares[:3] {
			if err := o.a.do("POST", "/v1/sys/unseal", map[string]string{"share": s}, nil); err != nil {
				if i > 0 {
					o.t.Log(err)
				}
				return false
			}
		}
		return !o.sealed()
	})
}

// Whatever is in the middle of the work when a leader goes down either
// happened or did not, and nothing that was answered is lost.
func TestClusterLosesNothing(t *testing.T) {
	list, shares := together(t, nil)
	done := map[string]bool{}
	for round := range 3 {
		a := leads(t, list...)
		quit := make(chan struct{})
		result := make(chan []string)
		go func() {
			var ok []string
			for i := 0; ; i++ {
				select {
				case <-quit:
					result <- ok
					return
				default:
				}
				name := fmt.Sprintf("r%d-%d", round, i)
				if a.a.do("PUT", "/v1/vault/"+name+"/root", map[string]string{"value": "eA==", "kind": "password"}, nil) != nil {
					<-quit
					result <- ok
					return
				}
				ok = append(ok, name)
			}
		}()
		time.Sleep(400 * time.Millisecond)
		a.stop()
		close(quit)
		for _, n := range <-result {
			done[n] = true
		}
		var rest []*one
		for _, o := range list {
			if o != a {
				rest = append(rest, o)
			}
		}
		b := leads(t, rest...)
		for n := range done {
			if _, err := secretOf(b, n); err != nil {
				t.Fatalf("%s was answered and is lost: %v", n, err)
			}
		}
		a.up()
		a.unseal(shares)
		waitFor(t, "all are well", func() bool { text, _ := b.run(nil, "status"); return strings.Contains(text, "3 of 3 are well") })
	}
	if len(done) < 10 {
		t.Errorf("only %d changes were made; the test shows little", len(done))
	}
	t.Logf("%d changes, none lost", len(done))
}

// All but one are gone for good. Three people with key shares make what is
// left the original, and it is one key node like any other.
func TestClusterPromotion(t *testing.T) {
	list, shares := together(t, nil)
	a := leads(t, list...)
	text, err := a.run([]string{"예비", "yes"}, "invite", "-standby")
	if err != nil {
		t.Fatal(err)
	}
	s := newOne(t, "kms-us-01", nil)
	if text, err := s.run([]string{codeIn.FindStringSubmatch(text)[1]}, "join", a.addr); err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	secret := map[string]string{"value": "RGV2aWNlLXBhc3N3b3JkLTEh", "kind": "password"}
	a.must("PUT", "/v1/vault/stg-01/root", secret, nil)
	waitFor(t, "the standby is up to date", func() bool {
		var most, its uint64
		for _, m := range a.cluster().View.Members {
			if m.Status != nil {
				most = max(most, m.Status.Applied)
				if m.Name == s.name {
					its = m.Status.Applied
				}
			}
		}
		return its > 0 && its == most
	})
	in := func(reason, yes string, list ...string) []string { return append([]string{reason, yes}, list...) }
	if _, err := s.run(in("x", "promote", shares[:3]...), "promote"); err == nil || !strings.Contains(err.Error(), a.name+" leads") {
		t.Errorf("promoted beside one that leads: %v", err)
	}
	// Two are gone, one is there: nobody leads, and it is seen that one is.
	var last *one
	for _, o := range list {
		if o != a && last == nil {
			last = o
			continue
		}
		o.stop()
	}
	waitFor(t, "nobody leads", func() bool { return s.cluster().View.Leader == "" })
	if _, err := s.run(in("x", "promote", shares[:3]...), "promote"); err == nil || !strings.Contains(err.Error(), last.name) {
		t.Errorf("promoted beside one that is there: %v", err)
	}
	last.stop()
	for name, x := range map[string][]string{
		"no reason": in("", "promote", shares[:3]...), "not said": in("화재", "yes", shares[:3]...),
		"too few": in("화재", "promote", shares[0], shares[1], ""), "one twice": in("화재", "promote", shares[0], shares[1], shares[1]),
	} {
		if _, err := s.run(x, "promote"); err == nil || s.cluster().View.Leader != "" {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The power goes just after it was begun. It takes the same people once
	// more then.
	s.stop()
	db, err := bolt.Open(filepath.Join(s.dir, "data", "cluster.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte("meta")).Put([]byte("promote"), []byte(`{"event":{"Actor":"root","Action":"cluster.promote","Outcome":"ok","Detail":{"reason":"주 리전 침수"}},"at":"2026-12-25T10:00:00Z"}`))
	}), db.Close()); err != nil {
		t.Fatal(err)
	}
	s.up()
	waitFor(t, "it says so", func() bool {
		return strings.Contains(s.cluster().View.Halted, "order it once more with \"kmsd cluster promote\"")
	})
	if s.a.do("GET", "/v1/keys", nil, nil) == nil {
		t.Error("it works although it was broken off")
	}
	var text2 string
	waitFor(t, "the others are not seen any more", func() bool {
		text2, err = s.run(in("주 리전 화재", "promote", shares[2:]...), "promote")
		return err == nil
	})
	if !strings.Contains(text2, "is the original now") || strings.Contains(text2, shares[2]) {
		t.Errorf("%s", text2)
	}
	if v, err := secretOf(s, "stg-01"); err != nil || v != secret["value"] {
		t.Fatalf("%q, %v", v, err)
	}
	s.must("POST", "/v1/keys", map[string]string{"name": "app-9", "type": "aes256-gcm"}, nil)
	if text, err := s.run(nil, "status"); err != nil || !strings.Contains(text, "it takes three to go on") {
		t.Errorf("%v\n%s", err, text)
	}
	// One of before is let in again, and gives up what it had.
	last.up()
	s.bring(last, shares, "-discard")
	waitFor(t, "it is one of them", func() bool { v := last.cluster().View; return v.Leader == s.name && len(v.Members) == 2 })
	if _, err := last.run(nil, "status"); err != nil || last.sealed() {
		t.Errorf("it is sealed, or says nothing: %v", err)
	}
	s.stop()
	raw, err := os.ReadFile(filepath.Join(s.dir, "audit", "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := audit.Verify(bytes.NewReader(raw), nil); err != nil {
		t.Error(err)
	}
	if n := bytes.Count(raw, []byte(`"cluster.promote.unfinished"`)); n != 1 || !bytes.Contains(raw, []byte("주 리전 침수")) {
		t.Errorf("that it was broken off is on record %d times", n)
	}
	if !bytes.Contains(raw, []byte(`"shares":"3,4,5"`)) || !bytes.Contains(raw, []byte("주 리전 화재")) || bytes.Contains(raw, []byte(shares[3])) {
		t.Error("the record of it is not as it should be")
	}
}

// The last line of the log was cut short when the machine went down. The
// others have it, and that it happened is on record.
func TestClusterTornLine(t *testing.T) {
	list, _ := together(t, nil)
	a := leads(t, list...)
	b := list[1]
	if b == a {
		b = list[2]
	}
	b.stop()
	path := filepath.Join(b.dir, "audit", "audit.log")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw[:len(raw)-20], 0o600); err != nil {
		t.Fatal(err)
	}
	b.up()
	waitFor(t, "it is on record", func() bool {
		raw, _ := os.ReadFile(filepath.Join(a.dir, "audit", "audit.log"))
		return bytes.Contains(raw, []byte(`"audit.recovered"`))
	})
	waitFor(t, "both logs are the same", func() bool {
		x, _ := os.ReadFile(filepath.Join(a.dir, "audit", "audit.log"))
		y, _ := os.ReadFile(path)
		return bytes.Equal(x, y)
	})
}

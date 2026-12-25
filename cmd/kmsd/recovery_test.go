package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/depot"
)

// standby runs a recovery server on this machine.
func standby(t *testing.T, dir, addr string) (own depot.Own, at string, stop func()) {
	t.Helper()
	d, err := depot.Open(depot.Config{Dir: dir, Keep: depot.DefaultKeep, MinFree: 1, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	if own, err = depot.LoadOwn(dir, "recovery-1"); err != nil {
		t.Fatal(err)
	}
	srv, err := depot.NewServer(d, own, "recovery-1")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); srv.Serve(ctx, ln) }()
	stopped := false
	stop = func() {
		if !stopped {
			stopped = true
			cancel()
			<-done
			d.Close()
		}
	}
	t.Cleanup(stop)
	return own, ln.Addr().String(), stop
}

// The key node's disk is gone, all of it, and another key node is put
// together from what the recovery server has.
func TestRecoveryEndToEnd(t *testing.T) {
	dir := t.TempDir()
	config := writeConfig(t, map[string]any{"region": "kr", "data_dir": filepath.Join(dir, "data"), "audit_dir": filepath.Join(dir, "audit")})
	a, stop := start(t, config)
	var out struct {
		Shares []string `json:"shares"`
	}
	if err := a.do("POST", "/v1/sys/init", map[string]int{"shares": 5, "threshold": 3}, &out); err != nil {
		t.Fatal(err)
	}
	unseal := func(a *admin) {
		t.Helper()
		for _, s := range out.Shares[:3] {
			if err := a.do("POST", "/v1/sys/unseal", map[string]string{"share": s}, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	unseal(a)
	secret := map[string]string{"value": "RGV2aWNlLXBhc3N3b3JkLTEh", "kind": "password"}
	put := func(a *admin, device string) {
		t.Helper()
		if err := a.do("PUT", "/v1/vault/"+device+"/root", secret, nil); err != nil {
			t.Fatal(err)
		}
	}
	put(a, "stg-01")

	there := filepath.Join(dir, "there")
	own, addr, stopThere := standby(t, there, "127.0.0.1:0")
	code, _, err := depot.NewPairing(there, own, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var said bytes.Buffer
	if err := recoveryServer(a, []string{"off"}, piped(t, "x", "yes"), &said); err == nil {
		t.Fatal("taken out of use, and none was set")
	}
	for name, in := range map[string][]string{"no": {code.String(), "x", "no"}, "another code": {strings.Repeat("A", len(code.String())), "x", "yes"}} {
		if err := recoveryServer(a, []string{"set", addr}, piped(t, in...), &said); err == nil {
			t.Fatalf("%s: set", name)
		}
	}
	if err := recoveryServer(a, []string{"set", addr}, piped(t, code.String(), "디스크 고장 대비", "yes"), &said); err != nil {
		t.Fatalf("%v\n%s", err, said.String())
	}
	if !strings.Contains(said.String(), "It is there.") || strings.Contains(said.String(), code.String()) {
		t.Errorf("setting it said:\n%s", said.String())
	}

	// All of this happens after the whole copy.
	put(a, "stg-02")
	if err := a.do("POST", "/v1/keys", map[string]string{"name": "app-1", "type": "aes256-gcm"}, nil); err != nil {
		t.Fatal(err)
	}
	status := func() string {
		t.Helper()
		said.Reset()
		if err := recoveryServer(a, []string{"status"}, piped(t), &said); err != nil {
			t.Fatal(err)
		}
		return said.String()
	}
	waits := func(what string, a *admin, ok func(api.RecoveryStatus) bool) {
		t.Helper()
		var last api.RecoveryStatus
		for range 300 {
			var st api.RecoveryStatus
			if err := a.do("GET", "/v1/recovery", nil, &st); err != nil {
				t.Fatal(err)
			}
			if last = st; ok(st) {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("still not: %s: %+v", what, last)
	}
	all := func(st api.RecoveryStatus) bool { return st.Linked && st.Waiting == 0 && st.Problem == "" }
	waits("everything is there", a, all)
	if text := status(); !strings.Contains(text, "recovery-1 ("+addr+")") || !strings.Contains(text, "it has everything") {
		t.Errorf("the status:\n%s", text)
	}

	// While it is away no key is made, and passwords are changed all the
	// same.
	stopThere()
	if err := a.do("POST", "/v1/keys", map[string]string{"name": "app-2", "type": "aes256-gcm"}, nil); err == nil || !strings.Contains(err.Error(), "recovery server") {
		t.Fatalf("a key that is only here: %v", err)
	}
	put(a, "stg-03")
	waits("it is noticed", a, func(st api.RecoveryStatus) bool { return st.Confirm != "" && st.Waiting > 0 })
	if text := status(); !strings.Contains(text, "only here") || !strings.Contains(text, "no key can be made") {
		t.Errorf("the status while it is away:\n%s", text)
	}
	_, _, stopThere = standby(t, there, addr)
	waits("it has caught up", a, all)
	stop()

	// Everything the key node had is gone.
	for _, d := range []string{"data", "audit"} {
		if err := os.RemoveAll(filepath.Join(dir, d)); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil { // the package makes them
			t.Fatal(err)
		}
	}
	file := filepath.Join(dir, "kr.recovery")
	f, err := os.OpenFile(file, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := depot.Export(f, there, "", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	said.Reset()
	if err := restore([]string{"-config", config, "-check", file}, piped(t, out.Shares[1:4]...), &said); err != nil {
		t.Fatalf("a drill: %v\n%s", err, said.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "data", "kms.db")); err == nil {
		t.Fatal("the drill left a store")
	}
	if err := restore([]string{"-config", config, file}, piped(t, out.Shares[1:4]...), &said); err != nil {
		t.Fatalf("%v\n%s", err, said.String())
	}
	if text := said.String(); !strings.Contains(text, "goes on until") || !strings.Contains(text, "goes on sending to its recovery server") {
		t.Errorf("the restore said:\n%s", text)
	}

	a, stop = start(t, config)
	unseal(a)
	for _, device := range []string{"stg-01", "stg-02", "stg-03"} {
		var got struct {
			Value string `json:"value"`
		}
		if err := a.do("GET", "/v1/vault/"+device+"/root?reason=test", nil, &got); err != nil || got.Value != secret["value"] {
			t.Errorf("%s after the restore: %+v %v", device, got, err)
		}
	}
	if err := a.do("GET", "/v1/keys/app-1", nil, nil); err != nil {
		t.Errorf("the key: %v", err)
	}
	waits("the new key node sends", a, func(st api.RecoveryStatus) bool { return all(st) && !st.Copy.IsZero() })
	if err := recoveryServer(a, []string{"off"}, piped(t, "서버 반납", "yes"), &said); err != nil {
		t.Fatal(err)
	}
	if text := status(); !strings.Contains(text, "none") {
		t.Errorf("the status after that:\n%s", text)
	}
	stopThere()
	if err := a.do("POST", "/v1/keys", map[string]string{"name": "app-3", "type": "aes256-gcm"}, nil); err != nil {
		t.Errorf("a key without a recovery server: %v", err)
	}
	stop()
}

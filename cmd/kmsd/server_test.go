package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// The disk does not confirm a change. The key node stops by itself, with
// an error, so that systemd starts it again: it comes up sealed, and goes
// by what is on the disk.
func TestTheKeyNodeStopsInDoubt(t *testing.T) {
	defer func(f func(string) (*storage.Store, error)) { openStore = f }(openStore)
	var broken atomic.Bool
	openStore = func(path string) (*storage.Store, error) {
		s, err := storage.Open(path)
		if err == nil {
			s.SetCommit(func(commit func() error) error {
				err := commit()
				if err == nil && broken.Load() {
					err = errors.New("input/output error")
				}
				return err
			})
		}
		return s, err
	}
	dir := t.TempDir()
	config := writeConfig(t, map[string]any{"region": "kr", "data_dir": dir})
	cfg, err := loadConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() { done <- serve(context.Background(), cfg, ready) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	}
	a, err := newAdmin("", config)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Shares []string `json:"shares"`
	}
	if err := a.do("POST", "/v1/sys/init", map[string]int{"shares": 3, "threshold": 2}, &out); err != nil {
		t.Fatal(err)
	}
	unseal := func(a *admin) {
		t.Helper()
		for _, s := range out.Shares[:2] {
			if err := a.do("POST", "/v1/sys/unseal", map[string]string{"share": s}, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	unseal(a)
	broken.Store(true)
	secret := map[string]string{"value": "RGV2aWNlLXBhc3N3b3JkLTEh", "kind": "password"}
	// The answer may be lost, the key node being on its way out. It is
	// never "done".
	if err := a.do("PUT", "/v1/vault/stg-01/root", secret, nil); err == nil {
		t.Fatal("a change in doubt was called done")
	}
	select {
	case err := <-done:
		if !errors.Is(err, storage.ErrInDoubt) {
			t.Fatalf("it stopped with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("it goes on")
	}
	log, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil || !strings.Contains(string(log), `"action":"sys.store.in-doubt"`) {
		t.Fatalf("not on record: %v", err)
	}
	if _, err := audit.Verify(strings.NewReader(string(log)), nil); err != nil {
		t.Fatalf("the audit log: %v", err)
	}

	broken.Store(false)
	a, _ = start(t, config)
	var st status
	if err := a.do("GET", "/v1/sys/status", nil, &st); err != nil || !st.Sealed {
		t.Fatalf("it comes back with %+v: %v", st, err)
	}
	unseal(a)
	if err := a.do("PUT", "/v1/vault/stg-01/root", secret, nil); err != nil {
		t.Fatal(err)
	}
}

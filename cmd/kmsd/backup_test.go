package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/backup"
)

// start runs a key node and returns its admin socket's client and what
// stops it.
func start(t *testing.T, config string) (*admin, func()) {
	t.Helper()
	cfg, err := loadConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() { done <- serve(ctx, cfg, ready) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("serve stopped early: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not come up")
	}
	a, err := newAdmin("", config)
	if err != nil {
		t.Fatal(err)
	}
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	}
	t.Cleanup(stop)
	return a, stop
}

// piped is what somebody types at a terminal.
func piped(t *testing.T, in ...string) *lines {
	t.Helper()
	f, err := os.Open(os.DevNull) // not a terminal, so it is read as it is
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return &lines{f, bufio.NewReader(strings.NewReader(strings.Join(in, "\n") + "\n"))}
}

func TestBackupAndRestoreEndToEnd(t *testing.T) {
	dir := t.TempDir()
	backups := filepath.Join(dir, "backups")
	if err := os.Mkdir(backups, 0o700); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(dir, "data")
	config := writeConfig(t, map[string]any{"region": "kr", "data_dir": data, "audit_dir": filepath.Join(dir, "audit"),
		"backup": map[string]any{"dir": backups}})
	a, stop := start(t, config)
	if err := cmdBackup(a, nil); err == nil {
		t.Fatal("a backup of a key node that is not initialized")
	}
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
	if err := a.do("PUT", "/v1/vault/stg-01/root", secret, nil); err != nil {
		t.Fatal(err)
	}
	if err := cmdBackup(a, nil); err != nil {
		t.Fatal(err)
	}
	if err := cmdStatus(a, nil); err != nil {
		t.Fatal(err)
	}
	made, err := filepath.Glob(filepath.Join(backups, "*.backup"))
	if err != nil || len(made) != 1 {
		t.Fatalf("the backups: %v %v", made, err)
	}
	// Something that is lost with the disk.
	if err := a.do("PUT", "/v1/vault/stg-02/root", secret, nil); err != nil {
		t.Fatal(err)
	}

	var said bytes.Buffer
	if err := restore([]string{"-config", config, "-check", made[0]}, piped(t, out.Shares[2:5]...), &said); err != nil {
		t.Fatalf("a drill beside the running key node: %v", err)
	}
	if !strings.Contains(said.String(), "The backup is good") {
		t.Errorf("the drill said:\n%s", said.String())
	}
	stop()
	if err := restore([]string{"-config", config, made[0]}, piped(t, out.Shares...), &said); !errors.Is(err, backup.ErrInPlace) {
		t.Fatalf("over a key node with keys: %v", err)
	}

	// The disk of the store breaks. The audit log is on another one.
	if err := os.Remove(filepath.Join(data, "kms.db")); err != nil {
		t.Fatal(err)
	}
	for name, in := range map[string][]string{
		"nothing typed":        {""},
		"no share":             {"hello", "hello", "hello"},
		"the same share twice": {out.Shares[0], out.Shares[0], out.Shares[1]},
	} {
		if err := restore([]string{"-config", config, made[0]}, piped(t, in...), &said); err == nil {
			t.Fatalf("%s: restored", name)
		}
	}
	said.Reset()
	if err := restore([]string{"-config", config, made[0]}, piped(t, out.Shares[1:4]...), &said); err != nil {
		t.Fatal(err)
	}
	if text := said.String(); !strings.Contains(text, "NOT in what was restored") || !strings.Contains(text, "vault.put") || !strings.Contains(text, "stg-02") {
		t.Errorf("what was lost is not said:\n%s", text)
	}
	for _, s := range out.Shares {
		if strings.Contains(said.String(), s) {
			t.Fatal("a key share was printed")
		}
	}

	a, stop = start(t, config)
	unseal(a)
	var got struct {
		Value string `json:"value"`
	}
	if err := a.do("GET", "/v1/vault/stg-01/root?reason=test", nil, &got); err != nil || got.Value != secret["value"] {
		t.Fatalf("the vault after the restore: %+v %v", got, err)
	}
	if err := a.do("GET", "/v1/vault/stg-02/root?reason=test", nil, &got); err == nil {
		t.Error("what was not in the backup is there")
	}
	stop()
}

func TestBackupConfigIsChecked(t *testing.T) {
	base := func(b any) string {
		return writeConfig(t, map[string]any{"region": "kr", "data_dir": "/x", "backup": b})
	}
	cfg, err := loadConfig(base(map[string]any{"dir": "/b"}))
	if err != nil || cfg.Backup.At != "02:00" || *cfg.Backup.Keep != 30 {
		t.Fatalf("defaults: %+v %v", cfg, err)
	}
	if cfg, err := loadConfig(base(map[string]any{"dir": "/b", "keep": 0})); err != nil || *cfg.Backup.Keep != 0 {
		t.Fatalf("keep all: %+v %v", cfg, err)
	}
	for name, b := range map[string]any{
		"no directory": map[string]any{}, "relative": map[string]any{"dir": "b"}, "no time": map[string]any{"dir": "/b", "at": "25:00"},
		"negative": map[string]any{"dir": "/b", "keep": -1}, "unknown": map[string]any{"dir": "/b", "kep": 1},
	} {
		if _, err := loadConfig(base(b)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

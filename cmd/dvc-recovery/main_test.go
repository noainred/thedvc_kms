package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/identity"
)

func writeConfig(t *testing.T, v map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "dvc-recovery.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConfigIsChecked(t *testing.T) {
	good := func() map[string]any {
		return map[string]any{"name": "recovery-1", "listen": ":8300", "dir": "/var/lib/dvc-recovery"}
	}
	cfg, err := loadConfig(writeConfig(t, good()))
	if err != nil || *cfg.KeepDays != 30 || *cfg.MinFreeMiB != 1024 {
		t.Fatalf("%+v %v", cfg, err)
	}
	for name, change := range map[string]func(map[string]any){
		"no name":                  func(m map[string]any) { delete(m, "name") },
		"a name with a line break": func(m map[string]any) { m["name"] = "a\nb" },
		"no directory":             func(m map[string]any) { delete(m, "dir") },
		"a relative directory":     func(m map[string]any) { m["dir"] = "data" },
		"no port":                  func(m map[string]any) { m["listen"] = "10.0.0.1" },
		"the port by name":         func(m map[string]any) { m["listen"] = ":https" },
		"days below nothing":       func(m map[string]any) { m["keep_days"] = -1 },
		"a disk that may fill up":  func(m map[string]any) { m["min_free_mib"] = 0 },
		"a misspelt setting":       func(m map[string]any) { m["keep_day"] = 30 },
		"a relative socket":        func(m map[string]any) { m["status_socket"] = "status.sock" },
	} {
		m := good()
		change(m)
		if _, err := loadConfig(writeConfig(t, m)); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if _, err := loadConfig("../../configs/dvc-recovery.example.json"); err != nil {
		t.Errorf("the example: %v", err)
	}
	keep := good()
	keep["keep_days"] = 0
	if cfg, err := loadConfig(writeConfig(t, keep)); err != nil || *cfg.KeepDays != 0 {
		t.Errorf("keeping everything: %+v %v", cfg, err)
	}
}

// What it does before there is a key node: it starts, says so, and gives
// out a code that is not in its directory.
func TestCommands(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(t.TempDir(), "s")
	config := writeConfig(t, map[string]any{"name": "recovery-1", "listen": "127.0.0.1:18300", "dir": dir, "status_socket": sock, "min_free_mib": 100})
	do := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := run(args[0], append([]string{"-config", config}, args[1:]...), &out)
		return out.String(), err
	}
	if out, err := do("check"); err != nil || !strings.Contains(out, "keeping 30 days") {
		t.Fatalf("%v\n%s", err, out)
	}
	cfg, err := loadConfig(config)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Listen = "127.0.0.1:0"
	ctx, stop := context.WithCancel(context.Background())
	ready, done := make(chan string, 1), make(chan error, 1)
	go func() { done <- serve(ctx, cfg, ready) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("it stopped early: %v", err)
	}
	if err := serve(ctx, cfg, nil); err == nil {
		t.Error("two serve the same directory")
	}
	c := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	res, err := c.Get("http://x/v1/sys/status")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if strings.TrimSpace(string(raw)) != `{"version":"dev"}` {
		t.Errorf("the installer hears %s", raw)
	}

	if out, err := do("status"); err != nil || !strings.Contains(out, "No key node is paired") || !strings.Contains(out, "nothing can be restored") {
		t.Errorf("%v\n%s", err, out)
	}
	out, err := do("pair")
	if err != nil {
		t.Fatal(err)
	}
	code := regexp.MustCompile(`(?m)^[A-Z2-7]{6}(-[A-Z2-7]{1,6})+$`).FindString(out)
	pc, err := identity.ParsePairCode(code)
	if err != nil || !strings.Contains(out, "kmsd recovery set recovery-1:18300") {
		t.Fatalf("%v\n%s", err, out)
	}
	if err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if bytes.Contains(b, []byte(code)) || bytes.Contains(b, pc.Secret[:]) {
			t.Errorf("the code is in %s", path)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "x")
	if out, err := do("export", file); err == nil {
		t.Errorf("something was written of nothing:\n%s", out)
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("a file was left")
	}
	if err := os.WriteFile(file, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := do("export", file); err == nil {
		t.Error("a file that is there was written over")
	}
	if b, _ := os.ReadFile(file); string(b) != "mine" {
		t.Errorf("it now holds %q", b)
	}
	for _, args := range [][]string{{"export"}, {"export", "-before", "yesterday", file + "2"}, {"status", "now"}, {"pair", "-stream", "a"}} {
		if _, err := do(args...); err == nil {
			t.Errorf("%v: done", args)
		}
	}
	if out, err := do("verify"); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
	stop()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

func TestParseTime(t *testing.T) {
	want := time.Date(2026, 12, 25, 14, 30, 0, 0, time.Local)
	for _, s := range []string{"2026-12-25 14:30", "2026-12-25 14:30:00", "2026-12-25T14:30:00", want.Format(time.RFC3339)} {
		if got, err := parseTime(s); err != nil || !got.Equal(want) {
			t.Errorf("%q: %v %v", s, got, err)
		}
	}
	for _, s := range []string{"", "14:30", "25.12.2026", "2026-13-01 00:00"} {
		if got, err := parseTime(s); err == nil {
			t.Errorf("%q: %v", s, got)
		}
	}
}

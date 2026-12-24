package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/noainred/thedvc_kms/internal/release"
	rt "github.com/noainred/thedvc_kms/internal/release/releasetest"
)

// site is one server as the installer sees it: an installation directory,
// a pinned key, and a stand-in key node that answers on an admin socket
// with the version found behind the "current" link.
type site struct {
	t      *testing.T
	dir    string
	config string
	answer func() string
}

func newSite(t *testing.T) (*site, func(version string) rt.Files) {
	t.Helper()
	dir := t.TempDir()
	root := filepath.Join(dir, "opt")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	pub, priv := rt.Key(t)
	keys, _ := json.Marshal(map[string]any{"keys": []map[string]any{{"id": release.KeyID(pub), "public_key": []byte(pub)}}})
	keysFile := filepath.Join(dir, "release-keys.json")
	if err := os.WriteFile(keysFile, keys, 0o644); err != nil {
		t.Fatal(err)
	}
	s := &site{t: t, dir: dir}
	s.answer = func() string {
		raw, _ := os.ReadFile(filepath.Join(root, "current", "VERSION"))
		return strings.TrimSpace(string(raw))
	}
	socket := filepath.Join(dir, "admin.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/sys/status", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"sealed": true, "version": s.answer()})
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	cfg, _ := json.Marshal(map[string]any{
		"root": root, "trusted_keys": keysFile,
		"audit_log": filepath.Join(dir, "log", "audit.log"),
		// The test binary, asked to run no test, is a command that
		// exists everywhere and exits 0.
		"restart":      []string{os.Args[0], "-test.run=^$"},
		"admin_socket": socket, "health_timeout_seconds": 5,
	})
	s.config = filepath.Join(dir, "upgrade.json")
	if err := os.WriteFile(s.config, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	incoming := filepath.Join(dir, "incoming")
	os.Mkdir(incoming, 0o755)
	return s, func(version string) rt.Files {
		return rt.Write(t, incoming, version, rt.Plain(t, version), nil, priv)
	}
}

func (s *site) run(args ...string) (string, error) {
	var out bytes.Buffer
	err := run(context.Background(), append(args, "-config", s.config), &out)
	return out.String(), err
}

func TestInstallVerifyRollback(t *testing.T) {
	s, make := newSite(t)
	a, b := make("1.4.2"), make("1.5.0")

	out, err := s.run("verify", "-manifest", a.Manifest, "-sig", a.Signatures, "-bundle", a.Bundle)
	if err != nil || !strings.Contains(out, "release 1.4.2: signature valid") {
		t.Fatalf("verify: %q, %v", out, err)
	}
	if out, err := s.run("status"); err != nil || !strings.Contains(out, "installed      none") {
		t.Fatalf("status after verify: %q, %v", out, err)
	}
	for _, f := range []rt.Files{a, b} {
		if out, err := s.run("install", "-manifest", f.Manifest, "-sig", f.Signatures, "-bundle", f.Bundle); err != nil {
			t.Fatalf("install: %q, %v", out, err)
		}
	}
	out, err = s.run("status")
	if err != nil || !strings.Contains(out, "installed      1.5.0") || !strings.Contains(out, "kept           1.4.2") {
		t.Fatalf("status: %q, %v", out, err)
	}
	if out, err := s.run("install", "-manifest", a.Manifest, "-sig", a.Signatures, "-bundle", a.Bundle); err == nil {
		t.Fatalf("an older release was installed: %q", out)
	}
	if out, err := s.run("rollback"); err != nil || !strings.Contains(out, "now running 1.4.2 (was 1.5.0)") {
		t.Fatalf("rollback: %q, %v", out, err)
	}
	if got := s.answer(); got != "1.4.2" {
		t.Fatalf("the link is on %q", got)
	}
}

func TestInstallFailsWhenTheKeyNodeReportsAnotherVersion(t *testing.T) {
	s, make := newSite(t)
	a := make("1.4.2")
	if _, err := s.run("install", "-manifest", a.Manifest, "-sig", a.Signatures, "-bundle", a.Bundle); err != nil {
		t.Fatal(err)
	}
	// The process that comes up is not the one that was installed.
	s.answer = func() string { return "1.4.2" }
	b := make("1.5.0")
	_, err := s.run("install", "-manifest", b.Manifest, "-sig", b.Signatures, "-bundle", b.Bundle)
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("err = %v", err)
	}
	if out, _ := s.run("status"); !strings.Contains(out, "installed      1.4.2") {
		t.Fatalf("status: %q", out)
	}
}

func TestRefusesTrustedKeysOthersCanWrite(t *testing.T) {
	s, make := newSite(t)
	if err := os.Chmod(filepath.Join(s.dir, "release-keys.json"), 0o666); err != nil {
		t.Fatal(err)
	}
	a := make("1.4.2")
	if _, err := s.run("install", "-manifest", a.Manifest, "-sig", a.Signatures, "-bundle", a.Bundle); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) string {
		f := filepath.Join(dir, "c.json")
		os.WriteFile(f, []byte(s), 0o600)
		return f
	}
	good := `{"root":"/opt/x","trusted_keys":"/etc/k.json","audit_log":"/var/log/a.log","restart":["/usr/bin/systemctl","restart","x"],"admin_socket":"/run/x.sock"`
	c, err := loadConfig(write(good + `}`))
	if err != nil || *c.Keep != 2 || c.HealthTimeoutSeconds != 60 {
		t.Fatalf("%+v, %v", c, err)
	}
	for name, bad := range map[string]string{
		"unknown field":        good + `,"skip_signature":true}`,
		"relative root":        strings.Replace(good, `"/opt/x"`, `"opt/x"`, 1) + `}`,
		"restart through PATH": strings.Replace(good, `"/usr/bin/systemctl"`, `"systemctl"`, 1) + `}`,
		"no restart":           strings.Replace(good, `["/usr/bin/systemctl","restart","x"]`, `[]`, 1) + `}`,
		"keep nothing":         good + `,"keep":0}`,
		"timeout too short":    good + `,"health_timeout_seconds":1}`,
	} {
		if _, err := loadConfig(write(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestExampleConfigLoads(t *testing.T) {
	if _, err := loadConfig("../../configs/upgrade.example.json"); err != nil {
		t.Fatal(err)
	}
}

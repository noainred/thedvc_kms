package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	// signed writes a release whose manifest edit changed before signing.
	signed func(version string, edit func(*release.Manifest)) rt.Files
}

func newSite(t *testing.T) (*site, func(version string) rt.Files) {
	t.Helper()
	dir := t.TempDir()
	root := filepath.Join(dir, "opt")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	pub, priv := rt.Key(t)
	keys, _ := json.Marshal(map[string]any{"required": 1, "keys": []map[string]any{{"id": release.KeyID(pub), "public_key": []byte(pub)}}})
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
	s.signed = func(version string, edit func(*release.Manifest)) rt.Files {
		return rt.Write(t, incoming, version, rt.Plain(t, version), edit, priv)
	}
	return s, func(version string) rt.Files { return s.signed(version, rt.Fresh) }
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
	if err != nil || !strings.Contains(out, "release 1.4.2: 1 of 1 required signatures valid") || !strings.Contains(out, "valid until ") {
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

// The settings say where the trusted keys are and what is run as root:
// they are as good as the keys. So is the directory they are in.
func TestRefusesSettingsOthersCanChange(t *testing.T) {
	for what, spoil := range map[string]func(s *site){
		"the settings":                  func(s *site) { os.Chmod(s.config, 0o620) },
		"the directory of the settings": func(s *site) { os.Chmod(s.dir, 0o775) },
	} {
		s, _ := newSite(t)
		if out, err := s.run("status"); err != nil {
			t.Fatalf("before: %v %s", err, out)
		}
		spoil(s)
		if _, err := s.run("status"); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// An expired release is refused by the installed program too, with the
// real clock, and changes nothing.
func TestInstallRefusesAnExpiredRelease(t *testing.T) {
	s, make := newSite(t)
	a := make("1.4.2")
	if out, err := s.run("install", "-manifest", a.Manifest, "-sig", a.Signatures, "-bundle", a.Bundle); err != nil {
		t.Fatalf("install: %q, %v", out, err)
	}
	for name, edit := range map[string]func(*release.Manifest){
		"expired a second ago": func(m *release.Manifest) {
			now := time.Now().UTC().Truncate(time.Second)
			m.Created, m.Expires = now.Add(-30*24*time.Hour).Format(time.RFC3339), now.Add(-time.Second).Format(time.RFC3339)
		},
		"signed for a year": func(m *release.Manifest) {
			now := time.Now().UTC().Truncate(time.Second)
			m.Created, m.Expires = now.Add(-time.Minute).Format(time.RFC3339), now.Add(365*24*time.Hour).Format(time.RFC3339)
		},
	} {
		f := s.signed("1.5.0", edit)
		out, err := s.run("install", "-manifest", f.Manifest, "-sig", f.Signatures, "-bundle", f.Bundle)
		if !errors.Is(err, release.ErrValidity) {
			t.Errorf("%s: %q, err = %v", name, out, err)
		}
		if out, err := s.run("verify", "-manifest", f.Manifest, "-sig", f.Signatures); !errors.Is(err, release.ErrValidity) {
			t.Errorf("%s, verify: %q, err = %v", name, out, err)
		}
	}
	if got := s.answer(); got != "1.4.2" {
		t.Fatalf("the link is on %q", got)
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
	if err != nil || *c.Keep != 2 || c.HealthTimeoutSeconds != 60 || *c.MaxValidityDays != 90 {
		t.Fatalf("%+v, %v", c, err)
	}
	for name, bad := range map[string]string{
		"unknown field":        good + `,"skip_signature":true}`,
		"relative root":        strings.Replace(good, `"/opt/x"`, `"opt/x"`, 1) + `}`,
		"restart through PATH": strings.Replace(good, `"/usr/bin/systemctl"`, `"systemctl"`, 1) + `}`,
		"no restart":           strings.Replace(good, `["/usr/bin/systemctl","restart","x"]`, `[]`, 1) + `}`,
		"keep nothing":         good + `,"keep":0}`,
		"timeout too short":    good + `,"health_timeout_seconds":1}`,
		"validity unlimited":   good + `,"max_validity_days":0}`,
		"validity too long":    good + `,"max_validity_days":366}`,
		"validity too short":   good + `,"max_validity_days":6}`,
	} {
		if _, err := loadConfig(write(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestExampleConfigsLoad(t *testing.T) {
	for _, name := range []string{"upgrade", "upgrade-gate", "upgrade-portal", "upgrade-recovery"} {
		if _, err := loadConfig("../../configs/" + name + ".example.json"); err != nil {
			t.Error(err)
		}
	}
}

// Which node is meant is not guessed.
func TestFindConfig(t *testing.T) {
	dir := t.TempDir()
	a, b, c := filepath.Join(dir, "a"), filepath.Join(dir, "b"), filepath.Join(dir, "c")
	all := []string{a, b, c}
	if p, err := findConfig(all); err == nil {
		t.Errorf("no file: %q", p)
	}
	if err := os.WriteFile(b, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err := findConfig(all); err != nil || p != b {
		t.Errorf("one file: %q %v", p, err)
	}
	if err := os.WriteFile(c, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err := findConfig(all); err == nil {
		t.Errorf("two files: %q", p)
	}
}

// What is run as root and what root writes to: a script the restart
// command is given, and the directory of the log.
func TestRefusesAScriptOrALogOthersCanChange(t *testing.T) {
	s, make := newSite(t)
	var cfg map[string]any
	raw, err := os.ReadFile(s.config)
	if err == nil {
		err = json.Unmarshal(raw, &cfg)
	}
	if err != nil {
		t.Fatal(err)
	}
	set := func(key string, v any) {
		t.Helper()
		next := map[string]any{}
		for k, was := range cfg {
			next[k] = was
		}
		next[key] = v
		raw, _ := json.Marshal(next)
		if err := os.WriteFile(s.config, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	open := filepath.Join(s.dir, "open")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	os.Chmod(open, 0o777)
	script := filepath.Join(open, "restart.sh")
	if err := os.WriteFile(script, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	set("restart", []string{"/bin/sh", script})
	if _, err := s.run("status"); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Errorf("a script everybody can change: %v", err)
	}
	a := make("1.4.2")
	install := []string{"install", "-manifest", a.Manifest, "-sig", a.Signatures, "-bundle", a.Bundle}
	for what, log := range map[string]string{
		"there already":      filepath.Join(open, "audit.log"),
		"still to be made":   filepath.Join(open, "log", "deep", "audit.log"),
		"by way of a link":   filepath.Join(s.dir, "to-open", "audit.log"),
		"a log that is open": filepath.Join(s.dir, "ours", "audit.log"),
	} {
		os.Symlink(open, filepath.Join(s.dir, "to-open"))
		os.Mkdir(filepath.Join(s.dir, "ours"), 0o755)
		os.WriteFile(filepath.Join(s.dir, "ours", "audit.log"), nil, 0o600)
		os.Chmod(filepath.Join(s.dir, "ours", "audit.log"), 0o666)
		set("audit_log", log)
		if _, err := s.run(install...); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
			t.Errorf("a log directory %s: %v", what, err)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(open, "*")); len(left) != 1 {
		t.Errorf("something was made there: %v", left)
	}
}

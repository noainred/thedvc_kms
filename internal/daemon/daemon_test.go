package daemon

import (
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSettings(t *testing.T) {
	dir := t.TempDir()
	file := func(text string, mode os.FileMode) string {
		p := filepath.Join(dir, "f")
		os.Remove(p)
		if err := os.WriteFile(p, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	var cfg struct {
		Listen string `json:"listen"`
	}
	if err := Read(file(`{"listen":":8443"}`, 0o600), &cfg); err != nil || cfg.Listen != ":8443" {
		t.Fatalf("a good file: %v", err)
	}
	for what, text := range map[string]string{"an unknown setting": `{"listn":":1"}`, "two values": `{} {}`, "no JSON": `listen=1`, "nothing": ``} {
		if err := Read(file(text, 0o600), &cfg); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
	if err := Read(filepath.Join(dir, "none"), &cfg); err == nil {
		t.Error("a file that is not there was read")
	}
	if err := Required(map[string]string{"a": "x", "b": " "}); err == nil || !strings.Contains(err.Error(), "b is required") {
		t.Errorf("a blank setting: %v", err)
	}
	for mode, ok := range map[os.FileMode]bool{0o600: true, 0o400: true, 0o640: false, 0o604: false, 0o660: false} {
		if err := Private(map[string]string{"key": file("k", mode)}); (err == nil) != ok {
			t.Errorf("a private key of mode %04o: %v", mode, err)
		}
	}
	for addr, ok := range map[string]bool{":8443": true, "10.0.0.1:8443": true, "8443": false, ":": false, ":0": false, "": false} {
		if _, err := Port("listen", addr); (err == nil) != ok {
			t.Errorf("listen address %q: %v", addr, err)
		}
	}
	for path, ok := range map[string]bool{"": true, "/run/x.sock": true, "x.sock": false} {
		if err := Local("status_socket", path); (err == nil) != ok {
			t.Errorf("socket path %q: %v", path, err)
		}
	}
}

// The service manager hears it, and where there is none nothing happens.
func TestNotify(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	Notify("READY=1")
	path := filepath.Join(t.TempDir(), "notify")
	t.Setenv("NOTIFY_SOCKET", path)
	Notify("READY=1")
	ln, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	Notify("READY=1")
	ln.SetReadDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 64)
	if n, err := ln.Read(b); err != nil || string(b[:n]) != "READY=1" {
		t.Fatalf("%q %v", b[:n], err)
	}
}

func TestVersionStatus(t *testing.T) {
	for path, want := range map[string]string{"/v1/sys/status": `{"version":"1.2.3"}`, "/": "404"} {
		w := httptest.NewRecorder()
		VersionStatus("1.2.3").ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: %d %s", path, w.Code, w.Body)
		}
	}
}

package service

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/kmstest"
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

// The pages come up, tell the service manager and the installer so, and
// stop when they are told to.
func TestServe(t *testing.T) {
	n := kmstest.Start(t)
	certFile, keyFile := n.ServerCert("portal.corp.example")
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	manager, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: filepath.Join(dir, "notify"), Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	t.Setenv("NOTIFY_SOCKET", filepath.Join(dir, "notify"))
	told := func() string {
		t.Helper()
		buf := make([]byte, 64)
		manager.SetReadDeadline(time.Now().Add(5 * time.Second))
		k, err := manager.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		return string(buf[:k])
	}

	sock := filepath.Join(dir, "status.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, done := make(chan string, 1), make(chan error, 1)
	p := Pages{Name: "test", Version: "1.2.3", Listen: "127.0.0.1:0", TLS: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "page") }), Status: sock, Ready: func(a string) { addr <- a }}
	go func() { done <- p.Serve(ctx) }()
	select {
	case <-addr:
	case err := <-done:
		t.Fatal(err)
	}
	if s := told(); s != "READY=1" {
		t.Fatalf("the service manager heard %q", s)
	}
	local := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", sock)
	}}}
	res, err := local.Get("http://local/v1/sys/status")
	if err != nil {
		t.Fatal(err)
	}
	var st map[string]string
	if err := json.NewDecoder(res.Body).Decode(&st); err != nil || len(st) != 1 || st["version"] != "1.2.3" {
		t.Fatalf("the status: %v %v", st, err)
	}
	res.Body.Close()
	// The pages themselves are not on the local socket.
	if res, err = local.Get("http://local/"); err != nil || res.StatusCode != http.StatusNotFound {
		t.Errorf("a page on the local socket: %v %v", res, err)
	}
	// A second copy does not take the socket over, and does not stay.
	if err := p.Serve(ctx); err == nil {
		t.Error("a second server ran on the same socket")
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if s := told(); s != "STOPPING=1" {
		t.Errorf("the service manager heard %q", s)
	}
	if _, err := os.Lstat(sock); err == nil {
		t.Error("the socket is left behind")
	}
}

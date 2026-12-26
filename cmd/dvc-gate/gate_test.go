package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/keyclient"
	"github.com/noainred/thedvc_kms/internal/kmstest"
	"github.com/noainred/thedvc_kms/internal/localsock"
)

var gate = api.Client{Name: "gate-kr-01", Door: "console",
	Allow: []string{api.PermAccountsLogin, api.PermAccountsRead, api.PermAccountsSelf, api.PermAccountsDecide, api.PermAccountsManage}}

func writeConfig(t *testing.T, v map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "dvc-gate.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func goodConfig(t *testing.T, n *kmstest.Node) map[string]any {
	t.Helper()
	webCert, webKey := n.ServerCert("gate.corp.example")
	nodeCert, nodeKey := n.ClientCert("gate-kr-01")
	fwCert, fwKey := n.ClientCert("gate-kr-01-fw")
	return map[string]any{
		"console":     map[string]any{"listen": "127.0.0.1:0", "tls": map[string]string{"cert": webCert, "key": webKey}},
		"key_api":     map[string]string{"address": n.Addr, "ca": n.CAFile, "cert": nodeCert, "key": nodeKey},
		"firewall":    map[string]string{"cert": fwCert, "key": fwKey, "nft": "/usr/sbin/nft"},
		"portal_url":  "https://portal.corp.example:8443",
		"mail_domain": kmstest.Domain,
	}
}

// firewallSays stands in for the firewall service: it keeps the port,
// and lets everyone in or nobody.
func firewallSays(t *testing.T, cfg *Config, port int) *atomic.Bool {
	t.Helper()
	cfg.Firewall.Socket = filepath.Join(t.TempDir(), "door.sock")
	ln, err := localsock.ListenGroup(cfg.Firewall.Socket)
	if err != nil {
		t.Fatal(err)
	}
	in := new(atomic.Bool)
	in.Store(true)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"kept":%v,"admitted":%v}`, r.FormValue("port") == strconv.Itoa(port), in.Load())
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return in
}

func listen(c map[string]any, addr string) { c["console"].(map[string]any)["listen"] = addr }

// The gate node as it is started: from a configuration file, over TLS
// 1.3, asking a real key node.
func TestServe(t *testing.T) {
	n := kmstest.Start(t, gate)
	n.Approvers()
	raw := goodConfig(t, n)
	// The port is free to choose here; a real configuration names one.
	listen(raw, "127.0.0.1:19444")
	cfg, err := loadConfig(writeConfig(t, raw))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Console.Listen = "127.0.0.1:0"
	// The firewall service, as far as the console hears of it.
	admits := firewallSays(t, cfg, 19444)
	ctx, cancel := context.WithCancel(context.Background())
	ready, done := make(chan string, 1), make(chan error, 1)
	go func() { done <- serve(ctx, cfg, ready) }()
	var addr string
	select {
	case addr = <-ready:
	case err := <-done:
		t.Fatalf("serve stopped early: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not come up")
	}

	pem, err := os.ReadFile(n.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	browser := func(max uint16) *http.Client {
		return &http.Client{
			Transport:     &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MaxVersion: max}},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	res, err := browser(0).Get("https://" + addr + "/requests")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" || res.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("the console without a login: %d, TLS %x", res.StatusCode, res.TLS.Version)
	}
	res, err = browser(0).Get("https://" + addr + "/login")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(page), "관리 콘솔 · 19444") {
		t.Fatalf("the login page: %d", res.StatusCode)
	}
	// A login reaches the key node. This browser is at 127.0.0.1, which
	// is no approver's PC: the first step answers as for anyone, and the
	// key node writes down why nothing comes of it.
	email := "jung.ciso@" + kmstest.Domain
	res, err = browser(0).PostForm("https://"+addr+"/login", url.Values{"email": {email}, "password": {n.Password(email)}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login/code" {
		t.Fatalf("a login: %d", res.StatusCode)
	}
	if log := n.Audit(); !strings.Contains(log, `"actor":"gate-kr-01"`) || !strings.Contains(log, `"from":"127.0.0.1","reason":"not the account's IP"`) {
		t.Error("the login did not reach the key node under the gate node's name")
	}

	// A PC the firewall service does not name gets no TLS, let alone a page.
	admits.Store(false)
	if res, err := browser(0).Get("https://" + addr + "/login"); err == nil {
		res.Body.Close()
		t.Error("a PC that is not on the firewall's list was served")
	}
	admits.Store(true)

	// Older TLS and plain HTTP get nothing.
	if res, err := browser(tls.VersionTLS12).Get("https://" + addr + "/login"); err == nil {
		res.Body.Close()
		t.Error("TLS 1.2 was served")
	}
	if res, err := http.Get("http://" + addr + "/login"); err == nil {
		res.Body.Close()
		if res.StatusCode == 200 {
			t.Error("plain HTTP was served")
		}
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop")
	}
}

func TestConfigIsChecked(t *testing.T) {
	n := kmstest.Start(t, gate)
	if _, err := loadConfig(writeConfig(t, goodConfig(t, n))); err == nil || !strings.Contains(err.Error(), "listen") {
		t.Fatalf("a configuration that leaves the port open: %v", err)
	}
	good := func() map[string]any {
		c := goodConfig(t, n)
		listen(c, ":9444")
		return c
	}
	cfg, err := loadConfig(writeConfig(t, good()))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := build(cfg, t.Logf); err != nil {
		t.Fatal(err)
	}
	tlsOf := func(c map[string]any) map[string]string {
		return c["console"].(map[string]any)["tls"].(map[string]string)
	}
	readable := func(file string) {
		if err := os.Chmod(file, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	for what, change := range map[string]func(map[string]any){
		"an unknown setting":              func(c map[string]any) { c["debug"] = true },
		"a password in the file":          func(c map[string]any) { c["key_api"].(map[string]string)["password"] = "x" },
		"no console":                      func(c map[string]any) { delete(c, "console") },
		"a listen address without a port": func(c map[string]any) { listen(c, "gate") },
		"no certificate":                  func(c map[string]any) { c["console"].(map[string]any)["tls"] = map[string]string{} },
		"no key node":                     func(c map[string]any) { delete(c, "key_api") },
		"no portal address":               func(c map[string]any) { delete(c, "portal_url") },
		"no mail domain":                  func(c map[string]any) { c["mail_domain"] = " " },
		"no firewall":                     func(c map[string]any) { delete(c, "firewall") },
		"a relative path to nft":          func(c map[string]any) { c["firewall"].(map[string]string)["nft"] = "nft" },
		"one key for pages and firewall": func(c map[string]any) {
			c["firewall"].(map[string]string)["key"] = c["key_api"].(map[string]string)["key"]
		},
		"one certificate for pages and firewall": func(c map[string]any) {
			c["firewall"].(map[string]string)["cert"] = c["key_api"].(map[string]string)["cert"]
		},
		"a relative path to the firewall's socket": func(c map[string]any) { c["firewall"].(map[string]string)["socket"] = "door.sock" },
		"a relative status socket":                 func(c map[string]any) { c["status_socket"] = "status.sock" },
	} {
		c := good()
		change(c)
		if _, err := loadConfig(writeConfig(t, c)); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
	// Each service looks at its own private keys, and only at those.
	fwKey := func(c map[string]any) string { return c["firewall"].(map[string]string)["key"] }
	c := good()
	readable(fwKey(c))
	if cfg, err = loadConfig(writeConfig(t, c)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := guard(cfg, t.Logf); err == nil {
		t.Error("the firewall took a key others can read")
	}
	if _, _, _, err := build(cfg, t.Logf); err != nil {
		t.Errorf("the console looked at the firewall's key: %v", err)
	}
	c = good()
	readable(tlsOf(c)["key"])
	if cfg, err = loadConfig(writeConfig(t, c)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := guard(cfg, t.Logf); err != nil {
		t.Errorf("the firewall looked at the console's key: %v", err)
	}
	// A port by name would leave the firewall guessing.
	c = good()
	listen(c, ":https")
	if _, err = loadConfig(writeConfig(t, c)); err == nil {
		t.Error("a port without a number was accepted")
	}
	// What the file cannot show is caught when the console is built.
	for what, change := range map[string]func(map[string]any){
		"a TLS key others can read":    func(c map[string]any) { readable(tlsOf(c)["key"]) },
		"a node key others can read":   func(c map[string]any) { readable(c["key_api"].(map[string]string)["key"]) },
		"a key file that is not there": func(c map[string]any) { tlsOf(c)["key"] = "/nonexistent/console.key" },
		"a portal address without TLS": func(c map[string]any) { c["portal_url"] = "http://portal.corp.example:8443" },
		"a portal address with a path": func(c map[string]any) { c["portal_url"] = "https://portal.corp.example:8443/signup" },
		"a key API address without a port": func(c map[string]any) {
			c["key_api"].(map[string]string)["address"] = "kms-kr-01"
		},
		"a certificate that is not one": func(c map[string]any) { tlsOf(c)["cert"] = n.CAFile + ".none" },
	} {
		c := good()
		change(c)
		cfg, err := loadConfig(writeConfig(t, c))
		if err == nil {
			_, _, _, err = build(cfg, t.Logf)
		}
		if err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
	// The example in the repository is a configuration this version reads.
	if _, err := loadConfig("../../configs/dvc-gate.example.json"); err != nil {
		t.Errorf("the example configuration: %v", err)
	}
}

// The two services with certificates the key node issues: each its own, in
// a directory of its own.
func TestIssuedCertificates(t *testing.T) {
	n := kmstest.StartIssuing(t, gate, api.Client{Name: "gate-kr-01-fw", Allow: []string{api.PermAccountsIPs}})
	pages, fw := filepath.Join(t.TempDir(), "node.pem"), filepath.Join(t.TempDir(), "node.pem")
	issued := func() map[string]any {
		c := goodConfig(t, n)
		listen(c, ":9444")
		c["key_api"] = map[string]string{"address": n.Addr, "identity": pages}
		c["firewall"] = map[string]string{"identity": fw, "nft": "/usr/sbin/nft"}
		return c
	}
	for what, change := range map[string]func(map[string]any){
		"one certificate for both":           func(c map[string]any) { c["firewall"].(map[string]string)["identity"] = pages },
		"two in one directory":               func(c map[string]any) { c["firewall"].(map[string]string)["identity"] = pages + "2" },
		"the firewall with the company's":    func(c map[string]any) { c["firewall"] = goodConfig(t, n)["firewall"] },
		"the pages with the company's":       func(c map[string]any) { c["key_api"] = goodConfig(t, n)["key_api"] },
		"both for the pages":                 func(c map[string]any) { c["key_api"].(map[string]string)["cert"] = "/etc/x.pem" },
		"both for the firewall":              func(c map[string]any) { c["firewall"].(map[string]string)["cert"] = "/etc/x.pem" },
		"no certificate for the firewall":    func(c map[string]any) { delete(c["firewall"].(map[string]string), "identity") },
		"a relative path to the certificate": func(c map[string]any) { c["key_api"].(map[string]string)["identity"] = "node.pem" },
		"a path that only seems to be another ": func(c map[string]any) {
			c["firewall"].(map[string]string)["identity"] = filepath.Dir(pages) + "/../" + filepath.Base(filepath.Dir(pages)) + "/fw.pem"
		},
	} {
		c := issued()
		change(c)
		if _, err := loadConfig(writeConfig(t, c)); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
	cfg, err := loadConfig(writeConfig(t, issued()))
	if err != nil {
		t.Fatal(err)
	}
	// Both start before they are enrolled, and are nobody until then.
	_, _, keys, err := build(cfg, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	_, fwKeys, err := guard(cfg, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	go keys.Upkeep(ctx, t.Logf)
	go fwKeys.Upkeep(ctx, t.Logf)
	if _, err := fwKeys.FirewallSync(ctx, "", ""); err == nil {
		t.Fatal("the key node answered a node that is not enrolled")
	}
	n.EnrollAt("gate-kr-01", pages)
	n.EnrollAt("gate-kr-01-fw", fw)
	for end := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		a, _ := keys.Name()
		b, _ := fwKeys.Name()
		if a == "gate-kr-01" && b == "gate-kr-01-fw" {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("they are %q and %q", a, b)
		}
	}
	if _, err := fwKeys.FirewallSync(ctx, "", ""); err != nil {
		t.Fatalf("the firewall service: %v", err)
	}
	if _, err := keys.FirewallSync(ctx, "", ""); !keyclient.Denied(err) {
		t.Fatalf("the pages asked for the firewall's list: %v", err)
	}
}

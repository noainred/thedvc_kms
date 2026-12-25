package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/kmstest"
)

func writeConfig(t *testing.T, v map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "dvc-portal.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func goodConfig(t *testing.T, n *kmstest.Node) map[string]any {
	t.Helper()
	webCert, webKey := n.ServerCert("portal.corp.example")
	nodeCert, nodeKey := n.ClientCert("portal-kr-01")
	return map[string]any{
		"listen":      "127.0.0.1:0",
		"tls":         map[string]string{"cert": webCert, "key": webKey},
		"key_api":     map[string]string{"address": n.Addr, "ca": n.CAFile, "cert": nodeCert, "key": nodeKey},
		"login_url":   "https://gate.corp.example:9443/",
		"contact":     "보안팀(내선 1234)",
		"mail_domain": kmstest.Domain,
	}
}

// The portal as it is started: from a configuration file, over TLS 1.3,
// asking a real key node.
func TestServe(t *testing.T) {
	n := kmstest.Start(t, api.Client{Name: "portal-kr-01", Allow: []string{api.PermAccountsApply, api.PermAccountsLogin, api.PermAccountsSelf}, Door: "portal"})
	raw := goodConfig(t, n)
	// The port is free to choose here; a real configuration names one.
	raw["listen"] = "127.0.0.1:18443"
	cfg, err := loadConfig(writeConfig(t, raw))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Listen = "127.0.0.1:0"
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
	res, err := browser(0).Get("https://" + addr + "/signup")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(page), "포털 · 18443") || res.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("the application page: %d, TLS %x", res.StatusCode, res.TLS.Version)
	}
	form := url.Values{"name": {"한사용"}, "email": {"han.user@" + kmstest.Domain}, "dept": {"스토리지운영팀"}, "phone": {"02-555-0131"},
		"ip": {"10.20.2.31"}, "role": {"user"}, "reason": {"스토리지 장비 점검"}}
	res, err = browser(0).PostForm("https://"+addr+"/signup", form)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/signup/code" {
		t.Fatalf("an application: %d", res.StatusCode)
	}
	n.WaitMail("han.user@"+kmstest.Domain, `인증번호 · (\d{6})`)

	// Older TLS and plain HTTP get nothing.
	if res, err := browser(tls.VersionTLS12).Get("https://" + addr + "/signup"); err == nil {
		res.Body.Close()
		t.Error("TLS 1.2 was served")
	}
	if res, err := http.Get("http://" + addr + "/signup"); err == nil {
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
	n := kmstest.Start(t, api.Client{Name: "portal-kr-01", Allow: []string{api.PermAccountsApply, api.PermAccountsLogin, api.PermAccountsSelf}, Door: "portal"})
	if _, err := loadConfig(writeConfig(t, goodConfig(t, n))); err == nil || !strings.Contains(err.Error(), "listen") {
		t.Fatalf("a configuration that leaves the port open: %v", err)
	}
	good := func() map[string]any {
		c := goodConfig(t, n)
		c["listen"] = ":8443"
		return c
	}
	cfg, err := loadConfig(writeConfig(t, good()))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := build(cfg, t.Logf); err != nil {
		t.Fatal(err)
	}
	readable := func(c map[string]any, section string) {
		file := c[section].(map[string]string)["key"]
		if err := os.Chmod(file, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	for what, change := range map[string]func(map[string]any){
		"an unknown setting":              func(c map[string]any) { c["debug"] = true },
		"a password in the file":          func(c map[string]any) { c["key_api"].(map[string]string)["password"] = "x" },
		"no listen address":               func(c map[string]any) { delete(c, "listen") },
		"a listen address without a port": func(c map[string]any) { c["listen"] = "portal" },
		"no certificate":                  func(c map[string]any) { c["tls"] = map[string]string{} },
		"no key node":                     func(c map[string]any) { delete(c, "key_api") },
		"no login address":                func(c map[string]any) { delete(c, "login_url") },
		"no contact":                      func(c map[string]any) { c["contact"] = " " },
		"no mail domain":                  func(c map[string]any) { delete(c, "mail_domain") },
		"a TLS key others can read":       func(c map[string]any) { readable(c, "tls") },
		"a node key others can read":      func(c map[string]any) { readable(c, "key_api") },
		"a key file that is not there":    func(c map[string]any) { c["tls"].(map[string]string)["key"] = "/nonexistent/portal.key" },
	} {
		c := good()
		change(c)
		if _, err := loadConfig(writeConfig(t, c)); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
	// What the file cannot show is caught when the portal is built.
	for what, change := range map[string]func(map[string]any){
		"a login address without TLS": func(c map[string]any) { c["login_url"] = "http://gate.corp.example:9443/" },
		"a key API address without a port": func(c map[string]any) {
			c["key_api"].(map[string]string)["address"] = "kms-kr-01"
		},
		"a certificate that is not one": func(c map[string]any) { c["tls"].(map[string]string)["cert"] = n.CAFile + ".none" },
	} {
		c := good()
		change(c)
		cfg, err := loadConfig(writeConfig(t, c))
		if err == nil {
			_, _, err = build(cfg, t.Logf)
		}
		if err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
	// The example in the repository is a configuration this version reads.
	raw, err := os.ReadFile("../../configs/dvc-portal.example.json")
	if err != nil {
		t.Fatal(err)
	}
	var example map[string]any
	if err := json.Unmarshal(raw, &example); err != nil {
		t.Fatal(err)
	}
	g := good()
	example["tls"], example["key_api"] = g["tls"], g["key_api"]
	if _, err := loadConfig(writeConfig(t, example)); err != nil {
		t.Errorf("the example configuration: %v", err)
	}
}

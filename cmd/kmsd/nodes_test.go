package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/identity"
	"github.com/noainred/thedvc_kms/internal/keyclient"
)

// offline is a root CA as dvc-ca or a company has it.
type offline struct {
	t    *testing.T
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
}

func newOffline(t *testing.T) *offline {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CORP Root CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &offline{t, k, c}
}

func (o *offline) file(name string, c *x509.Certificate) string {
	path := filepath.Join(o.t.TempDir(), name)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}), 0o644); err != nil {
		o.t.Fatal(err)
	}
	return path
}

func (o *offline) sign(request []byte) string {
	o.t.Helper()
	b, _ := pem.Decode(request)
	if b == nil {
		o.t.Fatalf("no request:\n%s", request)
	}
	req, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		o.t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: req.Subject, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, o.cert, req.PublicKey, o.key)
	if err != nil {
		o.t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return o.file("node-ca.crt", c)
}

var codeRE = regexp.MustCompile(`(?m)^[A-Z2-7]{4,}(?:-[A-Z2-7]+)+$`)

// The commands, as an administrator uses them, up to a node that gets in,
// is shut out, and comes back after a restore.
func TestNodesEndToEnd(t *testing.T) {
	dir := t.TempDir()
	backups := filepath.Join(dir, "backups")
	os.Mkdir(backups, 0o700)
	addr := freeAddr(t)
	settings := map[string]any{"region": "kr", "data_dir": filepath.Join(dir, "data"), "listen": addr, "tls": map[string]any{"names": []string{"127.0.0.1", "kms-kr.corp.example"}},
		"clients": []map[string]any{{"name": "gate-kr-01", "allow": []string{"sys.status"}}}, "backup": map[string]any{"dir": backups}}
	config := writeConfig(t, settings)
	a, stop := start(t, config)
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
	run := func(f func(*admin, []string, *lines, io.Writer) error, args []string, typed ...string) (string, error) {
		var buf bytes.Buffer
		err := f(a, args, piped(t, typed...), &buf)
		return buf.String(), err
	}
	must := func(s string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	if s := must(run(ca, []string{"status"})); !strings.Contains(s, "no certificate yet") {
		t.Fatalf("%s", s)
	}
	if _, err := run(node, []string{"enroll", "gate-kr-01"}, "x", "yes"); err == nil || !strings.Contains(err.Error(), "ca request") {
		t.Fatalf("a code without a CA: %v", err)
	}

	root := newOffline(t)
	rootFile := root.file("root-ca.crt", root.cert)
	cert := root.sign([]byte(must(run(ca, []string{"request"}))))
	if _, err := run(ca, []string{"install", cert, rootFile}, "no"); err == nil {
		t.Fatal("installed without a yes")
	}
	if _, err := run(ca, []string{"install", rootFile, cert}, "yes"); err == nil {
		t.Fatal("installed the wrong way round")
	}
	if s := must(run(ca, []string{"install", cert, rootFile}, "yes")); !strings.Contains(s, "CORP Root CA") || !strings.Contains(s, "Installed") {
		t.Fatalf("%s", s)
	}

	for name, args := range map[string][]string{"no name": {"enroll"}, "nobody listed": {"enroll", "gate-us-01"}, "a word it does not know": {"add", "gate-kr-01"}, "nothing": nil} {
		if _, err := run(node, args, "x", "yes"); err == nil {
			t.Errorf("%s: went through", name)
		}
	}
	code := func() string {
		t.Helper()
		s := must(run(node, []string{"enroll", "gate-kr-01"}, "new server", "yes"))
		c := codeRE.FindString(s)
		if c == "" {
			t.Fatalf("no code:\n%s", s)
		}
		return c
	}
	path := filepath.Join(t.TempDir(), "node.pem")
	enroll := func(c string) error {
		_, _, err := identity.Enrolment{Addresses: []string{addr}, Code: c, Path: path}.Do(t.Context())
		return err
	}
	first := code()
	if err := enroll(first); err != nil {
		t.Fatal(err)
	}
	gets := func() error {
		t.Helper()
		c, err := keyclient.New(keyclient.Config{Address: addr, Identity: path})
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = c.Requests(t.Context(), keyclient.Person{Session: strings.Repeat("A", 43), Source: "10.0.0.1"})
		return err
	}
	// It gets as far as being told that it may not.
	if err := gets(); !keyclient.Denied(err) {
		t.Fatalf("the node: %v", err)
	}
	if s := must(run(node, []string{"list"})); !strings.Contains(s, "gate-kr-01  good") {
		t.Fatalf("%s", s)
	}
	must(run(node, []string{"revoke", "gate-kr-01"}, "taken out of service"))
	if err := gets(); keyclient.Reason(err) != "node" {
		t.Fatalf("shut out: %v", err)
	}
	if s := must(run(node, []string{"list"})); !strings.Contains(s, "revoked") || !strings.Contains(s, "taken out of service") {
		t.Fatalf("%s", s)
	}
	if err := enroll(first); err == nil {
		t.Fatal("a code was good twice")
	}
	if err := enroll(code()); err != nil {
		t.Fatal(err)
	}
	if err := gets(); !keyclient.Denied(err) {
		t.Fatalf("enrolled again: %v", err)
	}

	// Started again it does not answer before it is unsealed, and the node
	// is still the node then.
	if err := cmdBackup(a, nil); err != nil {
		t.Fatal(err)
	}
	stop()
	a, stop = start(t, config)
	if err := gets(); !keyclient.Unavailable(err) || keyclient.Reason(err) != "" {
		t.Fatalf("sealed: %v", err)
	}
	unseal(a)
	if err := gets(); !keyclient.Denied(err) {
		t.Fatalf("after a restart: %v", err)
	}
	stop()

	// After a restore every node is enrolled again.
	made, err := filepath.Glob(filepath.Join(backups, "*"))
	if err != nil || len(made) == 0 {
		t.Fatalf("no backup: %v", err)
	}
	other := filepath.Join(dir, "other")
	settings["data_dir"] = other
	os.Mkdir(other, 0o700)
	config = writeConfig(t, settings)
	var said bytes.Buffer
	if err := restore([]string{"-config", config, made[len(made)-1]}, piped(t, out.Shares[:2]...), &said); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(said.String(), "1 node(s)") {
		t.Fatalf("nothing is said of the nodes:\n%s", &said)
	}
	a, _ = start(t, config)
	unseal(a)
	if err := gets(); keyclient.Reason(err) != "node" {
		t.Fatalf("the certificate of before the restore: %v", err)
	}
	if err := enroll(code()); err != nil {
		t.Fatal(err)
	}
	if err := gets(); !keyclient.Denied(err) {
		t.Fatalf("enrolled after the restore: %v", err)
	}
	log, err := os.ReadFile(filepath.Join(other, "audit.log"))
	if err != nil || strings.Contains(string(log), first) {
		t.Fatalf("a code is in the audit log: %v", err)
	}
}

func TestNodeSettingsAreChecked(t *testing.T) {
	for name, tls := range map[string]map[string]any{
		"both ways":           {"names": []string{"kms"}, "cert": "/c"},
		"half of the company": {"cert": "/c", "key": "/k"},
		"neither":             {},
	} {
		if _, err := loadConfig(writeConfig(t, map[string]any{"region": "kr", "data_dir": t.TempDir(), "listen": ":8200", "tls": tls})); err == nil {
			t.Errorf("%s: was accepted", name)
		}
	}
	if _, err := loadConfig(writeConfig(t, map[string]any{"region": "kr", "data_dir": t.TempDir(), "tls": map[string]any{"names": []string{"kms"}}})); err == nil {
		t.Error("names and no address to listen on")
	}
}

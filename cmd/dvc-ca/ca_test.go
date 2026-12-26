package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const password = "맞는 비밀번호 열두 자 이상"

type desk struct {
	t       *testing.T
	out     bytes.Buffer
	typed   []string // what hidden returns, in order
	answers []string
	at      time.Time
}

func (d *desk) run(args ...string) error {
	d.t.Helper()
	d.out.Reset()
	next := func(from *[]string) string {
		if len(*from) == 0 {
			d.t.Fatalf("%v: asked for more than expected", args)
		}
		s := (*from)[0]
		*from = (*from)[1:]
		return s
	}
	return run(args, env{out: &d.out, now: func() time.Time { return d.at },
		hidden: func(string) ([]byte, error) { return []byte(next(&d.typed)), nil },
		line:   func(string) (string, error) { return next(&d.answers), nil }})
}

func request(t *testing.T, curve elliptic.Curve) (string, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "node CA"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "node-ca.csr")
	os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), 0o600)
	return path, k
}

func TestRootAndNodeCA(t *testing.T) {
	d := &desk{t: t, at: time.Now().Truncate(time.Second)}
	dir := filepath.Join(t.TempDir(), "root")
	d.typed = []string{password, password}
	if err := d.run("init", "-dir", dir, "-name", "CORP Root CA"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(d.out.String(), password) {
		t.Fatal("the password is on the screen")
	}
	for name, mode := range map[string]os.FileMode{keyName: 0o600, certName: 0o644, logName: 0o600} {
		if fi, err := os.Stat(filepath.Join(dir, name)); err != nil || fi.Mode().Perm()&^mode != 0 {
			t.Fatalf("%s: %v %v", name, fi, err)
		}
	}
	raw, _ := os.ReadFile(filepath.Join(dir, keyName))
	if strings.Contains(string(raw), "PRIVATE") {
		t.Fatal("the key is not encrypted")
	}
	root, err := readCert(filepath.Join(dir, certName))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(d.out.String(), groups(print(root.Raw))) {
		t.Fatal("the hash to write down is not shown")
	}

	req, key := request(t, elliptic.P256())
	out := filepath.Join(t.TempDir(), "node-ca.crt")
	d.answers, d.typed = []string{"yes"}, []string{password}
	if err := d.run("sign", "-dir", dir, "-request", req, "-out", out); err != nil {
		t.Fatal(err)
	}
	c, err := readCert(out)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	if _, err := c.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		t.Fatal(err)
	}
	if !c.IsCA || !c.MaxPathLenZero || c.KeyUsage != x509.KeyUsageCertSign || c.Subject.CommonName != "node CA" || !key.PublicKey.Equal(c.PublicKey) ||
		!c.NotAfter.Equal(d.at.AddDate(0, 0, 365)) {
		t.Fatalf("%+v", c)
	}
	log, _ := os.ReadFile(filepath.Join(dir, logName))
	if lines := strings.Count(string(log), "\n"); lines != 2 || !strings.Contains(string(log), print(c.Raw)) {
		t.Fatalf("the record:\n%s", log)
	}
	if err := d.run("show", out); err != nil || !strings.Contains(d.out.String(), "노드 CA") || !strings.Contains(d.out.String(), groups(print(c.Raw))) {
		t.Fatalf("%v\n%s", err, &d.out)
	}

	// Nothing below makes a certificate.
	next := filepath.Join(t.TempDir(), "next.crt")
	p384, _ := request(t, elliptic.P384())
	bent := filepath.Join(t.TempDir(), "bent.csr")
	raw, _ = os.ReadFile(req)
	b, _ := pem.Decode(raw)
	b.Bytes[len(b.Bytes)-1] ^= 1
	os.WriteFile(bent, pem.EncodeToMemory(b), 0o600)
	for name, c := range map[string]struct {
		args           []string
		answers, typed []string
	}{
		"not compared":     {[]string{"-request", req}, []string{"아니요"}, nil},
		"a wrong password": {[]string{"-request", req}, []string{"yes"}, []string{"틀린 비밀번호 열두 자 이상"}},
		"another key":      {[]string{"-request", p384}, nil, nil},
		"a bent request":   {[]string{"-request", bent}, nil, nil},
		"a certificate":    {[]string{"-request", out}, nil, nil},
		"no request":       {nil, nil, nil},
		"too short":        {[]string{"-request", req, "-days", "30"}, nil, nil},
		"too long":         {[]string{"-request", req, "-days", "1096"}, nil, nil},
	} {
		d.answers, d.typed = c.answers, c.typed
		if err := d.run(append([]string{"sign", "-dir", dir, "-out", next}, c.args...)...); err == nil {
			t.Errorf("%s: signed", name)
		}
		if _, err := os.Stat(next); err == nil {
			t.Fatalf("%s: there is a certificate", name)
		}
	}
	if err := d.run("sign", "-dir", dir, "-request", req, "-out", out); err == nil {
		t.Error("a certificate was written over")
	}
	// Near its end the root CA signs for less.
	d.at = root.NotAfter.AddDate(0, 0, -100)
	if err := d.run("sign", "-dir", dir, "-request", req, "-out", next); err == nil {
		t.Error("the node CA would outlive the root")
	}
	// Without its record nothing is signed.
	d.at = time.Now()
	os.Remove(filepath.Join(dir, logName))
	os.Mkdir(filepath.Join(dir, logName), 0o700)
	d.answers, d.typed = []string{"yes"}, []string{password}
	if err := d.run("sign", "-dir", dir, "-request", req, "-out", next); err == nil {
		t.Error("signed without a record")
	}
	if _, err := os.Stat(next); err == nil {
		t.Error("a certificate that is not on record")
	}
	// Somebody put another certificate beside the key.
	other := filepath.Join(t.TempDir(), "other")
	d.typed = []string{password, password}
	if err := d.run("init", "-dir", other, "-years", "1"); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(filepath.Join(dir, certName))
	os.WriteFile(filepath.Join(other, certName), raw, 0o644)
	d.answers, d.typed = []string{"yes"}, []string{password}
	if err := d.run("sign", "-dir", other, "-request", req, "-out", next); err == nil || !strings.Contains(err.Error(), "의 것이 아닙니다") {
		t.Errorf("a key and a certificate that do not belong together: %v", err)
	}
}

func TestInitRefuses(t *testing.T) {
	d := &desk{t: t, at: time.Now()}
	full := t.TempDir()
	os.WriteFile(filepath.Join(full, "x"), nil, 0o600)
	os.Chmod(full, 0o700)
	open := t.TempDir()
	os.Chmod(open, 0o755)
	empty := func() string { return filepath.Join(t.TempDir(), "r") }
	for name, c := range map[string]struct {
		args  []string
		typed []string
	}{
		"nowhere":           {nil, nil},
		"a full directory":  {[]string{"-dir", full}, nil},
		"an open directory": {[]string{"-dir", open}, nil},
		"a short password":  {[]string{"-dir", empty()}, []string{"짧은비밀번호"}},
		"two passwords":     {[]string{"-dir", empty()}, []string{password, password + "!"}},
		"no name":           {[]string{"-dir", empty(), "-name", " "}, nil},
		"for ever":          {[]string{"-dir", empty(), "-years", "21"}, nil},
	} {
		d.typed = c.typed
		if err := d.run(append([]string{"init"}, c.args...)...); err == nil {
			t.Errorf("%s: a root CA was made", name)
		}
	}
	if d.run("sing") == nil || d.run() != nil || d.run("show") == nil {
		t.Error("words it does not know")
	}
}

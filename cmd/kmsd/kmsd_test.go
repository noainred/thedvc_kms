package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/api"
)

func writeConfig(t *testing.T, cfg map[string]any) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kmsd.json")
	raw, _ := json.Marshal(cfg)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadConfig(t *testing.T) {
	cfg, err := loadConfig(writeConfig(t, map[string]any{"region": "kr", "data_dir": "/var/lib/dvc-kms"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AuditDir != "/var/lib/dvc-kms" || cfg.AdminSocket != "/var/lib/dvc-kms/admin.sock" || cfg.Listen != "" {
		t.Fatalf("defaults: %+v", cfg)
	}
	bad := map[string]map[string]any{
		"no data_dir":                  {"region": "kr"},
		"no region":                    {"data_dir": "/x"},
		"unknown field":                {"region": "kr", "data_dir": "/x", "lisen": ":8200"},
		"listen without TLS":           {"region": "kr", "data_dir": "/x", "listen": ":8200"},
		"a cluster without a name":     {"region": "kr", "data_dir": "/x", "cluster": map[string]string{"address": "10.0.0.1:8201"}},
		"a cluster without a place":    {"region": "kr", "data_dir": "/x", "cluster": map[string]string{"name": "kms-kr-01"}},
		"a cluster on all addresses":   {"region": "kr", "data_dir": "/x", "cluster": map[string]string{"name": "kms-kr-01", "address": "0.0.0.0:8201"}},
		"a cluster without a port":     {"region": "kr", "data_dir": "/x", "cluster": map[string]string{"name": "kms-kr-01", "address": "10.0.0.1"}},
		"a cluster that listens badly": {"region": "kr", "data_dir": "/x", "cluster": map[string]string{"name": "kms-kr-01", "address": "10.0.0.1:8201", "listen": "8201"}},
		"listen with half TLS":         {"region": "kr", "data_dir": "/x", "listen": ":8200", "tls": map[string]string{"cert": "a", "key": "b"}},
	}
	for name, c := range bad {
		if _, err := loadConfig(writeConfig(t, c)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// testCA writes a CA, a server certificate and a client certificate to dir
// and returns the client's TLS configuration.
func testCA(t *testing.T, dir, clientName string) *tls.Config {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	writePEM := func(name, typ string, der []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	caKey := newKey()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "node-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	writePEM("ca.pem", "CERTIFICATE", caDER)

	issue := func(serial int64, name string, usage x509.ExtKeyUsage) (der []byte, key *ecdsa.PrivateKey) {
		key = newKey()
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return der, key
	}
	srvDER, srvKey := issue(2, "kms-kr-01", x509.ExtKeyUsageServerAuth)
	writePEM("server.pem", "CERTIFICATE", srvDER)
	srvKeyDER, _ := x509.MarshalECPrivateKey(srvKey)
	writePEM("server.key", "EC PRIVATE KEY", srvKeyDER)

	cliDER, cliKey := issue(3, clientName, x509.ExtKeyUsageClientAuth)
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{{Certificate: [][]byte{cliDER}, PrivateKey: cliKey}}}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

func TestServeEndToEnd(t *testing.T) {
	dir := t.TempDir()
	clientTLS := testCA(t, dir, "gate-kr-01")
	addr := freeAddr(t)
	path := writeConfig(t, map[string]any{
		"region": "kr", "data_dir": filepath.Join(dir, "data"), "audit_dir": filepath.Join(dir, "audit"),
		"listen": addr,
		"tls": map[string]string{
			"cert": filepath.Join(dir, "server.pem"), "key": filepath.Join(dir, "server.key"), "client_ca": filepath.Join(dir, "ca.pem"),
		},
		"clients": []api.Client{{Name: "gate-kr-01", Allow: []string{api.PermStatus, api.PermEncrypt}, Keys: []string{"vault-cred-*", "otp-*"}}},
	})
	cfg, err := loadConfig(path)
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

	// The operator initializes and unseals over the local admin socket.
	a, err := newAdmin("", path)
	if err != nil {
		t.Fatal(err)
	}
	var initOut struct {
		Shares []string `json:"shares"`
	}
	if err := a.do("POST", "/v1/sys/init", map[string]int{"shares": 5, "threshold": 3}, &initOut); err != nil {
		t.Fatal(err)
	}
	var st status
	for _, i := range []int{1, 3, 4} {
		if err := a.do("POST", "/v1/sys/unseal", map[string]string{"share": initOut.Shares[i]}, &st); err != nil {
			t.Fatal(err)
		}
	}
	if st.Sealed {
		t.Fatal("still sealed")
	}

	// A gate node uses the key API with its certificate.
	gate := &http.Client{Transport: &http.Transport{TLSClientConfig: clientTLS}, Timeout: 10 * time.Second}
	post := func(c *http.Client, p, body string) (int, error) {
		resp, err := c.Post("https://"+addr+p, "application/json", strings.NewReader(body))
		if err != nil {
			return 0, err
		}
		resp.Body.Close()
		return resp.StatusCode, nil
	}
	if code, err := post(gate, "/v1/keys/vault-cred-kr/encrypt", `{"plaintext":"c2VlZA=="}`); err != nil || code != 200 {
		t.Fatalf("gate encrypt: %d %v", code, err)
	}
	if code, err := post(gate, "/v1/keys/otp-seed/encrypt", `{"plaintext":"c2VlZA=="}`); err != nil || code != 403 {
		t.Fatalf("gate encrypt with a key not in its list: %d %v", code, err)
	}
	if code, err := post(gate, "/v1/sys/seal", ""); err != nil || code != 403 {
		t.Fatalf("gate seal: %d %v", code, err)
	}
	// Without a certificate there is no connection at all.
	anon := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: clientTLS.RootCAs}}, Timeout: 10 * time.Second}
	if code, err := post(anon, "/v1/sys/status", ""); err == nil {
		t.Fatalf("a client without a certificate got status %d", code)
	}
	// And the key API does not speak plain HTTP.
	if resp, err := http.Get("http://" + addr + "/v1/sys/status"); err == nil {
		resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Fatal("the key API answered a plain HTTP request")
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
	if _, err := os.Stat(cfg.AdminSocket); !os.IsNotExist(err) {
		t.Fatalf("the admin socket was left behind: %v", err)
	}
	for _, f := range []string{filepath.Join(dir, "data", "kms.db"), filepath.Join(dir, "audit", "audit.log")} {
		fi, err := os.Stat(f)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s is readable by others: %v", f, fi.Mode().Perm())
		}
	}
	logText, _ := os.ReadFile(filepath.Join(dir, "audit", "audit.log"))
	if !strings.Contains(string(logText), `"actor":"gate-kr-01"`) || !strings.Contains(string(logText), `"actor":"system","action":"sys.seal"`) {
		t.Fatalf("audit log lacks the gate's actions or the seal at shutdown:\n%s", logText)
	}
}

func TestExampleConfigLoads(t *testing.T) {
	cfg, err := loadConfig("../../configs/kmsd.example.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := api.New(nil, cfg.Clients, api.Hardening{}); err != nil {
		t.Fatalf("the example's client list: %v", err)
	}
}

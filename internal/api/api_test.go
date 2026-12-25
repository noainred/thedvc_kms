package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

type fixture struct {
	t     *testing.T
	dir   string
	core  *kms.Core
	store *storage.Store
	log   *audit.Log
	srv   *Server
	local *httptest.Server

	shares []string // the key shares, once setUp has run
}

func newFixture(t *testing.T, clients []Client) *fixture {
	t.Helper()
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "kms.db"))
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.Open(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	core, err := kms.New(kms.Config{Store: store, Audit: log, Region: "kr"})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(core, clients, Hardening{})
	if err != nil {
		t.Fatal(err)
	}
	srv.logf = t.Logf
	f := &fixture{t: t, dir: dir, core: core, store: store, log: log, srv: srv, local: httptest.NewServer(srv.LocalHandler())}
	t.Cleanup(func() {
		f.local.Close()
		log.Close()
		store.Close()
	})
	return f
}

// call sends a request and decodes the JSON answer into out.
func call(t *testing.T, c *http.Client, method, url string, in, out any) int {
	t.Helper()
	var body io.Reader
	switch v := in.(type) {
	case nil:
	case string:
		body = strings.NewReader(v)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("%s %s: answer %q: %v", method, url, raw, err)
		}
	}
	return resp.StatusCode
}

type m = map[string]any

// setUp initializes and unseals through the local admin socket's routes.
func (f *fixture) setUp() {
	f.t.Helper()
	var initOut struct {
		Shares []string `json:"shares"`
	}
	if code := call(f.t, f.local.Client(), "POST", f.local.URL+"/v1/sys/init", m{"shares": 5, "threshold": 3}, &initOut); code != 200 {
		f.t.Fatalf("init: %d", code)
	}
	if len(initOut.Shares) != 5 || len(initOut.Shares[0]) != 66 {
		f.t.Fatalf("shares: %v", initOut.Shares)
	}
	f.shares = initOut.Shares
	var st statusOut
	for _, i := range []int{4, 0, 2} {
		if code := call(f.t, f.local.Client(), "POST", f.local.URL+"/v1/sys/unseal", m{"share": initOut.Shares[i]}, &st); code != 200 {
			f.t.Fatalf("unseal: %d", code)
		}
	}
	if st.Sealed {
		f.t.Fatal("still sealed")
	}
}

func TestLocalAdminFlow(t *testing.T) {
	f := newFixture(t, nil)
	c, u := f.local.Client(), f.local.URL

	var st statusOut
	if code := call(t, c, "GET", u+"/v1/sys/status", nil, &st); code != 200 || st.Initialized || !st.Sealed {
		t.Fatalf("status of a fresh node: %d %+v", code, st)
	}
	if code := call(t, c, "GET", u+"/v1/keys", nil, nil); code != 503 {
		t.Fatalf("keys before init: %d", code)
	}
	f.setUp()
	if code := call(t, c, "POST", u+"/v1/sys/init", m{"shares": 5, "threshold": 3}, nil); code != 409 {
		t.Fatalf("second init: %d", code)
	}

	// Encrypt and decrypt.
	var enc struct {
		Ciphertext string `json:"ciphertext"`
	}
	ctx := m{"user": "kim.storage"}
	if code := call(t, c, "POST", u+"/v1/keys/vault-cred-kr/encrypt", m{"plaintext": []byte("seed"), "context": ctx}, &enc); code != 200 {
		t.Fatalf("encrypt: %d", code)
	}
	var dec struct {
		Plaintext []byte `json:"plaintext"`
	}
	if code := call(t, c, "POST", u+"/v1/keys/vault-cred-kr/decrypt", m{"ciphertext": enc.Ciphertext, "context": ctx}, &dec); code != 200 || string(dec.Plaintext) != "seed" {
		t.Fatalf("decrypt: %d %q", code, dec.Plaintext)
	}
	var errOut struct {
		Error string `json:"error"`
	}
	if code := call(t, c, "POST", u+"/v1/keys/vault-cred-kr/decrypt", m{"ciphertext": enc.Ciphertext, "context": m{"user": "oh.san"}}, &errOut); code != 400 || errOut.Error != "decryption failed" {
		t.Fatalf("decrypt with another context: %d %q", code, errOut.Error)
	}

	// Keys: create, rotate, version changes.
	var key kms.KeyInfo
	if code := call(t, c, "POST", u+"/v1/keys", m{"name": "recording-sign", "type": "ed25519"}, &key); code != 200 || key.Latest != 1 {
		t.Fatalf("create key: %d %+v", code, key)
	}
	if code := call(t, c, "POST", u+"/v1/keys", m{"name": "recording-sign", "type": "ed25519"}, nil); code != 409 {
		t.Fatalf("create an existing key: %d", code)
	}
	if code := call(t, c, "POST", u+"/v1/keys/otp-seed/rotate", nil, &key); code != 200 || key.Latest != 2 {
		t.Fatalf("rotate: %d %+v", code, key)
	}
	if code := call(t, c, "POST", u+"/v1/keys/recording-sign/rotate", nil, &key); code != 200 || key.Latest != 2 {
		t.Fatalf("rotate the signing key: %d %+v", code, key)
	}
	if code := call(t, c, "POST", u+"/v1/keys/recording-sign/versions/1/retire", nil, &key); code != 200 || key.Versions[0].State != kms.VersionRetired {
		t.Fatalf("retire a version: %d %+v", code, key)
	}
	if code := call(t, c, "POST", u+"/v1/keys/recording-sign/versions/2/retire", nil, nil); code != 400 {
		t.Fatalf("retire the current version: %d", code)
	}
	if code := call(t, c, "POST", u+"/v1/keys/recording-sign/versions/1/explode", nil, nil); code != 404 {
		t.Fatalf("unknown version operation: %d", code)
	}
	if code := call(t, c, "POST", u+"/v1/keys/recording-sign/versions/x/retire", nil, nil); code != 400 {
		t.Fatalf("version that is not a number: %d", code)
	}
	if code := call(t, c, "POST", u+"/v1/keys/recording-sign/schedule-deletion", nil, nil); code != 400 {
		t.Fatalf("schedule the deletion of an active key: %d", code)
	}
	if code := call(t, c, "POST", u+"/v1/keys/recording-sign/disable", nil, &key); code != 200 || key.State != kms.StateDisabled {
		t.Fatalf("disable: %d %+v", code, key)
	}
	if code := call(t, c, "POST", u+"/v1/keys/recording-sign/sign", m{"message": []byte("x")}, nil); code != 409 {
		t.Fatalf("sign with a disabled key: %d", code)
	}
	if code := call(t, c, "POST", u+"/v1/keys/recording-sign/schedule-deletion", nil, &key); code != 200 || key.State != kms.StatePendingDeletion || key.DeleteAfter == nil {
		t.Fatalf("schedule deletion: %d %+v", code, key)
	}
	if code := call(t, c, "POST", u+"/v1/keys/recording-sign/cancel-deletion", nil, &key); code != 200 || key.State != kms.StateDisabled {
		t.Fatalf("cancel deletion: %d %+v", code, key)
	}
	if code := call(t, c, "POST", u+"/v1/keys/recording-sign/enable", nil, &key); code != 200 || key.State != kms.StateActive {
		t.Fatalf("enable: %d %+v", code, key)
	}
	if code := call(t, c, "POST", u+"/v1/keys/otp-seed/disable", nil, nil); code != 200 {
		t.Fatalf("disable a system key: %d", code)
	}
	if code := call(t, c, "POST", u+"/v1/keys/otp-seed/schedule-deletion", nil, nil); code != 400 {
		t.Fatalf("schedule the deletion of a system key: %d", code)
	}
	if code := call(t, c, "POST", u+"/v1/keys/otp-seed/enable", nil, nil); code != 200 {
		t.Fatalf("enable a system key: %d", code)
	}
	if code := call(t, c, "GET", u+"/v1/keys/nope", nil, nil); code != 404 {
		t.Fatalf("unknown key: %d", code)
	}

	// Sign and verify, and the public keys for checking elsewhere.
	var sig struct {
		Signature string `json:"signature"`
	}
	call(t, c, "POST", u+"/v1/keys/recording-sign/sign", m{"message": []byte("digest")}, &sig)
	var ver struct {
		Valid bool `json:"valid"`
	}
	if code := call(t, c, "POST", u+"/v1/keys/recording-sign/verify", m{"message": []byte("digest"), "signature": sig.Signature}, &ver); code != 200 || !ver.Valid {
		t.Fatalf("verify: %d %v", code, ver.Valid)
	}
	var pubs PublicKeys
	if code := call(t, c, "GET", u+"/v1/keys/audit-sign/public", nil, &pubs); code != 200 || len(pubs.Versions[1]) != 32 {
		t.Fatalf("public keys: %d %v", code, pubs)
	}

	// Vault.
	var info kms.SecretInfo
	if code := call(t, c, "PUT", u+"/v1/vault/isilon-prod-01/svc-gate", m{"kind": "password", "value": []byte("pw-1")}, &info); code != 200 || info.Version != 1 {
		t.Fatalf("vault put: %d %+v", code, info)
	}
	var got struct {
		Value []byte         `json:"value"`
		Info  kms.SecretInfo `json:"info"`
	}
	if code := call(t, c, "GET", u+"/v1/vault/isilon-prod-01/svc-gate?reason=session+S-1", nil, &got); code != 200 || string(got.Value) != "pw-1" {
		t.Fatalf("vault get: %d %q", code, got.Value)
	}
	if code := call(t, c, "GET", u+"/v1/vault/isilon-prod-01/svc-gate?version=0", nil, nil); code != 400 {
		t.Fatalf("vault get with version 0: %d", code)
	}
	var list struct {
		Secrets []kms.SecretInfo `json:"secrets"`
	}
	if code := call(t, c, "GET", u+"/v1/vault", nil, &list); code != 200 || len(list.Secrets) != 1 {
		t.Fatalf("vault list: %d %+v", code, list)
	}
	var rw kms.RewrapResult
	if code := call(t, c, "POST", u+"/v1/vault/rewrap", nil, &rw); code != 200 || rw.Current != 1 {
		t.Fatalf("vault rewrap: %d %+v", code, rw)
	}
	if code := call(t, c, "DELETE", u+"/v1/vault/isilon-prod-01/svc-gate", nil, nil); code != 200 {
		t.Fatalf("vault delete: %d", code)
	}
	if code := call(t, c, "GET", u+"/v1/vault/isilon-prod-01/svc-gate", nil, nil); code != 404 {
		t.Fatalf("vault get after delete: %d", code)
	}

	// Seal, and everything that needs keys answers 503.
	if code := call(t, c, "POST", u+"/v1/sys/seal", nil, &st); code != 200 || !st.Sealed {
		t.Fatalf("seal: %d %+v", code, st)
	}
	if code := call(t, c, "POST", u+"/v1/keys/vault-cred-kr/encrypt", m{"plaintext": []byte("x")}, nil); code != 503 {
		t.Fatalf("encrypt while sealed: %d", code)
	}

	// The audit log names the local admin and never holds a value.
	logText, _ := os.ReadFile(filepath.Join(f.dir, "audit.log"))
	if !strings.Contains(string(logText), `"actor":"local-admin"`) || !strings.Contains(string(logText), `"reason":"session S-1"`) {
		t.Fatal("the audit log lacks the actor or the reason")
	}
	if strings.Contains(string(logText), "pw-1") || strings.Contains(string(logText), "cHctMQ") {
		t.Fatal("the audit log holds a vault value")
	}
}

func TestBadRequests(t *testing.T) {
	f := newFixture(t, nil)
	f.setUp()
	c, u := f.local.Client(), f.local.URL
	cases := []struct {
		name, method, path, body string
		want                     int
	}{
		{"not JSON", "POST", "/v1/keys/vault-cred-kr/encrypt", "hello", 400},
		{"unknown field", "POST", "/v1/keys/vault-cred-kr/encrypt", `{"plaintext":"eA==","contxt":{}}`, 400},
		{"two values", "POST", "/v1/keys/vault-cred-kr/encrypt", `{"plaintext":"eA=="}{"plaintext":"eA=="}`, 400},
		{"plaintext is not base64", "POST", "/v1/keys/vault-cred-kr/encrypt", `{"plaintext":"***"}`, 400},
		{"share is not hex", "POST", "/v1/sys/unseal", `{"share":"zz"}`, 400},
		{"too large", "POST", "/v1/keys/vault-cred-kr/encrypt", `{"plaintext":"` + strings.Repeat("A", maxBody) + `"}`, 400},
		{"bad key name", "POST", "/v1/keys", `{"name":"Bad Name","type":"aes256-gcm"}`, 400},
		{"wrong method", "DELETE", "/v1/keys/otp-seed", "", 405},
		{"unknown path", "GET", "/v1/nothing", "", 404},
	}
	for _, tc := range cases {
		var in any
		if tc.body != "" {
			in = tc.body
		}
		if code := call(t, c, tc.method, u+tc.path, in, nil); code != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, code, tc.want)
		}
	}
}

func TestClientListIsChecked(t *testing.T) {
	bad := map[string][]Client{
		"unknown permission": {{Name: "gate", Allow: []string{"keys.everything"}}},
		"repeated name":      {{Name: "gate"}, {Name: "gate"}},
		"empty name":         {{Allow: []string{PermStatus}}},
		"star in the middle": {{Name: "gate", Allow: []string{PermEncrypt}, Keys: []string{"vault-*-kr"}}},
		"two stars":          {{Name: "gate", Allow: []string{PermEncrypt}, Keys: []string{"vault-**"}}},
		"empty key pattern":  {{Name: "gate", Allow: []string{PermEncrypt}, Keys: []string{""}}},
	}
	for name, clients := range bad {
		if _, err := New(nil, clients, Hardening{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestKeyPatterns(t *testing.T) {
	gate := Client{Name: "gate-kr-01", Allow: []string{PermEncrypt}, Keys: []string{"vault-cred-*", "app-key"}}
	for key, want := range map[string]bool{
		"vault-cred-kr": true, "vault-cred-us": true, "vault-cred-": true, "app-key": true,
		"vault-cred": false, "vault-kr": false, "app-key-2": false, "audit-sign": false, "xvault-cred-kr": false, "otp-seed": false,
	} {
		if got := gate.allows(PermEncrypt, key); got != want {
			t.Errorf("%q with vault-cred-* and app-key: %v, want %v", key, got, want)
		}
	}
	if gate.allows(PermDecrypt, "app-key") {
		t.Error("a permission that is not listed was allowed")
	}
	none := Client{Name: "monitor", Allow: []string{PermEncrypt}}
	if none.allows(PermEncrypt, "otp-seed") {
		t.Error("a client with no key list may use a key")
	}
	all := Client{Name: "admin", Allow: []string{PermEncrypt}, Keys: []string{"*"}}
	if !all.allows(PermEncrypt, "anything") {
		t.Error("\"*\" does not cover every key")
	}
}

// pki is a throwaway certificate authority for the tests.
type pki struct {
	t    *testing.T
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	pool *x509.CertPool
	n    int64
}

func newPKI(t *testing.T, name string) *pki {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &pki{t: t, key: key, cert: cert, pool: pool, n: 1}
}

func (p *pki) issue(name string, server bool) tls.Certificate {
	p.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		p.t.Fatal(err)
	}
	p.n++
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(p.n), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = []string{"127.0.0.1", "localhost"}
		tmpl.IPAddresses = nil
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.cert, &key.PublicKey, p.key)
	if err != nil {
		p.t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestKeyAPINeedsACertificateAndAPolicy(t *testing.T) {
	clients := []Client{
		{Name: "gate-kr-01", Allow: []string{PermStatus, PermEncrypt, PermDecrypt, PermVaultRead}, Keys: []string{"vault-cred-kr"}},
		{Name: "monitor", Allow: []string{PermStatus}},
	}
	f := newFixture(t, clients)
	f.setUp()

	ca := newPKI(t, "node-ca")
	stranger := newPKI(t, "another-ca")
	ts := httptest.NewUnstartedServer(f.srv.NetworkHandler())
	ts.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{ca.issue("kms-kr-01", true)},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    ca.pool,
	}
	ts.StartTLS()
	defer ts.Close()
	u := strings.Replace(ts.URL, "127.0.0.1", "localhost", 1)

	client := func(certs ...tls.Certificate) *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: ca.pool, Certificates: certs}}}
	}
	refused := func(name string, c *http.Client) {
		t.Helper()
		resp, err := c.Get(u + "/v1/sys/status")
		if err == nil {
			resp.Body.Close()
			t.Fatalf("%s: the connection was accepted with status %d", name, resp.StatusCode)
		}
	}
	refused("no certificate", client())
	refused("certificate from another CA", client(stranger.issue("gate-kr-01", false)))

	gate := client(ca.issue("gate-kr-01", false))
	monitor := client(ca.issue("monitor", false))
	unknown := client(ca.issue("gate-kr-99", false))

	var st statusOut
	if code := call(t, gate, "GET", u+"/v1/sys/status", nil, &st); code != 200 || st.Sealed {
		t.Fatalf("gate status: %d %+v", code, st)
	}
	// A valid certificate without a client entry may do nothing at all.
	if code := call(t, unknown, "GET", u+"/v1/sys/status", nil, nil); code != 403 {
		t.Fatalf("unlisted client: %d", code)
	}

	var enc struct {
		Ciphertext string `json:"ciphertext"`
	}
	if code := call(t, gate, "POST", u+"/v1/keys/vault-cred-kr/encrypt", m{"plaintext": []byte("seed")}, &enc); code != 200 {
		t.Fatalf("gate encrypt with its key: %d", code)
	}
	denied := []struct {
		name   string
		c      *http.Client
		method string
		path   string
		body   any
	}{
		{"gate, the key of the account secrets", gate, "POST", "/v1/keys/otp-seed/encrypt", m{"plaintext": []byte("x")}},
		{"gate, the key of the account secrets (decrypt)", gate, "POST", "/v1/keys/otp-seed/decrypt", m{"ciphertext": enc.Ciphertext}},
		{"gate, a key not in its list", gate, "POST", "/v1/keys/vault-cred-us/encrypt", m{"plaintext": []byte("x")}},
		{"gate, signing", gate, "POST", "/v1/keys/audit-sign/sign", m{"message": []byte("x")}},
		{"gate, rotating", gate, "POST", "/v1/keys/otp-seed/rotate", nil},
		{"gate, sealing", gate, "POST", "/v1/sys/seal", nil},
		{"gate, vault write", gate, "PUT", "/v1/vault/isilon-prod-01/root", m{"kind": "password", "value": []byte("x")}},
		{"gate, vault list", gate, "GET", "/v1/vault", nil},
		{"monitor, decrypt", monitor, "POST", "/v1/keys/vault-cred-kr/decrypt", m{"ciphertext": enc.Ciphertext}},
		{"monitor, vault read", monitor, "GET", "/v1/vault/isilon-prod-01/svc-gate", nil},
		{"monitor, key list", monitor, "GET", "/v1/keys", nil},
		{"monitor, init", monitor, "POST", "/v1/sys/init", m{"shares": 5, "threshold": 3}},
	}
	for _, d := range denied {
		if code := call(t, d.c, d.method, u+d.path, d.body, nil); code != 403 {
			t.Errorf("%s: status %d, want 403", d.name, code)
		}
	}
	if !f.core.Status().Initialized || f.core.Status().Sealed {
		t.Fatal("a denied request changed the seal state")
	}

	logText, _ := os.ReadFile(filepath.Join(f.dir, "audit.log"))
	for _, want := range []string{
		`"actor":"gate-kr-01"`, `"action":"api.denied"`, `"outcome":"denied"`,
		`"actor":"gate-kr-99"`, `"target":"POST /v1/keys/otp-seed/encrypt"`, `"reason":"keys.encrypt"`,
	} {
		if !strings.Contains(string(logText), want) {
			t.Errorf("audit log lacks %s", want)
		}
	}
	if rep, err := audit.Verify(bytes.NewReader(logText), nil); err != nil {
		t.Fatalf("audit chain: %v (%+v)", err, rep)
	}
}

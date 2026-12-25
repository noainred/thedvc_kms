package api

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Key shares are shown at the key node itself. A caller on the network
// gets none, not even one that was given every permission there is (but
// that of a firewall, which goes with no other).
func TestSharesStayAtTheKeyNode(t *testing.T) {
	var all []string
	for p := range knownPerms {
		if p != PermAccountsIPs {
			all = append(all, p)
		}
	}
	f := newFixture(t, []Client{{Name: "gate-kr-01", Allow: all, Keys: []string{"vault-cred-kr"}, Door: "console"}})
	net := f.srv.NetworkHandler()
	ask := func(method, path, body string) int {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		cert := &x509.Certificate{Subject: pkix.Name{CommonName: "gate-kr-01"}}
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
		w := httptest.NewRecorder()
		net.ServeHTTP(w, r)
		return w.Code
	}
	if code := ask("GET", "/v1/sys/status", ""); code != 200 {
		t.Fatalf("the caller is not known: %d", code)
	}
	for _, p := range []string{"POST /v1/sys/init", "POST /v1/sys/init/begin", "POST /v1/sys/init/finish", "POST /v1/sys/share/show", "POST /v1/sys/share/confirm",
		"POST /v1/sys/share/drop", "GET /v1/sys/root-key", "POST /v1/sys/rekey/plan", "POST /v1/sys/rekey/begin", "POST /v1/sys/rekey/finish", "POST /v1/sys/rekey/stop"} {
		method, path, _ := strings.Cut(p, " ")
		if code := ask(method, path, `{"shares":5,"threshold":3}`); code != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", p, code)
		}
	}
	if f.core.Status().Initialized {
		t.Fatal("initialized from the network")
	}
	// Nor can the permission of before be listed.
	if _, err := New(f.core, []Client{{Name: "gate-kr-01", Allow: []string{"sys.init"}}}, Hardening{}); err == nil {
		t.Fatal("a client was allowed to initialize")
	}
}

// At the key node a share can be entered the way it was written down.
func TestShareAsWritten(t *testing.T) {
	want := strings.Repeat("0a", 33)
	for _, s := range []string{want, strings.ToUpper(want), "  " + want[:20] + " " + want[20:40] + "\n\t" + want[40:] + "\r\n"} {
		if b, err := decodeShare(s); err != nil || len(b) != 33 || b[0] != 10 {
			t.Errorf("%q: %v %v", s, b, err)
		}
	}
	for _, s := range []string{"0", "0x0a", "zz", "0a-0b"} {
		if _, err := decodeShare(s); err == nil {
			t.Errorf("%q was taken for a share", s)
		}
	}
	if _, err := decodeShares([]string{want, "zz"}); err == nil {
		t.Error("one bad share among good ones was taken")
	}
}

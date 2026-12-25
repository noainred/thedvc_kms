package api_test

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/identity"
	"github.com/noainred/thedvc_kms/internal/kmstest"
)

// call asks over the network, as the node whose file is at path, or at the
// key node's own terminal if path is empty.
func call(t *testing.T, n *kmstest.Node, path, method, route string, in any) (int, map[string]any) {
	t.Helper()
	body, _ := json.Marshal(in)
	var status int
	var raw []byte
	if path == "" {
		w := httptest.NewRecorder()
		n.Local().ServeHTTP(w, httptest.NewRequest(method, route, bytes.NewReader(body)))
		status, raw = w.Code, w.Body.Bytes()
	} else {
		id, err := identity.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		tr := &http.Transport{TLSClientConfig: id.TLS("127.0.0.1")}
		defer tr.CloseIdleConnections()
		req, _ := http.NewRequest(method, "https://"+n.Addr+route, bytes.NewReader(body))
		resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		status = resp.StatusCode
		raw, _ = io.ReadAll(resp.Body)
	}
	out := map[string]any{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("%s %s: %v\n%s", method, route, err, raw)
		}
	}
	return status, out
}

func TestNodesOverTheAPI(t *testing.T) {
	n := kmstest.StartIssuing(t,
		api.Client{Name: "gate-kr-01", Allow: []string{api.PermStatus}},
		api.Client{Name: "portal-kr-01", Allow: []string{api.PermStatus}})
	gate := n.Enroll("gate-kr-01")
	is := func(what string, got int, out map[string]any, want int, reason string) {
		t.Helper()
		if r, _ := out["reason"].(string); got != want || r != reason {
			t.Fatalf("%s: %d %v, want %d %q", what, got, out, want, reason)
		}
	}
	status, out := call(t, n, gate, "GET", "/v1/sys/status", nil)
	is("a node that is enrolled", status, out, 200, "")
	status, out = call(t, n, gate, "GET", "/v1/keys", nil)
	is("what it was not given", status, out, 403, "")
	// Who is a node is decided at the key node's own terminal only.
	for _, r := range [][2]string{{"GET", "/v1/nodes"}, {"POST", "/v1/nodes/ca/request"}, {"POST", "/v1/nodes/ca/install"}, {"POST", "/v1/nodes/portal-kr-01/code"}, {"POST", "/v1/nodes/portal-kr-01/revoke"}} {
		status, out = call(t, n, gate, r[0], r[1], map[string]string{"reason": "x"})
		is(r[1], status, out, 403, "")
	}
	// Renewing is for the node itself, and for nobody at the terminal.
	status, out = call(t, n, "", "POST", "/v1/node/renew", nil)
	is("renewing at the terminal", status, out, 403, "")
	status, out = call(t, n, gate, "POST", "/v1/node/renew", map[string][]byte{"csr": []byte("noise")})
	is("a request that is noise", status, out, 400, "")

	// A code: without an approver while there is none.
	reason := map[string]any{"reason": "새 서버"}
	status, out = call(t, n, "", "POST", "/v1/nodes/portal-kr-01/code", reason)
	is("a code before there are approvers", status, out, 200, "")
	if _, err := identity.ParseCode(out["code"].(string)); err != nil {
		t.Fatal(err)
	}
	status, out = call(t, n, "", "POST", "/v1/nodes/portal-kr-01/code", map[string]any{"reason": "x", "approval": map[string]string{"email": "jung.ciso@corp.example", "otp": "123456"}})
	is("an approver who is not there", status, out, 400, "")
	jung := n.Approvers()[0]
	_, out = call(t, n, "", "GET", "/v1/nodes", nil)
	if out["approver"] != true || out["on"] != true {
		t.Fatalf("%v", out)
	}
	status, out = call(t, n, "", "POST", "/v1/nodes/portal-kr-01/code", reason)
	is("without the approver", status, out, 400, "")
	approved := func(why string, otp string) map[string]any {
		return map[string]any{"reason": why, "approval": map[string]string{"email": jung, "otp": otp}}
	}
	status, out = call(t, n, "", "POST", "/v1/nodes/portal-kr-01/code", approved("x", "000000"))
	is("a wrong OTP", status, out, 403, "mismatch")
	// An OTP is not used up on what would fail for another cause.
	otp := n.NextOTP(jung)
	for name, c := range map[string]struct {
		node string
		in   map[string]any
	}{"no such caller": {"gate-us-01", approved("x", otp)}, "no reason": {"portal-kr-01", approved(" ", otp)}, "a link for a reason": {"portal-kr-01", approved("see https://x.example", otp)}} {
		status, out = call(t, n, "", "POST", "/v1/nodes/"+c.node+"/code", c.in)
		if status != 400 {
			t.Fatalf("%s: %d %v", name, status, out)
		}
	}
	status, out = call(t, n, "", "POST", "/v1/nodes/portal-kr-01/code", approved("새 서버", otp))
	is("with the approver", status, out, 200, "")
	n.WaitMail("park.sec@", `노드 등록 코드가 만들어졌습니다[\s\S]*portal-kr-01[\s\S]*승인: jung.ciso`)
	status, out = call(t, n, "", "POST", "/v1/nodes/portal-kr-01/code", approved("새 서버", otp))
	is("the same OTP again", status, out, 403, "mismatch")

	// A certificate for the node CA: looked at first, then approved.
	status, out = call(t, n, "", "POST", "/v1/nodes/ca/request", map[string]bool{"new": true})
	is("a request", status, out, 200, "")
	root, err := os.ReadFile(n.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	ca := map[string]any{"cert": string(n.SignCA([]byte(out["request"].(string)))), "root": string(root), "try": true}
	status, out = call(t, n, "", "POST", "/v1/nodes/ca/install", ca)
	is("only looking", status, out, 200, "")
	ca["try"] = false
	status, out = call(t, n, "", "POST", "/v1/nodes/ca/install", ca)
	is("installing without an approver", status, out, 400, "")
	_, out = call(t, n, "", "GET", "/v1/nodes", nil)
	if v := out["ca"].(map[string]any)["key_version"]; v != 1.0 {
		t.Fatalf("installed without approval: version %v", v)
	}
	ca["approval"] = map[string]string{"email": jung, "otp": n.NextOTP(jung)}
	status, out = call(t, n, "", "POST", "/v1/nodes/ca/install", ca)
	is("installing", status, out, 200, "")
	n.WaitMail("park.sec@", `노드 CA의 인증서가 바뀌었습니다`)

	// Shut out: the node can tell it from a key node that is sealed.
	status, out = call(t, n, "", "POST", "/v1/nodes/gate-kr-01/revoke", map[string]string{"reason": " "})
	is("revoking for no reason", status, out, 400, "reason.required")
	status, out = call(t, n, "", "POST", "/v1/nodes/gate-kr-01/revoke", map[string]string{"reason": "서버 반납"})
	is("revoking", status, out, 200, "")
	n.WaitMail("jung.ciso@", `노드의 인증서를 폐기했습니다[\s\S]*서버 반납`)
	status, out = call(t, n, gate, "GET", "/v1/sys/status", nil)
	is("a node that is shut out", status, out, 503, api.ReasonNode)
	status, out = call(t, n, gate, "POST", "/v1/node/renew", nil)
	is("a renewal by it", status, out, 503, api.ReasonNode)
	if strings.Contains(n.Audit(), otp) {
		t.Fatal("an OTP is in the audit log")
	}
}

// A key node that goes by the company's certificates issues none.
func TestNoNodesWithTheCompanysCA(t *testing.T) {
	n := kmstest.Start(t, api.Client{Name: "gate-kr-01", Allow: []string{api.PermStatus}})
	status, out := call(t, n, "", "GET", "/v1/nodes", nil)
	if status != 200 || out["on"] != false {
		t.Fatalf("%d %v", status, out)
	}
	for _, r := range []string{"/v1/nodes/ca/request", "/v1/nodes/ca/install", "/v1/nodes/gate-kr-01/code", "/v1/nodes/gate-kr-01/revoke"} {
		if status, out = call(t, n, "", "POST", r, nil); status != 400 {
			t.Fatalf("%s: %d %v", r, status, out)
		}
	}
	cert, key := n.ClientCert("gate-kr-01")
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{Certificates: []tls.Certificate{pair}, InsecureSkipVerify: true}}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Post("https://"+n.Addr+"/v1/node/renew", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("renewing: %d", resp.StatusCode)
	}
	// Nor can it be listed as a permission.
	for _, p := range []string{"(node)", "(local)"} {
		if _, err := api.New(n.Core, []api.Client{{Name: "x", Allow: []string{p}}}, api.Hardening{}); err == nil {
			t.Errorf("%s can be listed", p)
		}
	}
}

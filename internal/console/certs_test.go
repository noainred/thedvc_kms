package console

import (
	"net/http"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/kmstest"
)

// The screen says which nodes are let in and why one is not, to those who
// decide and those who audit.
func TestCertsScreen(t *testing.T) {
	t.Parallel()
	only := []string{api.PermAccountsIPs}
	r := newRigOf(t, kmstest.StartIssuing, api.Client{Name: "portal-01", Allow: only}, api.Client{Name: "gate-kr-02", Allow: only})
	r.withAccounts()
	r.node.Enroll("gate-kr-02")
	if err := r.node.Nodes.Revoke(kmstest.Admin, "gate-kr-02", "서버 <b>교체</b>", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.node.Nodes.NewCode(kmstest.Admin, "portal-01", "설치", ""); err != nil {
		t.Fatal(err)
	}

	r.login(park, parkPC)
	p := r.get("/certs")
	keep(t, "certs", p)
	clean(t, "certs", p)
	has(t, "certs", p, `class="area on" href="/certs" aria-current="true">키 관리`, `class="on" aria-current="page">인증서 · CA`, `href="/requests">접속 통제`,
		`<div class="l">유효한 노드 인증서</div><div class="n">1</div>`, `<div class="l">다시 등록할 노드</div><div class="n">1</div>`,
		`<span class="mono">gate-kr-01</span></th><td><span class="chip g">정상</span>`, `<span class="mono">gate-kr-02</span></th><td><span class="chip a">폐기됨 · 다시 등록</span>`,
		`<span class="mono">portal-01</span></th><td><span class="chip">등록 대기</span>`, "등록 코드가 ", "서버 &lt;b&gt;교체&lt;/b&gt;", "키 노드 서버의 관리자",
		"node-ca 키 v1", time.Now().UTC().AddDate(1, 0, 0).Format("2006-01")+"-", "루트 CA 인증서의 SHA-256")
	lacks(t, "certs", p, "<b>교체", `role="alert"`)

	// An auditor reads it, an operator is not shown it, and neither is
	// somebody without a session.
	r.login(jung, jungPC)
	if p = r.get("/certs"); p.status != http.StatusOK {
		t.Errorf("an auditor gets %d", p.status)
	}
	r.login(han, hanPC)
	if p = r.get("/certs"); p.status != http.StatusForbidden {
		t.Errorf("an operator gets %d", p.status)
	}
	lacks(t, "for an operator", p, "gate-kr-02", "SHA-256")
	r.browser()
	if p = r.get("/certs"); p.path == "/certs" {
		t.Errorf("without a login the page is at %q", p.path)
	}
	lacks(t, "without a login", p, "gate-kr-02")
}

// With the company's own certificates there is nothing to list, and the
// screen says so instead of showing an empty list.
func TestCertsScreenWithCompanyCA(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.login(park, parkPC)
	p := r.get("/certs")
	keep(t, "certs-company", p)
	clean(t, "certs", p)
	has(t, "certs", p, "회사 CA가 서명한 인증서를 씁니다")
	lacks(t, "certs", p, "노드 인증서</h2>")
}

func TestShortForms(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"5f2a91bb07": "5F:2A:91:BB", "f2a91": "0F:2A:91", "": ""} {
		if got := short(in); got != want {
			t.Errorf("short(%q) = %q, not %q", in, got, want)
		}
	}
	if got := groups("0123456789abcdef01"); got != "01234567 89abcdef 01" {
		t.Errorf("groups: %q", got)
	}
	if got := commonName("CN=dvc-node-ca,O=the DVC Gate KMS"); got != "dvc-node-ca" {
		t.Errorf("commonName: %q", got)
	}
}

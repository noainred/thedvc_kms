package console

import (
	"net/http"
	"testing"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/kmstest"
)

// The screen says which PC is let in where, and what each node says it
// has in force; it does not call a list in force that is not.
func TestFirewallScreen(t *testing.T) {
	t.Parallel()
	only := []string{api.PermAccountsIPs}
	r := newRig(t, api.Client{Name: "gate-kr-01-fw", Allow: only}, api.Client{Name: "gate-kr-02-fw", Allow: only})
	r.withAccounts()
	nam := r.node.Apply(account.Application{Name: "남운영", Email: "nam.ops@" + kmstest.Domain, Dept: "운영팀", Phone: "02-555-0151",
		IP: "10.20.1.23", Role: account.RoleOperator, Reason: "야간 운영"})
	if _, err := r.node.Directory.RequestChange(kmstest.Admin, account.DoorPortal, han, r.node.NextOTP(han),
		account.Change{Kind: account.ChangeIP, IP: "10.20.1.77", Reason: "자리 이동"}); err != nil {
		t.Fatal(err)
	}
	sync := func(node, applied, restored string) string {
		t.Helper()
		l, err := r.node.Directory.FirewallSync(kms.Actor{Name: node, Source: "test"}, applied, restored)
		if err != nil {
			t.Fatal(err)
		}
		return l.Revision()
	}
	inForce := func(node string) { sync(node, sync(node, "", ""), "") }
	row := func(local, ip, doors, state, nodes string) string {
		return `<span class="mono">` + local + `</span></th><td><span class="mono">` + ip + `</span></td><td>` + doors + `</td><td><span class="chip` + state + `</span></td><td>` + nodes + `</td>`
	}

	r.login(park, parkPC)
	p := r.get("/firewall")
	clean(t, "firewall", p)
	has(t, "before any node was heard from", p, "허용 목록이 적용되지 않은 노드가 있습니다", "0 / 2 노드", "연결된 적 없음", "아직 적용한 적 없음",
		row("han.dr", hanPC, "관리 콘솔", ` a">적용 전`, "0 / 2"), `class="on" aria-current="page">방화벽`)

	inForce("gate-kr-01-fw")
	p = r.get("/firewall")
	has(t, "one node of two", p, "1 / 2 노드", row("han.dr", hanPC, "관리 콘솔", ` a">일부 노드에 적용`, "1 / 2"))

	inForce("gate-kr-02-fw")
	p = r.get("/firewall")
	keep(t, "firewall", p)
	clean(t, "firewall", p)
	has(t, "both nodes", p, "2 / 2 노드", row("han.dr", hanPC, "관리 콘솔", ` g">적용됨`, "2 / 2"), row("kim.storage", kimPC, "장비 접속 · 관리 콘솔", ` g">적용됨`, "2 / 2"),
		row("nam.ops", "10.20.1.23", "관리 콘솔", ` a">승인 대기 · `+nam, "0 / 2"), row("han.dr", "10.20.1.77", "지금과 같음", ` a">변경 승인 대기 · C-0001`, "0 / 2"),
		`href="/users/lock?account=han.dr%40`+kmstest.Domain+`"`, "승인 대기 2 · 활성화 대기 0", "관리 콘솔 5 · 장비 접속 1")
	lacks(t, "both nodes", p, "적용되지 않은 노드가 있습니다", "한사용", "02-555-0131", `account=park.sec`)

	// An account is closed. Until the nodes say so, its PC still gets in.
	if err := r.node.Directory.Lock(kmstest.Admin, park, han, "부서 이동"); err != nil {
		t.Fatal(err)
	}
	p = r.get("/firewall")
	has(t, "right after the lock", p, "0 / 2 노드", row("han.dr", hanPC, "관리 콘솔", ` a">제거 중 · 부서 이동`, "2 / 2"), `chip a">적용 중`)
	inForce("gate-kr-01-fw")
	inForce("gate-kr-02-fw")
	sync("gate-kr-02-fw", "", account.RulesChanged)
	inForce("gate-kr-02-fw")
	p = r.get("/firewall")
	keep(t, "firewall-locked", p)
	has(t, "after the nodes followed", p, row("han.dr", hanPC, "관리 콘솔", `">제거됨 · 부서 이동`, "0 / 2"), "2 / 2 노드")

	// A node that falls silent does not count, whatever it had.
	r.node.Advance(account.FirewallQuiet)
	inForce("gate-kr-01-fw")
	p = r.get("/firewall")
	keep(t, "firewall-lost", p)
	has(t, "a silent node", p, "1 / 2 노드", `chip r">연결 끊김`, row("oh.san", "10.20.1.22", "관리 콘솔", ` a">일부 노드에 적용`, "1 / 2"))

	// An auditor reads it and has nothing to press; an operator is not shown it.
	r.login(jung, jungPC)
	p = r.get("/firewall")
	has(t, "the auditor", p, "oh.san")
	lacks(t, "the auditor", p, "계정 잠금</a>")
	r.login(oh, "10.20.1.22")
	if p = r.get("/firewall"); p.status != http.StatusForbidden {
		t.Errorf("the operator got the screen with %d", p.status)
	}
	lacks(t, "the operator", p, parkPC, "gate-kr-01-fw")
}

// Without a node that keeps a firewall the screen says what that means.
func TestNoFirewall(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.login(park, parkPC)
	p := r.get("/firewall")
	keep(t, "firewall-none", p)
	has(t, "no node", p, "어느 PC에서나 로그인 화면이 열립니다", "0 / 0 노드", `chip a">적용 전`)
	lacks(t, "no node", p, `g">적용됨`)
}

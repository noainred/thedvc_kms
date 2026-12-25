package api_test

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/cluster"
	"github.com/noainred/thedvc_kms/internal/identity"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/kmstest"
)

// group stands for the other key nodes.
type group struct {
	in     bool
	view   cluster.View
	did    []string
	by     string
	reason string
}

func (g *group) note(what, reason, by string) {
	g.did, g.reason, g.by = append(g.did, what), reason, by
}

func (g *group) View(context.Context) (cluster.View, bool) {
	v := g.view
	v.Name = "kms-kr-01"
	return v, g.in
}

func (g *group) Begin(_ context.Context, _ kms.Actor, reason, by string) error {
	g.note("begin", reason, by)
	g.in = true
	return nil
}

func (g *group) Invite(_ kms.Actor, standby bool, reason, by string) (string, time.Time, error) {
	g.note("invite", reason, by)
	return "CODE", time.Now(), nil
}

func (g *group) Join(_ context.Context, _ kms.Actor, leader, _ string, discard bool, reason, by string) error {
	g.note("join "+leader, reason, by)
	return nil
}

func (g *group) CanRemove(name string) error {
	if name == "kms-kr-09" {
		return fmt.Errorf("%w: there is no such member", cluster.ErrInvalid)
	}
	return nil
}

func (g *group) Promote(_ context.Context, _ kms.Actor, reason, numbers string) error {
	g.note("promote "+numbers, reason, "")
	return nil
}

func (g *group) Remove(_ kms.Actor, name, reason, by string) error {
	g.note("remove "+name, reason, by)
	return nil
}

func (g *group) HandOver(_ kms.Actor, to string) (string, error) {
	g.note("hand-over "+to, "", "")
	return "kms-kr-02", nil
}

func TestClusterRoutes(t *testing.T) {
	n := kmstest.StartIssuing(t, api.Client{Name: "gate-kr-01", Allow: []string{api.PermStatus, api.PermKeysManage}, Keys: []string{"*"}})
	gate := n.Enroll("gate-kr-01")
	if status, out := call(t, n, "", "GET", "/v1/cluster", nil); status != 200 || out["configured"] != false {
		t.Fatalf("without any: %d %v", status, out)
	}
	begin := map[string]any{"reason": "한 대가 죽어도 계속되게"}
	if status, out := call(t, n, "", "POST", "/v1/cluster/begin", begin); status != 400 {
		t.Fatalf("without any: %d %v", status, out)
	}
	g := &group{}
	n.SetCluster(g)
	code := identity.JoinCode{Secret: [16]byte{1}}.String()
	all := [][2]string{{"GET", "/v1/cluster"}, {"POST", "/v1/cluster/begin"}, {"POST", "/v1/cluster/invite"}, {"POST", "/v1/cluster/join"}, {"POST", "/v1/cluster/remove"}, {"POST", "/v1/cluster/hand-over"}, {"POST", "/v1/cluster/promote"}}
	for _, r := range all {
		if status, out := call(t, n, gate, r[0], r[1], map[string]any{"reason": "x", "name": "kms-kr-02", "leader": "10.0.0.1:8201", "code": code}); status != 403 {
			t.Errorf("%v from another node: %d %v", r, status, out)
		}
	}
	if status, _ := call(t, n, "", "POST", "/v1/cluster/invite", begin); status != 400 || len(g.did) != 0 {
		t.Fatalf("a code before there is a cluster: %d %v", status, g.did)
	}
	if status, out := call(t, n, "", "POST", "/v1/cluster/begin", begin); status != 200 || g.reason != begin["reason"] {
		t.Fatalf("before there are approvers: %d %v", status, out)
	}
	if status, _ := call(t, n, "", "POST", "/v1/cluster/begin", begin); status != 400 {
		t.Fatalf("begun twice: %d", status)
	}

	jung := n.Approvers()[0]
	g.did = nil
	with := func(reason, name, otp string) map[string]any {
		m := map[string]any{"reason": reason, "approval": map[string]string{"email": jung, "otp": otp}}
		if name != "" {
			m["name"] = name
		}
		return m
	}
	otp := n.NextOTP(jung)
	for name, c := range map[string]struct {
		path string
		in   map[string]any
		want int
	}{
		"nobody approved a code":    {"invite", begin, 400},
		"nobody approved a removal": {"remove", map[string]any{"reason": "x", "name": "kms-kr-02"}, 400},
		"a wrong OTP":               {"invite", with("x", "", "000000"), 403},
		"no reason":                 {"invite", with(" ", "", otp), 400},
		"no name":                   {"remove", with("x", "", otp), 400},
		"a name that is none":       {"remove", with("x", "../x", otp), 400},
		"another code":              {"join", map[string]any{"leader": "10.0.0.1:8201", "code": "x"}, 400},
		"a link as the place":       {"join", map[string]any{"leader": "https://10.0.0.1:8201/", "code": code}, 400},
	} {
		if status, out := call(t, n, "", "POST", "/v1/cluster/"+c.path, c.in); status != c.want || len(g.did) != 0 {
			t.Fatalf("%s: %d %v %v", name, status, out, g.did)
		}
	}
	if status, out := call(t, n, "", "POST", "/v1/cluster/invite", with("노드 추가", "", otp)); status != 200 || out["code"] != "CODE" || g.by != jung {
		t.Fatalf("%d %v %+v", status, out, g)
	}
	if status, _ := call(t, n, "", "POST", "/v1/cluster/remove", with("x", "kms-kr-02", otp)); status != 403 {
		t.Fatalf("an OTP was good twice: %d", status)
	}
	// What cannot be done does not use up an OTP.
	next := n.NextOTP(jung)
	if status, _ := call(t, n, "", "POST", "/v1/cluster/remove", with("교체", "kms-kr-09", next)); status != 400 {
		t.Fatalf("one that is not there was taken out: %d", status)
	}
	if status, out := call(t, n, "", "POST", "/v1/cluster/remove", with("교체", "kms-kr-02", next)); status != 200 || g.did[len(g.did)-1] != "remove kms-kr-02" {
		t.Fatalf("%d %v %+v", status, out, g)
	}
	if status, out := call(t, n, "", "POST", "/v1/cluster/hand-over", map[string]any{}); status != 200 || out["name"] != "kms-kr-02" {
		t.Fatalf("%d %v", status, out)
	}
	// Going on alone is for the holders of the shares.
	promote := func(reason string, shares ...[]byte) (int, map[string]any) {
		var list []string
		for _, s := range shares {
			list = append(list, hex.EncodeToString(s))
		}
		return call(t, n, "", "POST", "/v1/cluster/promote", map[string]any{"reason": reason, "shares": list})
	}
	g.did = nil
	for name, status := range map[string]int{
		"no shares":  first(promote("x")),
		"too few":    first(promote("x", n.Shares[:2]...)),
		"one twice":  first(promote("x", n.Shares[0], n.Shares[1], n.Shares[1])),
		"no reason":  first(promote("  ", n.Shares[:3]...)),
		"not shares": first(promote("x", []byte("a"), []byte("b"), []byte("c"))),
	} {
		if status != 400 || len(g.did) != 0 {
			t.Errorf("%s: %d %v", name, status, g.did)
		}
	}
	if status, out := promote("주 리전 화재", n.Shares[2:5]...); status != 200 || g.did[0] != "promote 3,4,5" || g.reason != "주 리전 화재" {
		t.Fatalf("%d %v %+v", status, out, g)
	}
	if text := n.Audit(); strings.Contains(text, hex.EncodeToString(n.Shares[2])) {
		t.Fatal("the audit log holds a share")
	}
	if text := n.Audit(); strings.Contains(text, otp) || strings.Contains(text, code) || !strings.Contains(text, "cluster.approve") {
		t.Fatal("the audit log holds an OTP or a code, or not who approved")
	}
	// Sealed, it does not use up an OTP for what cannot be recorded.
	n.Core.Seal(kms.System)
	g.did = nil
	if status, _ := call(t, n, "", "POST", "/v1/cluster/invite", with("x", "", "123456")); status != 503 || len(g.did) != 0 {
		t.Fatalf("while it is sealed: %d", status)
	}
}

func first(status int, _ map[string]any) int { return status }

// Whoever has the only copy of the keys does not give it up without an
// approver, whether it works by itself or is the only one of a cluster.
func TestClusterDiscard(t *testing.T) {
	n := kmstest.StartIssuing(t, api.Client{Name: "gate-kr-01", Allow: []string{api.PermStatus}, Keys: []string{"*"}})
	jung := n.Approvers()[0]
	g := &group{}
	n.SetCluster(g)
	in := map[string]any{"reason": "하나로 합침", "leader": "10.0.0.1:8201", "code": identity.JoinCode{Secret: [16]byte{1}}.String(), "discard": true}
	self, other := cluster.Seen{Member: cluster.Member{Name: "kms-kr-01"}}, cluster.Seen{Member: cluster.Member{Name: "kms-kr-02"}}
	for name, c := range map[string]struct {
		in   bool
		view cluster.View
		want int
	}{
		"by itself":                    {false, cluster.View{}, 400},
		"the only one of a cluster":    {true, cluster.View{Leader: "kms-kr-01", Members: []cluster.Seen{self}}, 400},
		"the only one, and not ready":  {true, cluster.View{Members: []cluster.Seen{self}}, 400},
		"one that leads":               {true, cluster.View{Leader: "kms-kr-01", Members: []cluster.Seen{self, other}}, 400},
		"one that follows":             {true, cluster.View{Leader: "kms-kr-02", Members: []cluster.Seen{self, other}}, 200},
		"one that was taken out":       {true, cluster.View{Removed: true, Members: []cluster.Seen{other}}, 200},
		"one that nobody can lead for": {true, cluster.View{Members: []cluster.Seen{self, other}}, 200},
	} {
		g.in, g.view, g.did = c.in, c.view, nil
		if status, out := call(t, n, "", "POST", "/v1/cluster/join", in); status != c.want || (status == 200) != (len(g.did) == 1) {
			t.Errorf("%s: %d %v %v", name, status, out, g.did)
		}
	}
	g.in, g.view, g.did = true, cluster.View{Leader: "kms-kr-01", Members: []cluster.Seen{self}}, nil
	in["approval"] = map[string]string{"email": jung, "otp": n.NextOTP(jung)}
	// One that leads others is told so before the OTP is used up.
	g.view.Members = []cluster.Seen{self, other}
	if status, out := call(t, n, "", "POST", "/v1/cluster/join", in); status != 400 || !strings.Contains(fmt.Sprint(out), "hand the lead over") || len(g.did) != 0 {
		t.Errorf("one that leads, with an approver: %d %v %v", status, out, g.did)
	}
	g.view.Members = []cluster.Seen{self}
	if status, out := call(t, n, "", "POST", "/v1/cluster/join", in); status != 200 || g.by != jung {
		t.Errorf("with an approver: %d %v %+v", status, out, g)
	}
}

// One that follows can be opened and closed, and does nothing else.
func TestFollowerHandler(t *testing.T) {
	n := kmstest.Start(t)
	n.SetCluster(&group{in: true})
	leader := "kms-kr-01"
	h := n.FollowerHandler(func() string { return leader })
	ask := func(method, path string) (int, string) {
		r := httptest.NewRequest(method, path, strings.NewReader("{}"))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	for _, p := range [][2]string{{"GET", "/v1/sys/status"}, {"GET", "/v1/cluster"}} {
		if status, text := ask(p[0], p[1]); status != http.StatusOK {
			t.Errorf("%v: %d %s", p, status, text)
		}
	}
	for _, p := range [][2]string{{"GET", "/v1/keys"}, {"POST", "/v1/keys"}, {"POST", "/v1/cluster/invite"}, {"POST", "/v1/cluster/begin"}, {"POST", "/v1/cluster/remove"}, {"POST", "/v1/sys/init"}, {"POST", "/v1/recovery/set"},
		{"GET", "/v1/nodes"}, {"POST", "/v1/accounts/setup"}, {"GET", "/nowhere"}, {"DELETE", "/v1/keys/app-1"}} {
		if status, text := ask(p[0], p[1]); status != http.StatusServiceUnavailable || !strings.Contains(text, "do it at kms-kr-01") || !strings.Contains(text, api.ReasonFollower) {
			t.Errorf("%v: %d %s", p, status, text)
		}
	}
	leader = ""
	if _, text := ask("GET", "/v1/keys"); !strings.Contains(text, "no key node of the cluster leads") {
		t.Errorf("without a leader: %s", text)
	}
	if status, _ := ask("POST", "/v1/sys/seal"); status != http.StatusOK || !n.Core.Status().Sealed {
		t.Errorf("it cannot be sealed: %d", status)
	}
}

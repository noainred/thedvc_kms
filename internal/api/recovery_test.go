package api_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/kmstest"
	"github.com/noainred/thedvc_kms/internal/recovery"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// away stands for the way to a recovery server.
type away struct {
	on     bool
	err    error
	asked  int
	by     string
	reason string
}

func (w *away) Status() (recovery.Status, error) {
	return recovery.Status{On: w.on, Name: "recovery-1"}, nil
}

func (w *away) Set(_ context.Context, _ kms.Actor, _, _, reason, by string) (string, error) {
	w.asked++
	if w.err != nil {
		return "", w.err
	}
	w.on, w.by, w.reason = true, by, reason
	return "recovery-1", nil
}

func (w *away) Off(_ kms.Actor, reason, by string) error {
	w.asked++
	w.on, w.by, w.reason = false, by, reason
	return nil
}

func TestRecoveryRoutes(t *testing.T) {
	n := kmstest.StartIssuing(t, api.Client{Name: "gate-kr-01", Allow: []string{api.PermStatus, api.PermKeysManage}, Keys: []string{"*"}})
	gate := n.Enroll("gate-kr-01")
	status, out := call(t, n, "", "GET", "/v1/recovery", nil)
	if status != 200 || out["on"] != false {
		t.Fatalf("without any: %d %v", status, out)
	}
	set := map[string]any{"address": "recovery-1.corp.example:8300", "code": "x", "reason": "새 서버"}
	if status, out = call(t, n, "", "POST", "/v1/recovery/set", set); status != 400 {
		t.Fatalf("without any: %d %v", status, out)
	}
	w := &away{}
	n.SetRecovery(w)

	// Where everything goes is decided at the key node's own terminal only.
	for _, r := range [][2]string{{"GET", "/v1/recovery"}, {"POST", "/v1/recovery/set"}, {"POST", "/v1/recovery/off"}} {
		if status, out = call(t, n, gate, r[0], r[1], set); status != 403 {
			t.Errorf("%v from another node: %d %v", r, status, out)
		}
	}
	if status, out = call(t, n, "", "POST", "/v1/recovery/set", set); status != 200 || w.reason != "새 서버" {
		t.Fatalf("before there are approvers: %d %v", status, out)
	}

	jung := n.Approvers()[0]
	asked := w.asked
	otp := n.NextOTP(jung)
	with := func(reason, address, otp string) map[string]any {
		return map[string]any{"reason": reason, "address": address, "code": "x", "approval": map[string]string{"email": jung, "otp": otp}}
	}
	for name, c := range map[string]struct {
		in   map[string]any
		want int
	}{
		"nobody approved":     {set, 400},
		"a wrong OTP":         {with("x", "r:8300", "000000"), 403},
		"no reason":           {with(" ", "r:8300", otp), 400},
		"no port":             {with("x", "r", otp), 400},
		"a link as the place": {with("x", "https://r:8300/", otp), 400},
	} {
		if status, out = call(t, n, "", "POST", "/v1/recovery/set", c.in); status != c.want || w.asked != asked {
			t.Fatalf("%s: %d %v", name, status, out)
		}
	}
	if status, out = call(t, n, "", "POST", "/v1/recovery/off", map[string]string{"reason": "x"}); status != 400 || !w.on {
		t.Fatalf("off without an approver: %d %v", status, out)
	}
	if status, out = call(t, n, "", "POST", "/v1/recovery/off", with("서버 반납", "", otp)); status != 400 || !w.on {
		t.Fatalf("a field that does not belong there: %d %v", status, out)
	}
	off := map[string]any{"reason": "서버 반납", "approval": map[string]string{"email": jung, "otp": otp}}
	if status, out = call(t, n, "", "POST", "/v1/recovery/off", off); status != 200 || w.on || w.by != jung || w.reason != "서버 반납" {
		t.Fatalf("off: %d %v %+v", status, out, w)
	}
	if status, out = call(t, n, "", "POST", "/v1/recovery/off", off); status != 400 {
		t.Fatalf("off again: %d %v", status, out)
	}
	w.err = errors.New("dial tcp: connection refused")
	if status, out = call(t, n, "", "POST", "/v1/recovery/set", with("x", "r:8300", n.NextOTP(jung))); status != 400 || !strings.Contains(fmt.Sprint(out["error"]), "connection refused") {
		t.Fatalf("a server that is not there: %d %v", status, out)
	}
	if strings.Contains(n.Audit(), otp) {
		t.Fatal("an OTP is in the audit log")
	}
	if !strings.Contains(n.Audit(), "recovery.link.approve") {
		t.Fatal("the approval is not in the audit log")
	}
	n.Core.Seal(kmstest.Admin)
	if status, out = call(t, n, "", "POST", "/v1/recovery/set", with("x", "r:8300", "123456")); status != 503 {
		t.Fatalf("sealed: %d %v", status, out)
	}
}

type refusing struct{}

func (refusing) Ready() error                            { return fmt.Errorf("%w (10.0.0.9 is away)", recovery.ErrUnconfirmed) }
func (r refusing) Take(*storage.Tx, storage.Entry) error { return r.Ready() }
func (refusing) Settled(bool)                            {}

// What is refused because the recovery server did not confirm it says so.
func TestUnconfirmed(t *testing.T) {
	n := kmstest.Start(t)
	n.Confirm(refusing{})
	status, out := call(t, n, "", "POST", "/v1/keys", map[string]string{"name": "app-1", "type": kms.TypeAES})
	if status != 503 || !strings.Contains(fmt.Sprint(out["error"]), "recovery server") || strings.Contains(fmt.Sprint(out["error"]), "10.0.0.9") {
		t.Fatalf("%d %v", status, out)
	}
	if status, out = call(t, n, "", "PUT", "/v1/vault/stg-01/root", map[string]string{"value": "eA==", "kind": "password"}); status != 200 {
		t.Fatalf("a password: %d %v", status, out)
	}
}

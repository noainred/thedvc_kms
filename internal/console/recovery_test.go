package console

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/keyclient"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/recovery"
)

// away stands for the key node's way to a recovery server.
type away struct{ st recovery.Status }

func (w *away) Status() (recovery.Status, error) { return w.st, nil }
func (w *away) Set(context.Context, kms.Actor, string, string, string, string) (string, error) {
	return "", nil
}
func (w *away) Off(kms.Actor, string, string) error { return nil }

// The screen says how far the recovery server is, to those who decide and
// those who audit, and tells nobody where it stands.
func TestRecoveryScreen(t *testing.T) {
	t.Parallel()
	r := newRig(t)
	r.withAccounts()
	r.login(park, parkPC)
	p := r.get("/recovery")
	keep(t, "recovery-none", p)
	clean(t, "recovery", p)
	has(t, "without one", p, "복구 저장 서버가 정해져 있지 않습니다", `class="area on" href="/recovery" aria-current="true">시스템`, `class="on" aria-current="page">복구`, `href="/certs">키 관리`)
	lacks(t, "without one", p, "연결됨", "실시간으로 보내는 데이터")

	at := time.Now().UTC().Add(-time.Hour)
	w := &away{recovery.Status{On: true, Address: "rec-01.corp.example:8300", Name: "rec<b>01", Set: at, Linked: true, Began: at, Sent: at, Copy: at, Size: 40 << 20, Free: 50 << 30}}
	r.node.SetRecovery(w)
	p = r.get("/recovery")
	keep(t, "recovery", p)
	clean(t, "recovery", p)
	has(t, "in step", p, `<div class="n">연결됨</div>`, "rec&lt;b&gt;01", `<div class="n">0건</div>`, `<div class="n">가능</div>`, "40 MB", "50 GB")
	lacks(t, "in step", p, `role="alert"`, "corp.example:8300", "<b>01")

	// What is wrong is said in words, and what the key node knows beyond
	// that stays there.
	for trouble, want := range map[string]string{
		recovery.TroubleAway: "닿지 않습니다", recovery.TroubleFull: "자리가 모자라", recovery.TroubleRefused: "받지 않습니다",
		recovery.TroubleForeign: "복제됐는지", recovery.TroubleCopy: "전체 사본을 보내지 못하고", "surprise": "닿지 않습니다",
	} {
		w.st.Trouble, w.st.Problem, w.st.Since, w.st.Waiting = trouble, "dial tcp 10.20.9.9:8300: refused", at, 17
		w.st.Linked, w.st.Confirm = trouble == recovery.TroubleCopy, "not in step"
		p = r.get("/recovery")
		if trouble == recovery.TroubleAway {
			keep(t, "recovery-away", p)
		}
		clean(t, trouble, p)
		has(t, trouble, p, want, `role="alert"`, `<div class="n">17건</div>`, `<div class="n">멈춤</div>`)
		lacks(t, trouble, p, "10.20.9.9", "dial tcp", "연결됨", "not in step")
	}
	w.st.Trouble, w.st.Problem, w.st.Linked, w.st.Copy = "", "", true, time.Time{}
	has(t, "before the first copy", r.get("/recovery"), "첫 전체 사본이 아직", `role="alert"`)

	r.login(jung, jungPC)
	if p = r.get("/recovery"); p.status != http.StatusOK {
		t.Errorf("an auditor gets %d", p.status)
	}
	r.login(han, hanPC)
	if p = r.get("/recovery"); p.status != http.StatusForbidden {
		t.Errorf("an operator gets %d", p.status)
	}
	lacks(t, "for an operator", p, "rec&lt;b&gt;01")
	r.browser()
	if p = r.get("/recovery"); p.path == "/recovery" {
		t.Errorf("without a login the page is at %q", p.path)
	}
	lacks(t, "without a login", p, "rec&lt;b&gt;01")
}

// The console has the words of the key node in its own list.
func TestTroubles(t *testing.T) {
	t.Parallel()
	for _, c := range [][2]string{{keyclient.TroubleAway, recovery.TroubleAway}, {keyclient.TroubleRefused, recovery.TroubleRefused},
		{keyclient.TroubleFull, recovery.TroubleFull}, {keyclient.TroubleForeign, recovery.TroubleForeign}, {keyclient.TroubleCopy, recovery.TroubleCopy}} {
		if c[0] != c[1] {
			t.Errorf("%q here is %q at the key node", c[0], c[1])
		}
	}
}

func TestSize(t *testing.T) {
	t.Parallel()
	for n, want := range map[int64]string{-1: "0", 0: "0", 5: "1 MB 미만", 1 << 20: "1 MB", 9 << 30: "9216 MB", 10 << 30: "10 GB"} {
		if got := size(n); got != want {
			t.Errorf("size(%d) = %q, not %q", n, got, want)
		}
	}
}

package console

import (
	"fmt"
	"net/http"
	"time"

	"github.com/noainred/thedvc_kms/internal/keyclient"
)

// The screen of the recovery server. Nothing is changed here: where
// everything the key node has goes is decided at its own terminal.

type sentRow struct{ What, Holds, How string }

type recoveryView struct {
	frame
	Allowed, On, Keys           bool
	Name, Set, State, StateKind string
	Problem                     string
	Waiting                     uint64
	Sent, Copy, Size, Free      string
	Rows                        []sentRow
}

// What goes there. The access policies, the device ACLs and the session
// recordings of the mockup are not built.
var sentRows = []sentRow{
	{"키 저장소", "루트 키로 감싼 용도별 키와 모든 버전", "완료 확인 뒤 처리(동기)"},
	{"계정 · 역할 · 방화벽", "사용자 계정, 역할, 결재 권한, 암호화된 비밀번호 해시와 OTP 시드, 허용 IP, 신청과 결재 기록", "즉시"},
	{"금고", "암호화된 장비 계정 비밀번호와 SSH 키", "즉시"},
	{"노드 인증서", "감싼 상태의 노드 CA 키, 발급과 폐기 기록", "즉시"},
	{"감사 로그", "해시 체인으로 묶인 모든 기록", "즉시"},
	{"키 노드 설정", "설정 파일과 버전", "바뀔 때 전체 사본과 함께"},
}

func (c *Console) recovery(w http.ResponseWriter, r *http.Request, me who) {
	v := recoveryView{frame: c.frame("실시간 복구 저장", "/recovery", me), Allowed: maySee(me), Rows: sentRows}
	c.takeFlash(w, r, &v.view)
	if !v.Allowed {
		v.Error = "이 화면은 결재 권한이 있는 사람, 보안 관리자, 감사자만 볼 수 있습니다."
		c.render(w, http.StatusForbidden, "recovery", v)
		return
	}
	st, err := c.cfg.Keys.Recovery(r.Context(), me.Key)
	if err != nil {
		c.in.Failed(w, r, "recovery", "복구 저장 서버의 상태를 가져오지 못했습니다. 잠시 뒤에 다시 시도해 주세요.", err)
		return
	}
	at := func(t time.Time) string {
		if t.IsZero() {
			return "없음"
		}
		return c.clock(t)
	}
	v.On, v.Keys, v.Name, v.Waiting = st.On, st.Keys, st.Name, st.Waiting
	v.Set, v.Sent, v.Copy, v.Size, v.Free = at(st.Set), at(st.Sent), at(st.Copy), size(st.Size), size(st.Free)
	v.State, v.StateKind = "연결됨", "g"
	since := at(st.Since)
	switch st.Trouble {
	case "":
		if !st.Linked {
			v.State, v.StateKind = "연결하는 중", "a"
		} else if st.Copy.IsZero() {
			v.State, v.StateKind = "첫 사본 보내는 중", "a"
			v.Problem = "첫 전체 사본이 아직 가는 중입니다. 다 갈 때까지는 복구 저장 서버에서 되살릴 수 없습니다."
		}
	case keyclient.TroubleCopy:
		v.State, v.StateKind = "전체 사본 실패", "a"
		v.Problem = "변경은 가고 있지만 " + since + "부터 전체 사본을 보내지 못하고 있습니다. 키 노드 서버에서 kmsd recovery status로 이유를 볼 수 있습니다."
	case keyclient.TroubleFull:
		v.State, v.StateKind = "디스크가 참", "r"
		v.Problem = "복구 저장 서버의 디스크에 자리가 모자라 " + since + "부터 변경을 받지 못하고 있습니다."
	case keyclient.TroubleRefused:
		v.State, v.StateKind = "받지 않음", "r"
		v.Problem = "복구 저장 서버가 " + since + "부터 이 키 노드를 받지 않습니다. 그 서버가 바뀌었는지 확인하고, 맞다면 키 노드 서버에서 다시 이어 주세요."
	case keyclient.TroubleForeign:
		v.State, v.StateKind = "보내기를 멈춤", "r"
		v.Problem = "이 키 노드와 같은 인증서를 쓰는 다른 키 노드가 보내고 있어 " + since + "부터 보내기를 멈췄습니다. 키 노드가 복제됐는지 확인해 주세요."
	default:
		v.State, v.StateKind = "닿지 않음", "r"
		v.Problem = "키 노드의 변경이 " + since + "부터 복구 저장 서버에 닿지 않습니다. 다시 이어지면 밀린 것부터 보냅니다."
	}
	c.render(w, http.StatusOK, "recovery", v)
}

// size writes bytes as people read them.
func size(n int64) string {
	switch {
	case n <= 0:
		return "0"
	case n < 1<<20:
		return "1 MB 미만"
	case n < 10<<30:
		return fmt.Sprintf("%d MB", n>>20)
	}
	return fmt.Sprintf("%d GB", n>>30)
}

package console

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/wording"
)

// The screen of the certificates the nodes prove themselves with. Nothing
// is changed here: who becomes a node is decided at the key node's own
// terminal, and so is who is one no longer.

type certRow struct {
	Name, State, StateKind    string
	Serial, From, Until, Note string
}

type revokedRow struct{ Serial, Name, At, Reason, By string }

type certsView struct {
	frame
	Allowed, On, HasCA                  bool
	CAName, CAUntil, CAState, CAKind    string
	KeyVersion                          int
	RootName, RootUntil, RootPrint, Own string
	Good, Ending, Shut                  int
	Problem                             string
	Rows                                []certRow
	Revoked                             []revokedRow
}

// The key node warns by mail at the same times.
const (
	caEnds   = 30 * 24 * time.Hour
	dateOnly = "2006-01-02"
)

func (c *Console) certs(w http.ResponseWriter, r *http.Request, me who) {
	v := certsView{frame: c.frame("인증서 · CA", "/certs", me), Allowed: maySee(me)}
	c.takeFlash(w, r, &v.view)
	if !v.Allowed {
		v.Error = "이 화면은 결재 권한이 있는 사람, 보안 관리자, 감사자만 볼 수 있습니다."
		c.render(w, http.StatusForbidden, "certs", v)
		return
	}
	all, err := c.cfg.Keys.NodeCerts(r.Context(), me.Key)
	if err != nil {
		c.in.Failed(w, r, "certs", "인증서 목록을 가져오지 못했습니다. 잠시 뒤에 다시 시도해 주세요.", err)
		return
	}
	now := c.cfg.Now()
	v.On = all.On
	if ca := all.CA; ca != nil {
		v.HasCA, v.CAName, v.RootName, v.RootPrint, v.KeyVersion = true, commonName(ca.Subject), commonName(ca.Root), groups(ca.RootPrint), ca.KeyVersion
		v.CAUntil, v.RootUntil = ca.Until.In(c.cfg.Location).Format(dateOnly), ca.RootUntil.In(c.cfg.Location).Format(dateOnly)
		v.CAState, v.CAKind = "정상", "g"
		switch left := ca.Until.Sub(now); {
		case left <= 0:
			v.CAState, v.CAKind = "만료됨", "r"
			v.Problem = "노드 CA의 인증서가 끝나 어느 노드도 키 노드에 들어오지 못합니다. 키 노드 서버에서 새 인증서를 넣어 주세요."
		case left < caEnds:
			v.CAState, v.CAKind = "곧 만료", "a"
			v.Problem = "노드 CA의 인증서가 " + v.CAUntil + "에 끝납니다. 그 전에 키 노드 서버에서 새 인증서를 넣어 주세요."
		}
	}
	if !all.Until.IsZero() {
		v.Own = c.clock(all.Until)
	}
	for _, n := range all.Nodes {
		row := certRow{Name: n.Name, Serial: short(n.Serial), From: "없음", Until: "없음"}
		if !n.Until.IsZero() && n.State != "revoked" {
			row.From, row.Until = c.clock(n.From), c.clock(n.Until)
		}
		switch n.State {
		case "good":
			row.State, row.StateKind = "정상", "g"
			v.Good++
		case "ending":
			row.State, row.StateKind = "갱신 안 됨", "a"
			v.Good++
			v.Ending++
		case "ended":
			row.State, row.StateKind = "만료됨 · 다시 등록", "r"
			v.Shut++
		case "revoked":
			row.State, row.StateKind = "폐기됨 · 다시 등록", "a"
			v.Shut++
			by, why := n.By, n.Reason
			switch by {
			case "the key node":
				by, why = "키 노드가 스스로", "이미 바꾼 인증서가 다시 쓰임 · 복제 의심"
			case "local-admin":
				by = "키 노드 서버의 관리자"
			default:
				by = wording.Local(by)
			}
			v.Revoked = append(v.Revoked, revokedRow{short(n.Serial), n.Name, c.clock(n.At), why, by})
		case "waiting":
			row.State = "등록 대기"
		default:
			row.State = "등록 전"
		}
		if !n.Code.IsZero() {
			row.Note = "등록 코드가 " + c.clock(n.Code) + "까지 열려 있음"
		} else if !n.Listed {
			row.Note = "키 노드의 설정에 없는 이름"
		}
		v.Rows = append(v.Rows, row)
	}
	if v.Problem == "" && v.Ending > 0 {
		v.Problem = fmt.Sprintf("인증서를 갱신하지 못하고 있는 노드가 %d대 있습니다. 끝나면 다시 등록해야 합니다.", v.Ending)
	}
	c.render(w, http.StatusOK, "certs", v)
}

// commonName is the name in a subject that is written "CN=name,O=…".
func commonName(subject string) string {
	for _, part := range strings.Split(subject, ",") {
		if name, ok := strings.CutPrefix(part, "CN="); ok {
			return name
		}
	}
	return subject
}

// short is the beginning of a serial number, as the mockup writes it.
func short(serial string) string {
	serial = strings.ToUpper(serial)
	if len(serial)%2 == 1 {
		serial = "0" + serial
	}
	var b []string
	for i := 0; i+2 <= len(serial) && i < 8; i += 2 {
		b = append(b, serial[i:i+2])
	}
	return strings.Join(b, ":")
}

// groups sets a hash in groups of eight, to be compared by eye.
func groups(hash string) string {
	var b []string
	for ; len(hash) > 8; hash = hash[8:] {
		b = append(b, hash[:8])
	}
	return strings.Join(append(b, hash), " ")
}

package console

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/keyclient"
	"github.com/noainred/thedvc_kms/internal/wording"
)

// The firewall screen: which PCs the closed doors are open to, and which
// node has that in force. Nothing is changed here. The list follows from
// the accounts, and an address leaves it when its account is closed or
// changes.

type fwRow struct {
	Email, Local, IP, Doors string
	State, StateKind        string
	Nodes                   string
	Lock                    bool
	rank                    int
}

type fwNodeRow struct {
	Name, State, StateKind  string
	Seen, Applied, Restored string
	Console, Devices        int
}

type firewallView struct {
	frame
	Allowed, Manages           bool
	Rows                       []fwRow
	Nodes                      []fwNodeRow
	Open, Wait, Asked, Pending int
	InStep, Last               string
	Behind                     bool
	Port                       string
}

var doorNames = map[string]string{"console": "관리 콘솔", "devices": "장비 접속"}

func doorText(opens []string) string {
	var out []string
	for _, d := range opens {
		out = append(out, doorNames[d])
	}
	return strings.Join(out, " · ")
}

func hasText(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func (c *Console) firewall(w http.ResponseWriter, r *http.Request, me who) {
	v := firewallView{frame: c.frame("접속 분리 · 방화벽", "/firewall", me), Allowed: maySee(me), Manages: me.Has("security"), Port: c.cfg.Port}
	c.takeFlash(w, r, &v.view)
	if !v.Allowed {
		v.Error = "이 화면은 결재 권한이 있는 사람, 보안 관리자, 감사자만 볼 수 있습니다."
		c.render(w, http.StatusForbidden, "firewall", v)
		return
	}
	fail := func(what string, err error) {
		c.in.Failed(w, r, what, "허용 목록을 가져오지 못했습니다. 잠시 뒤에 다시 시도해 주세요.", err)
	}
	nodes, err := c.cfg.Keys.Firewalls(r.Context(), me.Key)
	if err != nil {
		fail("firewall", err)
		return
	}
	accts, err := c.cfg.Keys.Accounts(r.Context(), me.Key)
	if err != nil {
		fail("accounts", err)
		return
	}
	reqs, _, err := c.cfg.Keys.Requests(r.Context(), me.Key)
	if err != nil {
		fail("requests", err)
		return
	}
	changes, err := c.cfg.Keys.Changes(r.Context(), me.Key)
	if err != nil {
		fail("changes", err)
		return
	}

	inStep, last := 0, time.Time{}
	for _, n := range nodes {
		row := fwNodeRow{Name: n.Name, State: "적용됨", StateKind: "g", Seen: "없음", Applied: "없음", Restored: "없음", Console: len(n.Console), Devices: len(n.Devices)}
		switch {
		case n.Seen == nil:
			row.State, row.StateKind = "연결된 적 없음", "r"
		case n.Lost:
			row.State, row.StateKind = "연결 끊김", "r"
		case !n.Current:
			row.State, row.StateKind = "적용 중", "a"
		default:
			inStep++
		}
		if n.Seen != nil {
			row.Seen = c.clock(*n.Seen)
		}
		if n.Applied != nil {
			row.Applied = c.clock(*n.Applied)
			if n.Applied.After(last) {
				last = *n.Applied
			}
		}
		if n.Restored != nil {
			row.Restored = c.clock(*n.Restored)
		}
		v.Nodes = append(v.Nodes, row)
	}
	v.InStep, v.Behind = fmt.Sprintf("%d / %d 노드", inStep, len(nodes)), inStep < len(nodes)
	if v.Last = "아직 적용한 적 없음"; !last.IsZero() {
		v.Last = "마지막 적용 " + c.clock(last)
	}

	// on counts the nodes that let an address in at every one of the
	// doors. A node that is lost does not count: what it has is not known.
	on := func(ip string, doors []string) int {
		k := 0
		for _, n := range nodes {
			all := !n.Lost && len(doors) > 0
			for _, d := range doors {
				if d == "console" && !hasText(n.Console, ip) || d == "devices" && !hasText(n.Devices, ip) {
					all = false
				}
			}
			if all {
				k++
			}
		}
		return k
	}
	add := func(r fwRow, k int) {
		r.Local, r.Nodes = wording.Local(r.Email), fmt.Sprintf("%d / %d", k, len(nodes))
		v.Rows = append(v.Rows, r)
	}
	for _, a := range accts {
		row := fwRow{Email: a.Email, IP: a.IP, Doors: doorText(a.Opens)}
		k := 0
		switch a.State {
		case "activating":
			row.State, row.rank = "활성화 대기", 1
			v.Wait++
		case "locked":
			row.State, row.rank = "제거됨 · "+a.LockReason, 3
			// Another account in use can have the same address.
			k = on(a.IP, a.Opens)
			if k > 0 && !shared(accts, a) {
				row.State, row.StateKind = "제거 중 · "+a.LockReason, "a"
			}
		default:
			row.Lock = v.Manages && a.Email != me.Email
			k = on(a.IP, a.Opens)
			row.State, row.StateKind = "적용됨", "g"
			if k < len(nodes) || len(nodes) == 0 {
				row.State, row.StateKind = "일부 노드에 적용", "a"
				if k == 0 {
					row.State = "적용 전"
				}
			}
			v.Open++
		}
		add(row, k)
	}
	for _, q := range reqs {
		if q.State != "pending" {
			continue
		}
		door := "console"
		if q.Role == "user" {
			door = "devices"
		}
		v.Asked++
		add(fwRow{Email: q.Email, IP: q.IP, Doors: doorNames[door], State: "승인 대기 · " + q.ID, StateKind: "a", rank: 2}, 0)
	}
	for _, q := range changes {
		if q.State == "pending" && q.Kind == "ip" {
			v.Asked++
			add(fwRow{Email: q.Subject, IP: q.IP, Doors: "지금과 같음", State: "변경 승인 대기 · " + q.ID, StateKind: "a", rank: 2}, 0)
		}
	}
	v.Pending = v.Wait + v.Asked
	sort.SliceStable(v.Rows, func(i, j int) bool { return v.Rows[i].rank < v.Rows[j].rank })
	c.render(w, http.StatusOK, "firewall", v)
}

// shared reports whether an account in use has the address of a, and
// business at a door a has it at.
func shared(accts []keyclient.Account, a keyclient.Account) bool {
	for _, o := range accts {
		if o.Email == a.Email || o.IP != a.IP || o.State == "locked" || o.State == "activating" {
			continue
		}
		for _, d := range o.Opens {
			if hasText(a.Opens, d) {
				return true
			}
		}
	}
	return false
}

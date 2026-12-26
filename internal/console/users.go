package console

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/noainred/thedvc_kms/internal/keyclient"
	"github.com/noainred/thedvc_kms/internal/wording"
)

// The users and roles screen, and the pages on which a step about an
// account is taken. Steps that open something become a request that
// approvers decide; closing an account takes effect at once.

type userRow struct {
	Email, Local, Name, Dept, Phone, IP, Roles string
	MFA, Recovery, LastLogin, State, StateKind string
	KeyShare                                   string // whether they keep a key share of the key node
	Approver, Usable, Locked, Waiting, CanOpen bool
	Me                                         bool
	Shut                                       []string // what wrong passwords and OTPs shut for a while
}

type usersView struct {
	frame
	Allowed, Manages bool
	Users            []userRow
	Detail           *userRow
	Open             []chgRow // requests that wait and are about the account in the detail
}

func (c *Console) userRow(a keyclient.Account, me who) userRow {
	row := userRow{Email: a.Email, Local: wording.Local(a.Email), Name: a.Name, Dept: a.Dept, Phone: a.Phone, IP: a.IP, Roles: wording.Roles(a.Roles),
		Approver: a.Approver, Me: a.Email == me.Email, MFA: "미등록", Recovery: "미발급", LastLogin: "없음", State: "정상", StateKind: "g"}
	if a.MFA {
		row.MFA, row.Recovery = "OTP 앱", fmt.Sprintf("%d개", a.RecoveryCodes)
	}
	row.KeyShare = keyShare(a)
	if a.LastLogin != nil {
		row.LastLogin = c.clock(*a.LastLogin)
	}
	switch a.State {
	case "activating":
		row.State, row.StateKind, row.Waiting = "활성화 대기", "", true
	case "locked":
		row.State, row.StateKind, row.Locked = "잠김 · "+a.LockReason, "a", true
		row.CanOpen = me.Approver && !row.Me
	default:
		row.Usable = true
		if row.Shut = c.shut(a); len(row.Shut) > 0 {
			row.CanOpen = me.Approver && !row.Me
			row.State, row.StateKind = "비밀번호 실패 · PC 일부 차단", "a"
			if c.lockedNow(a) {
				row.State = "로그인 실패 · " + c.clock(*a.LockedUntil) + "까지"
			}
		}
	}
	return row
}

// keyShare says whether somebody keeps a key share, and whether it is time
// to give out new ones because of them.
func keyShare(a keyclient.Account) string {
	switch {
	case a.KeyShare < 0:
		return "기록 없음"
	case a.KeyShare == 0:
		return "없음"
	case a.State == "locked":
		return "재분배 필요"
	}
	return "보유"
}

func (c *Console) lockedNow(a keyclient.Account) bool {
	return a.LockedUntil != nil && c.cfg.Now().Before(*a.LockedUntil)
}

// shut lists what wrong tries shut on an account for a while: the whole
// account, or addresses it takes no password from.
func (c *Console) shut(a keyclient.Account) []string {
	var out []string
	if c.lockedNow(a) {
		out = append(out, "계정 전체 · "+c.clock(*a.LockedUntil)+"까지")
	}
	for _, s := range a.Shut {
		from := s.From
		if from == "" {
			from = "처음 보는 모든 PC"
		}
		out = append(out, wording.Door(s.Door)+" · "+from+" · "+c.clock(s.Until)+"까지")
	}
	return out
}

func (c *Console) users(w http.ResponseWriter, r *http.Request, me who) {
	v := usersView{frame: c.frame("사용자 · 역할 · 결재 권한", "/users", me), Allowed: maySee(me), Manages: me.Has("security")}
	c.takeFlash(w, r, &v.view)
	if !v.Allowed {
		v.Error = "이 화면은 결재 권한이 있는 사람, 보안 관리자, 감사자만 볼 수 있습니다."
		c.render(w, http.StatusForbidden, "users", v)
		return
	}
	accts, err := c.cfg.Keys.Accounts(r.Context(), me.Key)
	if err != nil {
		c.in.Failed(w, r, "accounts", "사용자 목록을 가져오지 못했습니다. 잠시 뒤에 다시 시도해 주세요.", err)
		return
	}
	// Names and phone numbers are shown for the account that was pressed
	// and for no other: the list does without them.
	want := r.URL.Query().Get("account")
	for _, a := range accts {
		v.Users = append(v.Users, c.userRow(a, me))
	}
	for i := range v.Users {
		if v.Users[i].Email == want {
			v.Detail = &v.Users[i]
		}
	}
	if v.Detail != nil {
		changes, err := c.cfg.Keys.Changes(r.Context(), me.Key)
		if err != nil {
			c.in.Failed(w, r, "changes", "요청 목록을 가져오지 못했습니다. 잠시 뒤에 다시 시도해 주세요.", err)
			return
		}
		for _, q := range changes {
			if q.State == "pending" && q.Subject == v.Detail.Email {
				v.Open = append(v.Open, changeRow(q, me))
			}
		}
	}
	c.render(w, http.StatusOK, "users", v)
}

// ---- a step about one account

// act is one step: what its page says and what it asks for.
type act struct {
	Head, Lead, Button string
	Danger             bool // the button is red
	Reason, OTP        bool // what the page asks for
	Opens              bool // it takes an approver, not a security administrator
}

var acts = map[string]act{
	"roles": {Head: "역할 변경 요청", Lead: "바꾼 뒤에 가질 역할을 모두 고릅니다. 결재자 2명이 승인하면 바뀝니다.", Button: "변경 요청", Reason: true, OTP: true},
	"approver": {Head: "결재 권한 변경 요청", Lead: "결재자 2명이 승인하면 바뀝니다.", Button: "변경 요청",
		Reason: true, OTP: true},
	"mfa-reset": {Head: "MFA 초기화 요청", Lead: "OTP 기기를 잃었을 때 씁니다. 결재자 2명이 승인하면 비밀번호 · OTP · 복구 코드를 지우고 로그아웃시킨 뒤, 본인 메일로 새 활성화 코드를 보냅니다.",
		Button: "초기화 요청", Reason: true, OTP: true},
	"lock": {Head: "계정 잠금", Lead: "막는 방향의 조치라 승인 없이 바로 잠깁니다. 로그인돼 있던 화면은 모두 로그아웃되고 허용 IP 목록에서도 빠집니다.",
		Button: "잠금", Danger: true, Reason: true},
	"unlock": {Head: "잠금 해제 승인", Lead: "여는 방향의 조치라 결재자가 OTP로 본인 확인을 하고 승인합니다. 계정은 잠기기 전 상태로 돌아갑니다.",
		Button: "잠금 해제", OTP: true, Opens: true},
}

type roleOpt struct {
	Value, Label string
	On           bool
}

type actView struct {
	view
	act
	Name    string // of the step, in the address
	Account string
	Rows    []kv
	Roles   []roleOpt
	Written string // the reason as it was typed
	Back    string
}

func userLink(email string) string { return "/users?account=" + url.QueryEscape(email) + "#detail" }

// subject finds the account a step is about, and turns away a step that
// this person cannot take or that does not fit the account.
func (c *Console) subject(w http.ResponseWriter, r *http.Request, me who, name, email string) (keyclient.Account, bool) {
	var none keyclient.Account
	if !maySee(me) {
		http.Redirect(w, r, "/users", http.StatusSeeOther)
		return none, false
	}
	accts, err := c.cfg.Keys.Accounts(r.Context(), me.Key)
	if err != nil {
		c.in.Failed(w, r, "accounts", "계정을 가져오지 못했습니다. 잠시 뒤에 다시 시도해 주세요.", err)
		return none, false
	}
	for _, a := range accts {
		if a.Email != email {
			continue
		}
		text := ""
		switch s := acts[name]; {
		case s.Opens && !me.Approver:
			text = "잠금 해제는 결재 권한이 있는 사람만 승인할 수 있습니다."
		case s.Opens && a.Email == me.Email:
			text = "본인 계정의 잠금은 다른 결재자가 풉니다."
		case !s.Opens && !me.Has("security"):
			text = "이 조치는 보안 관리자만 할 수 있습니다."
		case name == "unlock" && a.State != "locked" && len(c.shut(a)) == 0:
			text = wording.Local(a.Email) + " 계정은 잠겨 있지 않습니다."
		case name == "lock" && a.State == "locked":
			text = wording.Local(a.Email) + " 계정은 이미 잠겨 있습니다."
		case name == "mfa-reset" && (a.State == "locked" || a.State == "activating"):
			text = "사용 중인 계정만 MFA를 초기화할 수 있습니다."
		}
		if text != "" {
			c.in.Back(w, r, userLink(a.Email), text, true)
			return none, false
		}
		return a, true
	}
	c.in.Back(w, r, "/users", "그 계정을 찾을 수 없습니다.", true)
	return none, false
}

func (c *Console) actPage(w http.ResponseWriter, status int, me who, name string, a keyclient.Account, roles []string, reason, errText, bad string) {
	s := acts[name]
	v := actView{view: c.view(s.Head), act: s, Name: name, Account: a.Email, Written: reason, Back: userLink(a.Email)}
	v.Error, v.Bad = errText, bad
	v.Rows = []kv{{"대상 계정", a.Name + " · " + a.Email, false}, {"지금 역할", wording.Roles(a.Roles), false}}
	switch name {
	case "roles":
		for _, r := range wording.RoleOrder {
			v.Roles = append(v.Roles, roleOpt{r, wording.Role(r), wording.Has(roles, r)})
		}
	case "approver":
		now, then := "없음", "부여"
		if a.Approver {
			now, then = "있음", "회수"
		}
		v.Rows = append(v.Rows, kv{"지금 결재 권한", now, false}, kv{"요청할 변경", "결재 권한 " + then, false})
	case "unlock":
		if a.State == "locked" {
			v.Rows = append(v.Rows, kv{"잠근 사유", a.LockReason, false})
			break
		}
		v.Lead = "비밀번호나 OTP를 여러 번 틀려 막힌 것을 기다리지 않고 풉니다. 본인이 틀린 것이 맞는지 먼저 확인하세요."
		v.Rows = append(v.Rows, kv{"막힌 곳", strings.Join(c.shut(a), ", "), false})
	}
	who := "요청하는 사람"
	if s.Opens {
		who = "승인하는 사람"
	} else if s.Danger {
		who = "잠그는 사람"
	}
	v.Rows = append(v.Rows, kv{who, wording.Local(me.Email), true})
	c.render(w, status, "act", v)
}

func (c *Console) actForm(w http.ResponseWriter, r *http.Request, me who) {
	name := r.PathValue("act")
	if _, ok := acts[name]; !ok {
		http.NotFound(w, r)
		return
	}
	a, ok := c.subject(w, r, me, name, r.URL.Query().Get("account"))
	if !ok {
		return
	}
	c.actPage(w, http.StatusOK, me, name, a, a.Roles, "", "", "")
}

func (c *Console) actPost(w http.ResponseWriter, r *http.Request, me who) {
	name := r.PathValue("act")
	s, ok := acts[name]
	if !ok && name != "resend" {
		http.NotFound(w, r)
		return
	}
	form, ok := c.form(w, r)
	if !ok {
		return
	}
	email := form.Get("account")
	if name == "resend" {
		if !maySee(me) {
			http.Redirect(w, r, "/users", http.StatusSeeOther)
			return
		}
		c.resendCode(w, r, me, email, userLink(email))
		return
	}
	a, ok := c.subject(w, r, me, name, email)
	if !ok {
		return
	}
	reason, otp := strings.TrimSpace(form.Get("reason")), strings.TrimSpace(form.Get("otp"))
	roles := form["role"]
	page := func(status int, text, bad string) { c.actPage(w, status, me, name, a, roles, reason, text, bad) }
	if s.Reason && reason == "" {
		page(http.StatusUnprocessableEntity, "사유를 적어 주세요. 결재자와 감사 로그에 그대로 남습니다.", "reason")
		return
	}
	var rc keyclient.ChangeReceipt
	var err error
	ask := func(ch keyclient.Change) {
		ch.Subject, ch.Reason = a.Email, reason
		rc, err = c.cfg.Keys.AskChange(r.Context(), me.Key, otp, ch)
	}
	switch name {
	case "roles":
		ask(keyclient.Change{Kind: keyclient.ChangeRoles, Roles: roles})
	case "approver":
		ask(keyclient.Change{Kind: keyclient.ChangeApprover, Grant: !a.Approver})
	case "mfa-reset":
		ask(keyclient.Change{Kind: keyclient.ChangeMFAReset})
	case "lock":
		err = c.cfg.Keys.Lock(r.Context(), me.Key, a.Email, reason)
	case "unlock":
		err = c.cfg.Keys.Unlock(r.Context(), me.Key, a.Email, otp)
	}
	switch {
	case err == nil:
		done := fmt.Sprintf("%s 요청을 올렸습니다. 결재자 %d명이 승인하면 적용됩니다.", rc.ID, rc.Need)
		switch name {
		case "lock":
			done = wording.Local(a.Email) + " 계정을 잠갔습니다."
			if a.Email == me.Email {
				c.in.Again(w, r)
				return
			}
		case "unlock":
			done = wording.Local(a.Email) + " 계정의 잠금을 풀었습니다."
		}
		c.in.Back(w, r, userLink(a.Email), done, false)
	case keyclient.Mismatch(err):
		page(http.StatusUnprocessableEntity, wording.WrongOTP, "otp")
	case keyclient.Invalid(err):
		text, bad := ruleText(err), ""
		switch why := keyclient.Reason(err); {
		case strings.HasPrefix(why, "reason."):
			text, bad = "사유는 200자 안에서, 줄바꿈과 웹 주소 없이 적어 주세요.", "reason"
		case why == "last.approver" && name == "lock":
			text = "이 계정까지 잠그면 본인 말고는 잠금을 풀 수 있는 결재 권한 보유자가 없어 잠글 수 없습니다."
		case why == "last.auditor" && name == "lock":
			text = "감사자가 이 계정뿐이라 잠글 수 없습니다. 다른 감사자를 먼저 두세요."
		case why == "" && name == "roles" || why == "role":
			text, bad = "역할은 하나 이상 골라야 합니다. 감사자는 다른 역할과 함께 가질 수 없고, 키 관리자와 운영자도 함께 가질 수 없습니다.", "role"
		}
		page(http.StatusUnprocessableEntity, text, bad)
	case keyclient.Conflict(err):
		text := "지금은 할 수 없습니다. 같은 요청이 이미 결재를 기다리고 있거나 계정의 상태가 바뀌었습니다."
		if name == "roles" {
			text = "지금 역할과 같거나, 이 계정의 역할 변경 요청이 이미 결재를 기다리고 있습니다."
		}
		page(http.StatusConflict, text, "")
	case keyclient.TooMany(err):
		page(http.StatusTooManyRequests, "요청이 너무 많습니다. 잠시 뒤에 다시 시도해 주세요.", "")
	case keyclient.Denied(err):
		c.in.Back(w, r, userLink(a.Email), "이 계정으로는 할 수 없는 조치입니다. 거부한 기록은 감사 로그에 남습니다.", true)
	case keyclient.NotFound(err):
		c.in.Back(w, r, "/users", "그 계정을 찾을 수 없습니다.", true)
	default:
		c.in.Failed(w, r, "account step", "처리하지 못했습니다. 목록에서 상태를 확인한 뒤 다시 시도해 주세요.", err)
	}
}

package console

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/keyclient"
)

// The approvals screen: applications for an account (R-0031) and changes
// to accounts that exist (C-0012), and the page on which a decision is
// confirmed with an OTP.

type reqRow struct {
	ID, Email, Local, Name, Dept, Phone, IP, Role, Reason string
	Received, Expires, Progress                           string
	Some, Mine, Again                                     bool
	Checks                                                []check
}

type check struct{ Label, Value, Kind string }

type chgRow struct {
	ID, Kind, By, What, From, To, Reason, Need, Progress string
	Some, Again                                          bool
	Barred                                               string // instead of the buttons, for whoever cannot decide it
}

type closedRow struct {
	ID, Local, Role, Result, Kind, By, Mail, MailKind string
	at                                                time.Time
	At                                                string
	ByMono, Resend, Again                             bool
}

type requestsView struct {
	frame
	Allowed, CanDecide, CanResend bool
	Pending                       []reqRow
	Changes                       []chgRow
	Closed                        []closedRow
	Detail                        *reqRow
	Unverified, Activating        int
	Need, Approvers, Failed       int
	FailedText                    string
}

// How many decided requests the screen lists.
const recentClosed = 20

func progress(approvals []keyclient.Approval, need int) (text string, some bool) {
	text = fmt.Sprintf("%d / %d", len(approvals), need)
	if len(approvals) > 0 {
		text += " · " + local(approvals[0].By)
	}
	return text, len(approvals) > 0
}

func approvedBy(approvals []keyclient.Approval, email string) bool {
	for _, a := range approvals {
		if a.By == email {
			return true
		}
	}
	return false
}

// ipChecks puts the key node's remarks about an address into words.
func ipChecks(warnings []string) (nets, shared check) {
	warn := map[string]bool{}
	for _, wn := range warnings {
		warn[wn] = true
	}
	nets = check{"신청 IP가 관리 대역 안", "일치", "g"}
	switch {
	case warn["ip-outside"]:
		nets = check{"신청 IP가 관리 대역 안", "대역 밖", "a"}
	case warn["nets-unset"]:
		nets = check{"신청 IP가 관리 대역 안", "관리 대역 설정 없음", ""}
	}
	shared = check{"같은 IP를 쓰는 다른 계정", "없음", "g"}
	if warn["ip-shared"] {
		shared = check{"같은 IP를 쓰는 다른 계정", "있음", "a"}
	}
	return nets, shared
}

func (c *Console) row(q keyclient.Request, me who) reqRow {
	row := reqRow{ID: q.ID, Email: q.Email, Local: local(q.Email), Name: q.Name, Dept: q.Dept, Phone: q.Phone, IP: q.IP,
		Role: roleName(q.Role), Reason: q.Reason, Received: c.clock(q.Received), Expires: q.Expires.In(c.cfg.Location).Format("01-02"),
		Mine: approvedBy(q.Approvals, me.Email), Again: anyAgain(q.Mails)}
	row.Progress, row.Some = progress(q.Approvals, q.Need)
	first := check{"1차 승인", "아직 없음", ""}
	if row.Some {
		a := q.Approvals[0]
		first = check{"1차 승인", local(a.By) + " · " + a.At.In(c.cfg.Location).Format("15:04"), "g"}
	}
	nets, shared := ipChecks(q.Warnings)
	// The first three hold for every application on this list: the key
	// node lists none whose mail code was not entered, takes none from
	// outside the company's domains, and none for an address that has
	// an account.
	row.Checks = []check{{"이메일 인증", "인증됨", "g"}, {"회사 메일 주소", "일치", "g"}, {"같은 메일의 기존 계정", "없음", "g"}, nets, shared, first}
	if m := mailMark(q.Mails, nil); m.Kind == "r" || m.Kind == "a" {
		row.Checks = append(row.Checks, check{"통보 메일", m.Label, m.Kind})
	}
	return row
}

// changeName names a kind of change as the screen does.
func changeName(q keyclient.ChangeRequest) string {
	switch q.Kind {
	case keyclient.ChangeIP:
		return "접속 IP 변경"
	case keyclient.ChangeRoles:
		for _, r := range q.OldRoles {
			if !contains(q.Roles, r) {
				return "역할 변경"
			}
		}
		return "역할 추가"
	case keyclient.ChangeApprover:
		if q.Grant {
			return "결재 권한 부여"
		}
		return "결재 권한 회수"
	case keyclient.ChangeMFAReset:
		return "MFA 초기화"
	}
	return "계정 변경"
}

func contains(list []string, s string) bool {
	for _, l := range list {
		if l == s {
			return true
		}
	}
	return false
}

// barred says why the person cannot decide a change, or "". The key node
// holds the rules; this only spares a page that would end in a refusal.
func barred(q keyclient.ChangeRequest, me who) string {
	switch {
	case approvedBy(q.Approvals, me.Email):
		return "내가 승인함"
	case q.By == me.Email:
		return "내가 요청함"
	case q.Subject == me.Email:
		return "내 계정"
	}
	return ""
}

func changeRow(q keyclient.ChangeRequest, me who) chgRow {
	row := chgRow{ID: q.ID, Kind: changeName(q), By: local(q.By), Reason: q.Reason, Need: fmt.Sprintf("%d명", q.Need),
		Barred: barred(q, me), Again: anyAgain(q.Mails)}
	row.Progress, row.Some = progress(q.Approvals, q.Need)
	switch q.Kind {
	case keyclient.ChangeIP:
		row.From, row.To = q.OldIP, q.IP
	case keyclient.ChangeRoles:
		row.What = local(q.Subject) + " · " + rolesText(q.OldRoles) + " → " + rolesText(q.Roles)
	default:
		row.What = local(q.Subject)
	}
	return row
}

// ---- mails

// resultMails are the mails that tell somebody how a request ended.
var resultMails = map[string]bool{"approved": true, "activation-code": true, "rejected": true, "expired": true, "change-result": true, "mfa-reset": true}

type mark struct{ Label, Kind string }

// mailMark sums up how the mails of a request fared: the worst of them.
// With kinds given it looks at those only.
func mailMark(mails []keyclient.Delivery, kinds map[string]bool) mark {
	marks := map[string]mark{"failed": {"발송 실패", "r"}, "retrying": {"재시도 중", "a"}, "queued": {"발송 대기", ""}, "sent": {"발송됨", "g"}}
	rank := []string{"failed", "retrying", "queued", "sent"}
	best := len(rank)
	for _, m := range mails {
		if kinds != nil && !kinds[m.Kind] {
			continue
		}
		for i := 0; i < best; i++ {
			if rank[i] == m.State {
				best = i
			}
		}
	}
	if best == len(rank) {
		return mark{"기록 없음", ""}
	}
	return marks[rank[best]]
}

func anyAgain(mails []keyclient.Delivery) bool {
	for _, m := range mails {
		if m.Again {
			return true
		}
	}
	return false
}

// ---- the screen

func (c *Console) requests(w http.ResponseWriter, r *http.Request, me who) {
	v := requestsView{frame: c.frame("계정 · 권한 결재", "/requests", me)}
	c.takeFlash(w, r, &v.view)
	v.Allowed = maySee(me)
	if !v.Allowed {
		v.Error = "이 화면은 결재 권한이 있는 사람, 보안 관리자, 감사자만 볼 수 있습니다."
		c.render(w, http.StatusForbidden, "requests", v)
		return
	}
	v.CanDecide, v.CanResend = me.Approver, me.Has("security")
	list, unverified, err := c.cfg.Keys.Requests(r.Context(), me.p)
	var changes []keyclient.ChangeRequest
	var accts []keyclient.Account
	var approvers []keyclient.Contact
	if err == nil {
		changes, err = c.cfg.Keys.Changes(r.Context(), me.p)
	}
	if err == nil {
		accts, err = c.cfg.Keys.Accounts(r.Context(), me.p)
	}
	if err == nil {
		approvers, err = c.cfg.Keys.Approvers(r.Context(), me.p)
	}
	if err != nil {
		c.failed(w, r, "requests", "신청 목록을 가져오지 못했습니다. 잠시 뒤에 다시 시도해 주세요.", err)
		return
	}
	state := map[string]string{}
	for _, a := range accts {
		state[a.Email] = a.State
		if a.State == "activating" {
			v.Activating++
		}
	}
	v.Unverified, v.Approvers, v.Need = unverified, len(approvers), 2

	var troubled []string
	trouble := func(id string, mails []keyclient.Delivery, waiting bool) {
		worst := mark{}
		for _, m := range mails {
			switch {
			case m.State == "failed" && (m.Again || waiting && resultMails[m.Kind]):
				worst = mark{"발송 실패", "r"}
			case m.State == "retrying" && worst.Kind == "":
				worst = mark{"재시도 중", "a"}
			}
		}
		if worst.Kind != "" {
			troubled = append(troubled, id+" · "+worst.Label)
		}
	}

	// Waiting requests oldest first: the one that has waited longest is
	// on top. Decided ones newest first.
	sort.SliceStable(list, func(i, j int) bool { return list[i].Received.Before(list[j].Received) })
	sort.SliceStable(changes, func(i, j int) bool { return changes[i].Created.Before(changes[j].Created) })
	for _, q := range list {
		if q.State != "pending" {
			v.Closed = append(v.Closed, c.closedRequest(q, state[q.Email] == "activating"))
		} else {
			v.Need = q.Need
			v.Pending = append(v.Pending, c.row(q, me))
		}
	}
	for _, q := range changes {
		if q.State != "pending" {
			v.Closed = append(v.Closed, c.closedChange(q))
		} else {
			v.Changes = append(v.Changes, changeRow(q, me))
		}
	}
	sort.SliceStable(v.Closed, func(i, j int) bool { return v.Closed[i].at.After(v.Closed[j].at) })
	if len(v.Closed) > recentClosed {
		v.Closed = v.Closed[:recentClosed]
	}
	shown := map[string]bool{}
	for _, row := range v.Closed {
		shown[row.ID] = true
	}
	for _, q := range list {
		if q.State == "pending" || shown[q.ID] {
			trouble(q.ID, q.Mails, state[q.Email] == "activating")
		}
	}
	for _, q := range changes {
		if q.State == "pending" || shown[q.ID] {
			trouble(q.ID, q.Mails, state[q.Subject] == "activating")
		}
	}
	v.Failed = len(troubled)
	switch v.Failed {
	case 0:
		v.FailedText = "없음"
	case 1:
		v.FailedText = troubled[0]
	default:
		v.FailedText = fmt.Sprintf("%s 외 %d건", troubled[0], v.Failed-1)
	}

	// The detail shows the application whose number was pressed, or
	// else the one that has waited longest.
	want := r.URL.Query().Get("id")
	for i := range v.Pending {
		if i == 0 || v.Pending[i].ID == want {
			v.Detail = &v.Pending[i]
		}
	}
	c.render(w, http.StatusOK, "requests", v)
}

// ended fills in what applications and changes have in common.
func (c *Console) ended(row closedRow, state string, closed *time.Time, approvals []keyclient.Approval, rejectedBy string, waited time.Duration, mails []keyclient.Delivery) closedRow {
	row.ByMono = true
	if closed != nil {
		row.at, row.At = *closed, c.clock(*closed)
	}
	switch state {
	case "approved":
		row.Result, row.Kind = "승인", "g"
		var by []string
		for _, a := range approvals {
			by = append(by, local(a.By))
		}
		row.By = strings.Join(by, " · ")
	case "rejected":
		row.Result, row.Kind, row.By = "거부", "r", local(rejectedBy)
	default:
		row.Result, row.By, row.ByMono = "만료", fmt.Sprintf("%d일 미처리", int(waited.Hours()/24)), false
	}
	m := mailMark(mails, resultMails)
	row.Mail, row.MailKind, row.Again = m.Label, m.Kind, anyAgain(mails)
	return row
}

func (c *Console) closedRequest(q keyclient.Request, activating bool) closedRow {
	row := closedRow{ID: q.ID, Local: local(q.Email), Role: roleName(q.Role), Resend: q.State == "approved" && activating}
	return c.ended(row, q.State, q.Closed, q.Approvals, q.RejectedBy, q.Expires.Sub(q.Received), q.Mails)
}

func (c *Console) closedChange(q keyclient.ChangeRequest) closedRow {
	row := closedRow{ID: q.ID, Local: local(q.Subject), Role: changeName(q)}
	return c.ended(row, q.State, q.Closed, q.Approvals, q.RejectedBy, q.Expires.Sub(q.Created), q.Mails)
}

// ---- deciding

// item is an application or a change, as the confirmation page shows it.
type item struct {
	ID, State string
	Change    bool
	Email     string // of the account an application is for
	Rows      []kv
	Barred    string
}

// thing is what the item is called, and told who learns of a rejection.
func (it item) thing() string {
	if it.Change {
		return "요청"
	}
	return "신청"
}

type decideView struct {
	view
	Reject      bool
	Reason      string
	ID          string
	Thing, Told string
	Rows        []kv
}

// find gets one application or change. Which it is, its number says.
func (c *Console) find(w http.ResponseWriter, r *http.Request, me who) (item, bool) {
	id := r.PathValue("id")
	if strings.HasPrefix(id, "C-") {
		list, err := c.cfg.Keys.Changes(r.Context(), me.p)
		if err != nil {
			c.failed(w, r, "changes", "요청을 가져오지 못했습니다. 잠시 뒤에 다시 시도해 주세요.", err)
			return item{}, false
		}
		for _, q := range list {
			if q.ID == id {
				return changeItem(q, me), true
			}
		}
	} else {
		list, _, err := c.cfg.Keys.Requests(r.Context(), me.p)
		if err != nil {
			c.failed(w, r, "requests", "신청을 가져오지 못했습니다. 잠시 뒤에 다시 시도해 주세요.", err)
			return item{}, false
		}
		for _, q := range list {
			if q.ID == id {
				return requestItem(q, me), true
			}
		}
	}
	c.back(w, r, "/requests", "그 신청을 찾을 수 없습니다.", true)
	return item{}, false
}

func requestItem(q keyclient.Request, me who) item {
	p, _ := progress(q.Approvals, q.Need)
	return item{ID: q.ID, State: q.State, Email: q.Email, Rows: []kv{
		{"접수 번호", q.ID, true}, {"신청자", q.Name + " · " + q.Dept, false}, {"계정 (이메일)", q.Email, false}, {"신청 역할", roleName(q.Role), false},
		{"신청 IP", q.IP, true}, {"승인 현황", p, false}, {"결재하는 사람", local(me.Email), true}}}
}

func changeItem(q keyclient.ChangeRequest, me who) item {
	it := item{ID: q.ID, State: q.State, Change: true}
	if b := barred(q, me); b != "" && b != "내가 승인함" {
		it.Barred = b
	}
	who := q.Subject
	if q.SubjectName != "" {
		who = q.SubjectName + " · " + q.Subject
	}
	it.Rows = []kv{{"번호", q.ID, true}, {"종류", changeName(q), false}, {"요청자", local(q.By), true}, {"대상 계정", who, false}}
	switch q.Kind {
	case keyclient.ChangeIP:
		nets, shared := ipChecks(q.Warnings)
		it.Rows = append(it.Rows, kv{"지금 IP", q.OldIP, true}, kv{"바꿀 IP", q.IP, true})
		if q.State == "pending" {
			it.Rows = append(it.Rows, kv{"관리 대역 안", nets.Value, false}, kv{shared.Label, shared.Value, false})
		}
	case keyclient.ChangeRoles:
		it.Rows = append(it.Rows, kv{"지금 역할", rolesText(q.OldRoles), false}, kv{"바꿀 역할", rolesText(q.Roles), false})
	case keyclient.ChangeMFAReset:
		it.Rows = append(it.Rows, kv{"승인되면", "비밀번호 · OTP · 복구 코드를 지우고 로그아웃시킨 뒤 새 활성화 코드를 보냅니다", false})
	}
	p, _ := progress(q.Approvals, q.Need)
	it.Rows = append(it.Rows, kv{"사유", q.Reason, false}, kv{"승인 현황", p, false}, kv{"결재하는 사람", local(me.Email), true})
	return it
}

func (c *Console) decidePage(w http.ResponseWriter, status int, it item, reject bool, reason, errText, bad string) {
	title := "승인 확인"
	if reject {
		title = "거부 확인"
	}
	v := decideView{view: c.view(title), Reject: reject, Reason: reason, ID: it.ID, Thing: it.thing(), Told: it.thing() + "자", Rows: it.Rows}
	v.Error, v.Bad = errText, bad
	c.render(w, status, "decide", v)
}

// decidable turns away what cannot be decided by this person now, and
// says why on the list.
func (c *Console) decidable(w http.ResponseWriter, r *http.Request, me who, it item) bool {
	text := ""
	switch {
	case !me.Approver:
		text = "결재 권한이 있는 사람만 승인하거나 거부할 수 있습니다."
	case it.State != "pending":
		text = it.ID + " " + it.thing() + "은 이미 처리됐습니다."
	case it.Barred != "":
		text = it.ID + " 요청은 결재할 수 없습니다. 본인이 요청했거나 본인 계정에 대한 요청은 다른 사람이 결재합니다."
	}
	if text == "" {
		return true
	}
	c.back(w, r, "/requests", text, true)
	return false
}

func (c *Console) decideForm(w http.ResponseWriter, r *http.Request, me who) {
	act := r.PathValue("act")
	if act != "approve" && act != "reject" {
		http.NotFound(w, r)
		return
	}
	if !maySee(me) {
		http.Redirect(w, r, "/requests", http.StatusSeeOther)
		return
	}
	it, ok := c.find(w, r, me)
	if !ok || !c.decidable(w, r, me, it) {
		return
	}
	c.decidePage(w, http.StatusOK, it, act == "reject", "", "", "")
}

func (c *Console) decidePost(w http.ResponseWriter, r *http.Request, me who) {
	act := r.PathValue("act")
	if act != "approve" && act != "reject" && act != "resend" && act != "mail" {
		http.NotFound(w, r)
		return
	}
	form, ok := c.form(w, r)
	if !ok {
		return
	}
	if !maySee(me) {
		http.Redirect(w, r, "/requests", http.StatusSeeOther)
		return
	}
	it, ok := c.find(w, r, me)
	if !ok {
		return
	}
	switch act {
	case "resend":
		c.resendCode(w, r, me, it.Email, "/requests")
		return
	case "mail":
		c.resendMail(w, r, me, it.ID)
		return
	}
	if !c.decidable(w, r, me, it) {
		return
	}
	reject := act == "reject"
	reason := strings.TrimSpace(form.Get("reason"))
	if form.Get("confirm") != "1" {
		// From the list, with the reason already written: the
		// confirmation page asks for the OTP.
		c.decidePage(w, http.StatusOK, it, reject, reason, "", "")
		return
	}
	otp := strings.TrimSpace(form.Get("otp"))
	if reject && reason == "" {
		c.decidePage(w, http.StatusUnprocessableEntity, it, true, reason, "거부 사유를 적어 주세요. "+it.thing()+"자에게 그대로 전달됩니다.", "reason")
		return
	}
	var err error
	switch {
	case reject && it.Change:
		_, err = c.cfg.Keys.RejectChange(r.Context(), me.p, it.ID, otp, reason)
	case reject:
		_, err = c.cfg.Keys.Reject(r.Context(), me.p, it.ID, otp, reason)
	case it.Change:
		_, err = c.cfg.Keys.ApproveChange(r.Context(), me.p, it.ID, otp)
	default:
		_, err = c.cfg.Keys.Approve(r.Context(), me.p, it.ID, otp)
	}
	name := it.ID + " " + it.thing()
	switch {
	case err == nil:
		done := name + "을 승인했습니다."
		if reject {
			done = name + "을 거부했습니다. 사유를 " + it.thing() + "자에게 메일로 보냅니다."
		}
		c.back(w, r, "/requests", done, false)
	case keyclient.Mismatch(err):
		c.decidePage(w, http.StatusUnprocessableEntity, it, reject, reason, wrongOTPText, "otp")
	case keyclient.Invalid(err):
		text, bad := ruleText(err), ""
		if strings.HasPrefix(keyclient.Reason(err), "reason.") {
			text, bad = "거부 사유는 200자 안에서, 줄바꿈 없이 적어 주세요.", "reason"
		}
		c.decidePage(w, http.StatusUnprocessableEntity, it, reject, reason, text, bad)
	case keyclient.Denied(err):
		// The key node's rule: the same approver twice, or no approval
		// right any more.
		c.back(w, r, "/requests", name+"은 이 계정으로 결재할 수 없습니다. 이미 승인했거나 결재 권한이 없습니다.", true)
	case keyclient.Conflict(err) && it.Change:
		c.back(w, r, "/requests", name+"은 지금 적용할 수 없습니다. 다른 결재자가 먼저 처리했거나 대상 계정의 상태가 바뀌었습니다.", true)
	case keyclient.Conflict(err), keyclient.NotFound(err):
		c.back(w, r, "/requests", name+"은 다른 결재자가 먼저 처리했습니다.", true)
	case keyclient.TooMany(err):
		c.decidePage(w, http.StatusTooManyRequests, it, reject, reason, "요청이 너무 많습니다. 잠시 뒤에 다시 시도해 주세요.", "")
	default:
		c.failed(w, r, "decision", "결재를 처리하지 못했습니다. 목록에서 상태를 확인한 뒤 다시 시도해 주세요.", err)
	}
}

const wrongOTPText = "OTP가 맞지 않습니다. 인증 앱의 새 번호로 다시 입력해 주세요. 한 번 쓴 번호는 다시 쓸 수 없습니다."

// ruleText puts the rules the key node refuses a change by into words.
func ruleText(err error) string {
	switch keyclient.Reason(err) {
	case "last.approver":
		return "결재 권한 보유자는 3명 이상이어야 해서 처리할 수 없습니다. 다른 사람에게 먼저 결재 권한을 주세요."
	case "last.auditor":
		return "사용 중인 감사자가 이 계정뿐이라 역할을 바꿀 수 없습니다. 다른 감사자를 먼저 두세요."
	case "last.security":
		return "사용 중인 보안 관리자가 이 계정뿐이라 역할을 바꿀 수 없습니다. 다른 보안 관리자를 먼저 두세요."
	case "approvers":
		return "결재할 사람이 모자랍니다. 요청하는 사람과 대상 계정을 뺀 결재 권한 보유자가 필요한 인원만큼 있어야 합니다."
	}
	return "입력한 내용을 다시 확인해 주세요."
}

// resendCode asks for a new activation code. The key node checks that
// the person is a security administrator and that the account still
// waits for its activation.
func (c *Console) resendCode(w http.ResponseWriter, r *http.Request, me who, email, to string) {
	err := c.cfg.Keys.ResendActivation(r.Context(), me.p, email)
	switch {
	case err == nil:
		c.back(w, r, to, local(email)+" 계정으로 새 활성화 코드를 보냈습니다. 앞서 보낸 코드는 쓸 수 없습니다.", false)
	case keyclient.Denied(err):
		c.back(w, r, to, "활성화 코드는 보안 관리자만 다시 보낼 수 있습니다.", true)
	case keyclient.Conflict(err), keyclient.NotFound(err), keyclient.Invalid(err):
		c.back(w, r, to, "활성화를 기다리는 계정이 아닙니다.", true)
	default:
		c.failed(w, r, "resend", "활성화 코드를 다시 보내지 못했습니다. 잠시 뒤에 다시 시도해 주세요.", err)
	}
}

// resendMail has the mails of a request that failed sent again.
func (c *Console) resendMail(w http.ResponseWriter, r *http.Request, me who, id string) {
	n, err := c.cfg.Keys.ResendMail(r.Context(), me.p, id)
	switch {
	case err == nil:
		c.back(w, r, "/requests", fmt.Sprintf("%s의 메일 %d통을 다시 보냅니다.", id, n), false)
	case keyclient.Denied(err):
		c.back(w, r, "/requests", "메일은 보안 관리자만 다시 보낼 수 있습니다.", true)
	case keyclient.Conflict(err), keyclient.NotFound(err):
		c.back(w, r, "/requests", id+"에는 다시 보낼 메일이 없습니다.", true)
	default:
		c.failed(w, r, "mail", "메일을 다시 보내지 못했습니다. 잠시 뒤에 다시 시도해 주세요.", err)
	}
}

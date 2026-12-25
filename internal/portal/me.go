package portal

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/keyclient"
	"github.com/noainred/thedvc_kms/internal/signin"
	"github.com/noainred/thedvc_kms/internal/web"
	"github.com/noainred/thedvc_kms/internal/wording"
)

// A person's own account after a login: the mockup's "내 보안 설정" and
// "OTP 재등록" boards. Every step that changes something takes a fresh OTP;
// a browser left open is not enough.

type methodView struct {
	Name, Detail, Used, State, Kind, Href, Action string
	UsedMono                                      bool
}

type eventView struct {
	At, What, How, From, Result, Kind string
}

type myChange struct {
	ID, Kind, What, State, StateKind, At, Note string
}

type meView struct {
	view
	Who, Name, IP, Roles string
	Methods              []methodView
	Events               []eventView
	Changes              []myChange
	IPPending            string // the number of a request for another address that waits
}

func (p *Portal) day(t *time.Time) string {
	if t == nil {
		return "날짜 기록 없음"
	}
	return t.In(p.cfg.Location).Format("2006-01-02")
}

// moment is a time as the boards write it: "오늘 09:02", "12-20 08:55".
func (p *Portal) moment(t time.Time) string {
	t = t.In(p.cfg.Location)
	now := p.cfg.Now().In(p.cfg.Location)
	if t.Format("2006-01-02") == now.Format("2006-01-02") {
		return "오늘 " + t.Format("15:04")
	}
	return t.Format("01-02 15:04")
}

// What the key node's names for a step mean here. A step not listed was
// one that asked for an OTP again.
var steps = map[string]string{
	"account.login": "로그인", "account.login.password": "로그인",
	"account.request.approve": "재인증 · 계정 신청 승인", "account.request.reject": "재인증 · 계정 신청 거부",
	"account.change.request": "재인증 · 계정 변경 요청", "account.change.approve": "재인증 · 계정 변경 승인", "account.change.reject": "재인증 · 계정 변경 거부",
	"sys.rekey.approve": "재인증 · 루트 키 교체 승인",
	"account.unlock":    "재인증 · 잠금 해제", "account.otp.start": "재인증 · OTP 재등록", "account.otp.change": "새 OTP 등록",
	"account.recovery.new": "재인증 · 복구 코드 재발급", "account.password.change": "비밀번호 변경",
}

var means = map[string]string{"password": "비밀번호", "otp": "OTP 앱", "otp+mail": "OTP 앱 · 이메일", "otp+recovery": "OTP 앱 · 복구 코드",
	"password+otp": "비밀번호 · OTP 앱"}

func (p *Portal) event(e keyclient.AuthEvent) eventView {
	v := eventView{At: e.At.In(p.cfg.Location).Format("01-02 15:04:05"), What: steps[e.What], How: means[e.How], From: e.From, Result: "성공", Kind: "g"}
	if v.What == "" {
		v.What = "재인증"
	}
	if e.About != "" {
		// What the OTP went to, as the key node was told it: here an
		// approver sees a decision that was not theirs.
		v.What += " · " + wording.Local(e.About)
	}
	if v.How == "" {
		v.How = e.How
	}
	if !e.OK {
		v.Result, v.Kind = "코드 불일치", "r"
		if e.How == "password" {
			v.Result = "비밀번호 불일치"
		}
	}
	return v
}

func (p *Portal) methods(s keyclient.Self) []methodView {
	last := func(kinds ...string) string {
		for _, e := range s.Recent {
			if e.OK && wording.Has(kinds, e.How) {
				return p.moment(e.At)
			}
		}
		return ""
	}
	pw := methodView{Name: "비밀번호", Detail: p.day(s.PasswordSet) + " 설정", Used: last("otp+mail", "otp+recovery", "password+otp"),
		State: "사용 중", Kind: "g", Href: "/me/password", Action: "변경"}
	otp := methodView{Name: "OTP 앱 (TOTP)", Detail: p.day(s.OTPSet) + " 등록", Used: last("otp", "otp+mail", "otp+recovery", "password+otp"),
		State: "기본 수단", Kind: "g", Href: "/me/otp", Action: "재등록"}
	rc := methodView{Name: "복구 코드", Detail: fmt.Sprintf("%d개 남음 · %s 발급", s.RecoveryCodes, p.day(s.RecoverySet)), Used: last("otp+recovery"),
		State: "보관 중", Href: "/me/recovery", Action: "재발급"}
	if s.RecoveryCodes == 0 {
		rc.State, rc.Kind = "모두 사용함", "a"
	}
	out := []methodView{pw, otp, rc}
	for i := range out {
		if out[i].UsedMono = out[i].Used != ""; !out[i].UsedMono {
			// The history holds the last ten times only.
			out[i].Used = "최근 기록에 없음"
		}
	}
	return out
}

func (p *Portal) change(q keyclient.ChangeRequest) myChange {
	c := myChange{ID: q.ID, Kind: wording.Change(q), At: p.moment(q.Created)}
	switch q.Kind {
	case keyclient.ChangeIP:
		c.What = q.OldIP + " → " + q.IP
	case keyclient.ChangeRoles:
		c.What = wording.Local(q.Subject) + " · " + wording.Roles(q.OldRoles) + " → " + wording.Roles(q.Roles)
	default:
		c.What = wording.Local(q.Subject)
	}
	switch q.State {
	case "pending":
		c.State, c.StateKind, c.Note = fmt.Sprintf("결재 대기 · %d / %d", len(q.Approvals), q.Need), "a", p.until(q.Expires)+" 만료"
	case "approved":
		c.State, c.StateKind = "승인", "g"
	case "rejected":
		c.State, c.StateKind, c.Note = "거부", "r", q.RejectReason
	default:
		c.State = "만료"
	}
	return c
}

func (p *Portal) me(w http.ResponseWriter, r *http.Request, me signin.Person) {
	s, err := p.cfg.Keys.Self(r.Context(), me.Key)
	if err != nil {
		p.in.Failed(w, r, "self", "내 계정을 가져오지 못했습니다. 잠시 뒤에 다시 시도해 주세요.", err)
		return
	}
	v := meView{view: p.view("내 보안 설정"), Who: wording.Local(s.Email), Name: s.Name, IP: s.IP, Roles: wording.Roles(s.Roles), Methods: p.methods(s)}
	v.Error, v.Notice = p.in.TakeFlash(w, r)
	for _, e := range s.Recent {
		v.Events = append(v.Events, p.event(e))
	}
	for _, q := range s.Changes {
		if q.Kind == keyclient.ChangeIP && q.State == "pending" {
			v.IPPending = q.ID
		}
		if len(v.Changes) < 10 {
			v.Changes = append(v.Changes, p.change(q))
		}
	}
	p.render(w, http.StatusOK, "me", v)
}

// ---- a step that takes the current OTP

type confirmView struct {
	view
	Head, Lead, Action, Button, Warn string
	IPForm, PasswordForm             bool
	NowIP, IP, Reason                string
}

func (p *Portal) confirm(w http.ResponseWriter, status int, v confirmView, errText, bad string) {
	v.view = p.view(v.Head)
	v.Error, v.Bad = errText, bad
	p.render(w, status, "confirm", v)
}

// refused answers what the key node did not take, on the page it was
// typed on. again is that page.
func (p *Portal) refused(w http.ResponseWriter, r *http.Request, err error, again func(status int, text, bad string)) {
	if keyclient.NoSession(err) {
		p.in.Again(w, r)
		return
	}
	text, bad, status := p.say(r, err, wording.WrongOTP)
	if keyclient.Mismatch(err) {
		bad = "otp"
	}
	again(status, text, bad)
}

// ---- another authenticator app

// What the portal keeps between the current OTP and a code of the new
// app: the address the QR code is drawn from, in the cookie, sealed. It
// is good for the login it was made in and no other, so that whoever
// logs in next at the same browser is not shown it.
type otpState struct {
	URI string `json:"u"`
	Of  string `json:"o"`
}

func loginOf(me signin.Person) string {
	sum := sha256.Sum256([]byte(me.Email + "\x00" + me.Key.Session))
	return hex.EncodeToString(sum[:16])
}

func (p *Portal) otpState(r *http.Request, me signin.Person) (otpState, bool) {
	var st otpState
	return st, p.flow(r, cookieOTP, &st) && st.Of == loginOf(me)
}

var otpConfirm = confirmView{Head: "OTP 재등록", Lead: "인증 앱을 바꾸거나 새 기기로 옮길 때 씁니다. 먼저 지금 쓰는 OTP로 본인을 확인합니다.", Action: "/me/otp", Button: "확인하고 새 QR 코드 보기",
	Warn: "지금 쓰는 OTP 기기를 잃었다면 이 화면으로는 바꿀 수 없습니다. 보안 관리자에게 MFA 초기화를 요청하세요."}

func (p *Portal) newOTPPage(w http.ResponseWriter, status int, st otpState, errText, bad string) {
	svg, err := qrSVG(st.URI)
	if err != nil {
		p.cfg.Logf("portal: the QR code could not be made: %v", err)
		clearFlow(w, cookieOTP)
		p.confirm(w, http.StatusInternalServerError, otpConfirm, "QR 코드를 만들 수 없습니다. 처음부터 다시 해 주세요.", "")
		return
	}
	v := struct {
		view
		QR template.HTML
	}{p.view("OTP 등록"), svg}
	v.Error, v.Bad = errText, bad
	p.render(w, status, "newotp", v)
}

func (p *Portal) otpForm(w http.ResponseWriter, r *http.Request, me signin.Person) {
	if st, ok := p.otpState(r, me); ok {
		p.newOTPPage(w, http.StatusOK, st, "", "")
		return
	}
	p.confirm(w, http.StatusOK, otpConfirm, "", "")
}

func (p *Portal) otpPost(w http.ResponseWriter, r *http.Request, me signin.Person) {
	f, ok := p.form(w, r)
	if !ok {
		return
	}
	otp := strings.TrimSpace(f.Get("otp"))
	switch f.Get("action") {
	case "start":
		act, err := p.cfg.Keys.OTPStart(r.Context(), me.Key, otp)
		if err != nil {
			p.refused(w, r, err, func(status int, text, bad string) { p.confirm(w, status, otpConfirm, text, bad) })
			return
		}
		if err := p.setFlow(w, r, cookieOTP, otpState{act.OTPURI, loginOf(me)}, otpFlowTime); err != nil {
			p.cfg.Logf("portal: %s: %v", web.Path(r), err)
			p.confirm(w, http.StatusInternalServerError, otpConfirm, "지금은 처리할 수 없습니다. 잠시 뒤 다시 시도해 주세요.", "")
			return
		}
		http.Redirect(w, r, "/me/otp", http.StatusSeeOther)
	case "finish":
		st, ok := p.otpState(r, me)
		if !ok {
			p.confirm(w, http.StatusUnprocessableEntity, otpConfirm, "시간이 지났습니다. 처음부터 다시 해 주세요.", "")
			return
		}
		err := p.cfg.Keys.OTPFinish(r.Context(), me.Key, otp)
		switch {
		case err == nil:
			clearFlow(w, cookieOTP)
			p.in.Back(w, r, "/me", "새 인증 앱을 등록했습니다. 앞의 앱에 나오는 번호는 이제 쓸 수 없고, 다른 화면의 로그인은 모두 끝났습니다.", false)
		case keyclient.Conflict(err):
			// Out of time, or five wrong codes: the key node threw the
			// new seed away. The current app is still the one in use.
			clearFlow(w, cookieOTP)
			p.confirm(w, http.StatusUnprocessableEntity, otpConfirm, "시간이 지났거나 여러 번 틀려 새 등록을 버렸습니다. 지금 쓰는 OTP는 그대로입니다. 처음부터 다시 해 주세요.", "")
		case keyclient.Mismatch(err):
			p.newOTPPage(w, http.StatusUnprocessableEntity, st, "새 앱의 번호가 맞지 않습니다. 방금 읽은 QR 코드의 항목에 지금 표시된 숫자를 입력해 주세요. 5번 틀리면 처음부터 다시 해야 합니다.", "otp")
		default:
			p.refused(w, r, err, func(status int, text, bad string) { p.newOTPPage(w, status, st, text, bad) })
		}
	case "cancel":
		// The key node forgets the new seed by itself after ten minutes,
		// and nobody but this login could have used it.
		clearFlow(w, cookieOTP)
		http.Redirect(w, r, "/me", http.StatusSeeOther)
	default:
		p.notice(w, http.StatusBadRequest, "요청을 받을 수 없습니다", "화면의 버튼으로 다시 시도해 주세요.")
	}
}

// ---- another password

var passwordConfirm = confirmView{Head: "비밀번호 변경", Lead: "지금 쓰는 비밀번호와 OTP로 본인을 확인하고 새 비밀번호로 바꿉니다.", Action: "/me/password", Button: "비밀번호 바꾸기", PasswordForm: true,
	Warn: "바꾸면 다른 화면에 로그인된 것은 모두 끝납니다. 바뀐 사실은 메일로도 알려 드립니다. 지금 비밀번호를 잊었다면 보안 관리자에게 MFA 초기화를 요청하세요."}

func (p *Portal) passwordForm(w http.ResponseWriter, r *http.Request, me signin.Person) {
	p.confirm(w, http.StatusOK, passwordConfirm, "", "")
}

func (p *Portal) passwordPost(w http.ResponseWriter, r *http.Request, me signin.Person) {
	f, ok := p.form(w, r)
	if !ok {
		return
	}
	again := func(status int, text, bad string) { p.confirm(w, status, passwordConfirm, text, bad) }
	next := f.Get("password")
	if next != f.Get("password2") {
		again(http.StatusUnprocessableEntity, "새 비밀번호 두 칸이 서로 다릅니다.", "password")
		return
	}
	err := p.cfg.Keys.ChangePassword(r.Context(), me.Key, f.Get("current"), next, strings.TrimSpace(f.Get("otp")))
	switch {
	case err == nil:
		p.in.Back(w, r, "/me", "비밀번호를 바꿨습니다. 다른 화면의 로그인은 모두 끝났습니다.", false)
	case keyclient.Mismatch(err):
		// Which of the two was wrong is not said.
		again(http.StatusUnprocessableEntity, "지금 비밀번호나 OTP가 맞지 않습니다. 한 번 쓴 OTP는 다시 쓸 수 없으니 다음 번호가 나오면 넣어 주세요. 5번 틀리면 15분 동안 잠깁니다.", "current")
	default:
		p.refused(w, r, err, again)
	}
}

// ---- new recovery codes

var recoveryConfirm = confirmView{Head: "복구 코드 재발급", Lead: "새 복구 코드 6개를 만듭니다. OTP로 본인을 확인합니다.", Action: "/me/recovery", Button: "새 복구 코드 만들기",
	Warn: "앞서 받은 복구 코드는 남은 것까지 모두 쓸 수 없게 됩니다. 새 코드는 다음 화면에서 한 번만 보여 줍니다."}

func (p *Portal) recoveryForm(w http.ResponseWriter, r *http.Request, me signin.Person) {
	p.confirm(w, http.StatusOK, recoveryConfirm, "", "")
}

func (p *Portal) recoveryPost(w http.ResponseWriter, r *http.Request, me signin.Person) {
	f, ok := p.form(w, r)
	if !ok {
		return
	}
	codes, err := p.cfg.Keys.NewRecoveryCodes(r.Context(), me.Key, strings.TrimSpace(f.Get("otp")))
	if err != nil {
		p.refused(w, r, err, func(status int, text, bad string) { p.confirm(w, status, recoveryConfirm, text, bad) })
		return
	}
	p.recoveryPage(w, codes, false)
}

func (p *Portal) recoveryDone(w http.ResponseWriter, r *http.Request, me signin.Person) {
	p.in.Back(w, r, "/me", "새 복구 코드로 바꿨습니다. 앞의 코드는 쓸 수 없습니다.", false)
}

// ---- another address

func ipConfirm(me signin.Person, ip, reason string) confirmView {
	return confirmView{Head: "접속 IP 변경 신청", Lead: "장비 접속 화면과 관리 콘솔에 들어올 PC의 주소를 바꿉니다. 결재자 1명이 승인하면 바뀌고, 그때까지는 지금 IP를 그대로 씁니다.", Action: "/me/ip", Button: "신청",
		IPForm: true, NowIP: me.IP, IP: ip, Reason: reason}
}

func (p *Portal) ipForm(w http.ResponseWriter, r *http.Request, me signin.Person) {
	p.confirm(w, http.StatusOK, ipConfirm(me, "", ""), "", "")
}

func (p *Portal) ipPost(w http.ResponseWriter, r *http.Request, me signin.Person) {
	f, ok := p.form(w, r)
	if !ok {
		return
	}
	ip, reason := strings.TrimSpace(f.Get("ip")), strings.TrimSpace(f.Get("reason"))
	again := func(status int, text, bad string) { p.confirm(w, status, ipConfirm(me, ip, reason), text, bad) }
	rc, err := p.cfg.Keys.AskChange(r.Context(), me.Key, strings.TrimSpace(f.Get("otp")), keyclient.Change{Kind: keyclient.ChangeIP, IP: ip, Reason: reason})
	if keyclient.Conflict(err) {
		again(http.StatusConflict, "지금 쓰는 IP와 같거나, 접속 IP 변경 신청이 이미 결재를 기다리고 있습니다.", "ip")
		return
	}
	if err != nil {
		p.refused(w, r, err, again)
		return
	}
	p.render(w, http.StatusOK, "asked", struct {
		view
		ID, IP, Expires string
		Need            int
		Approvers       []approverView
	}{p.view("접속 IP 변경 신청"), rc.ID, ip, p.until(rc.Expires), rc.Need, approvers(rc.Approvers)})
}

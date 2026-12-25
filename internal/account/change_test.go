package account

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

const hanNewIP = "10.20.2.44"

// ask files a change in someone's name with a fresh OTP of theirs.
func (r *rig) ask(by string, c Change) (ChangeReceipt, error) {
	r.t.Helper()
	return r.d.RequestChange(portal, DoorConsole, by, r.otp(by), c)
}

func (r *rig) mustAsk(by string, c Change) ChangeReceipt {
	r.t.Helper()
	rc, err := r.ask(by, c)
	if err != nil {
		r.t.Fatalf("%s asking for %+v: %v", by, c, err)
	}
	return rc
}

func (r *rig) approveChange(id string, who ...string) ChangeInfo {
	r.t.Helper()
	var info ChangeInfo
	for _, w := range who {
		var err error
		if info, err = r.d.ApproveChange(portal, id, w, r.otp(w)); err != nil {
			r.t.Fatalf("%s approving %s: %v", w, id, err)
		}
	}
	return info
}

func (r *rig) info(email string) AccountInfo {
	r.t.Helper()
	as, err := r.d.Accounts()
	if err != nil {
		r.t.Fatal(err)
	}
	for _, a := range as {
		if a.Email == email {
			return a
		}
	}
	r.t.Fatalf("no account %s", email)
	return AccountInfo{}
}

func (r *rig) change(id string) ChangeInfo {
	r.t.Helper()
	list, err := r.d.Changes()
	if err != nil {
		r.t.Fatal(err)
	}
	for _, c := range list {
		if c.ID == id {
			return c
		}
	}
	r.t.Fatalf("no change %s", id)
	return ChangeInfo{}
}

func names(cs []Contact) string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Email)
	}
	return strings.Join(out, " ")
}

func TestIPChange(t *testing.T) {
	r := ready(t)
	r.account()
	sess := r.login(DoorConsole, han, hanIP)
	r.mails = nil

	// What is refused before anything is filed.
	_, err := r.d.RequestChange(portal, DoorConsole, han, "000000", Change{Kind: ChangeIP, IP: hanNewIP, Reason: "자리 이동"})
	want(t, err, ErrCode)
	for name, c := range map[string]Change{
		"no address":      {Kind: ChangeIP, IP: "10.20.2", Reason: "자리 이동"},
		"a network":       {Kind: ChangeIP, IP: "10.20.2.0/24", Reason: "자리 이동"},
		"loopback":        {Kind: ChangeIP, IP: "127.0.0.1", Reason: "자리 이동"},
		"no reason":       {Kind: ChangeIP, IP: hanNewIP, Reason: " "},
		"someone else's":  {Kind: ChangeIP, Subject: kim, IP: hanNewIP, Reason: "자리 이동"},
		"an unknown kind": {Kind: "owner", IP: hanNewIP, Reason: "자리 이동"},
	} {
		if _, err := r.ask(han, c); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err = r.ask(han, Change{Kind: ChangeIP, IP: hanIP, Reason: "자리 이동"})
	want(t, err, ErrState) // the address it has
	if list, _ := r.d.Changes(); len(list) != 0 {
		t.Fatalf("refused requests were filed: %+v", list)
	}

	// The request: one approver, and every approver is asked.
	code := r.otp(han)
	rc, err := r.d.RequestChange(portal, DoorConsole, han, code, Change{Kind: ChangeIP, IP: " " + hanNewIP + " ", Reason: "자리 이동"})
	if err != nil {
		t.Fatal(err)
	}
	if rc.ID != "C-0001" || rc.Need != 1 || names(rc.Approvers) != jung+" "+kim+" "+park {
		t.Fatalf("receipt: %+v", rc)
	}
	if m := r.mail(MailChangeReceipt, han); m.Request != rc.ID || len(m.Approvers) != 3 || m.Change != ChangeIP {
		t.Fatalf("receipt mail: %+v", m)
	}
	for _, ap := range []string{jung, park, kim} {
		if m := r.mail(MailChangeRequest, ap); m.Reason != "자리 이동" || m.By[0] != han {
			t.Fatalf("request mail: %+v", m)
		}
	}
	r.noMail(MailChangeNotice, han) // han asked: nobody has to tell han
	// The OTP that filed it is used up, and one request of a kind waits
	// at a time.
	_, err = r.d.RequestChange(portal, DoorConsole, han, code, Change{Kind: ChangeIP, IP: "10.20.2.45", Reason: "자리 이동"})
	want(t, err, ErrCode)
	_, err = r.ask(han, Change{Kind: ChangeIP, IP: "10.20.2.45", Reason: "자리 이동"})
	want(t, err, ErrState)

	// Nothing has changed yet.
	c := r.change(rc.ID)
	if c.State != ReqPending || c.OldIP != hanIP || c.IP != hanNewIP || len(c.Warnings) != 0 || c.SubjectName != "한○○" {
		t.Fatalf("the waiting change: %+v", c)
	}
	if r.info(han).IP != hanIP || !r.allowed(hanIP) || r.allowed(hanNewIP) {
		t.Fatal("the IP changed before anyone approved")
	}

	// Who may not approve: han, who asked and whom it is about; someone
	// without the right is refused before that.
	_, err = r.d.ApproveChange(portal, rc.ID, han, r.otp(han))
	want(t, err, ErrDenied)
	_, err = r.d.ApproveChange(portal, rc.ID, jung, "000000")
	want(t, err, ErrCode)
	_, err = r.d.ApproveChange(portal, "C-9999", jung, r.otp(jung))
	want(t, err, ErrNotFound)
	_, err = r.d.ApproveChange(portal, "R-0001", jung, r.otp(jung))
	want(t, err, ErrNotFound)

	info := r.approveChange(rc.ID, jung)
	if info.State != ReqApproved || len(info.Approvals) != 1 {
		t.Fatalf("after the approval: %+v", info)
	}
	if r.info(han).IP != hanNewIP || r.allowed(hanIP) || !r.allowed(hanNewIP) {
		t.Fatal("the approved IP is not the account's")
	}
	if m := r.mail(MailChangeResult, han); m.Result != ReqApproved || m.By[0] != jung {
		t.Fatalf("result mail: %+v", m)
	}
	// The session of the old PC is over, the old PC cannot log in, the
	// new one can.
	if _, err := r.d.Session(portal, DoorConsole, sess.Session, hanIP); !errors.Is(err, ErrNoSession) {
		t.Fatalf("the session of the old address: %v", err)
	}
	r.mails = nil
	tk, _ := r.d.LoginStart(portal, DoorConsole, han, goodPassword, hanIP)
	r.noMail(MailLoginCode, han)
	_, err = r.d.LoginFinish(portal, DoorConsole, tk, r.otp(han), "123456", "", hanIP)
	want(t, err, ErrCode)
	r.login(DoorConsole, han, hanNewIP)
	// Decided once.
	_, err = r.d.ApproveChange(portal, rc.ID, kim, r.otp(kim))
	want(t, err, ErrState)
	_, err = r.d.RejectChange(portal, rc.ID, kim, r.otp(kim), "늦었음")
	want(t, err, ErrState)
	r.audited(`"action":"account.change.request"`, `"action":"account.change.approve"`, `"ip":"`+hanIP+` -\u003e `+hanNewIP+`"`, `"sessions_ended":"1"`)
}

func TestIPChangeWarnings(t *testing.T) {
	r := ready(t)
	r.account()
	// The address of another account, and one outside the management
	// networks: filed, with a warning for whoever decides.
	rc := r.mustAsk(han, Change{Kind: ChangeIP, IP: "10.20.1.15", Reason: "자리 공유"})
	if w := r.change(rc.ID).Warnings; len(w) != 1 || w[0] != WarnIPShared {
		t.Fatalf("warnings: %v", w)
	}
	if _, err := r.d.RejectChange(portal, rc.ID, jung, r.otp(jung), "  "); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a rejection without a reason: %v", err)
	}
	r.mails = nil
	info, err := r.d.RejectChange(portal, rc.ID, jung, r.otp(jung), "PC는 한 사람이 씁니다")
	if err != nil || info.State != ReqRejected || info.RejectedBy != jung {
		t.Fatalf("reject: %+v %v", info, err)
	}
	if m := r.mail(MailChangeResult, han); m.Result != ReqRejected || m.Reason != "PC는 한 사람이 씁니다" || m.By[0] != jung {
		t.Fatalf("rejection mail: %+v", m)
	}
	if r.info(han).IP != hanIP {
		t.Fatal("a rejected change was made")
	}
	rc = r.mustAsk(han, Change{Kind: ChangeIP, IP: "192.168.9.9", Reason: "재택"})
	if w := r.change(rc.ID).Warnings; len(w) != 1 || w[0] != WarnIPOutside {
		t.Fatalf("warnings: %v", w)
	}
}

func TestRoleChange(t *testing.T) {
	r := ready(t)
	r.account()
	r.mails = nil
	to := Change{Kind: ChangeRoles, Subject: han, Roles: []string{RoleUser, RoleOperator}, Reason: "야간 점검 교대"}

	// Only a security administrator asks, with their own OTP.
	_, err := r.ask(han, to)
	want(t, err, ErrDenied)
	_, err = r.ask(jung, to)
	want(t, err, ErrDenied)
	_, err = r.d.RequestChange(portal, DoorConsole, park, "000000", to)
	want(t, err, ErrCode)
	// What the roles may not become.
	for name, c := range map[string]Change{
		"an auditor with another role":           {Kind: ChangeRoles, Subject: han, Roles: []string{RoleAuditor, RoleOperator}, Reason: "x"},
		"a key administrator who is an operator": {Kind: ChangeRoles, Subject: han, Roles: []string{RoleKeyAdmin, RoleOperator}, Reason: "x"},
		"no role":                                {Kind: ChangeRoles, Subject: han, Reason: "x"},
		"not a role":                             {Kind: ChangeRoles, Subject: han, Roles: []string{"root"}, Reason: "x"},
		"no account":                             {Kind: ChangeRoles, Roles: []string{RoleUser}, Reason: "x"},
		"not an address":                         {Kind: ChangeRoles, Subject: "han", Roles: []string{RoleUser}, Reason: "x"},
	} {
		if _, err := r.ask(park, c); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err = r.ask(park, Change{Kind: ChangeRoles, Subject: "nobody@corp.example", Roles: []string{RoleUser}, Reason: "x"})
	want(t, err, ErrNotFound)
	_, err = r.ask(park, Change{Kind: ChangeRoles, Subject: han, Roles: []string{RoleOperator}, Reason: "x"})
	want(t, err, ErrState) // the roles it has
	// The only auditor stays one.
	_, err = r.ask(park, Change{Kind: ChangeRoles, Subject: jung, Roles: []string{RoleSecurity}, Reason: "x"})
	if Reason(err) != "last.auditor" {
		t.Fatalf("the only auditor becoming something else: %v (%q)", err, Reason(err))
	}
	// So does the only security administrator: nobody else could ask for
	// the role to be given again.
	_, err = r.ask(park, Change{Kind: ChangeRoles, Subject: park, Roles: []string{RoleKeyAdmin}, Reason: "x"})
	if Reason(err) != "last.security" {
		t.Fatalf("the only security administrator becoming something else: %v (%q)", err, Reason(err))
	}
	// Changing an approver's roles takes two approvers besides the one
	// who asks and the one it is about. With three there is one.
	_, err = r.ask(park, Change{Kind: ChangeRoles, Subject: kim, Roles: []string{RoleUser}, Reason: "x"})
	if !errors.Is(err, ErrInvalid) || Reason(err) != "approvers" {
		t.Fatalf("too few approvers: %v (%q)", err, Reason(err))
	}

	rc := r.mustAsk(park, to)
	if rc.Need != 2 || names(rc.Approvers) != jung+" "+kim {
		t.Fatalf("receipt: %+v", rc)
	}
	r.mail(MailChangeReceipt, park)
	r.mail(MailChangeRequest, jung)
	r.mail(MailChangeRequest, kim)
	r.noMail(MailChangeRequest, park)
	// han is told that someone asked, before anyone decides.
	if m := r.mail(MailChangeNotice, han); m.By[0] != park || m.Role != RoleOperator+","+RoleUser {
		t.Fatalf("notice: %+v", m)
	}

	// park asked: park does not approve. One approver counts once.
	_, err = r.d.ApproveChange(portal, rc.ID, park, r.otp(park))
	want(t, err, ErrDenied)
	if info := r.approveChange(rc.ID, jung); info.State != ReqPending || len(info.Approvals) != 1 {
		t.Fatalf("after one approval: %+v", info)
	}
	_, err = r.d.ApproveChange(portal, rc.ID, jung, r.otp(jung))
	want(t, err, ErrDenied)
	if got := r.info(han).Roles; len(got) != 1 {
		t.Fatalf("the roles changed after one approval: %v", got)
	}
	if info := r.approveChange(rc.ID, kim); info.State != ReqApproved {
		t.Fatalf("after two approvals: %+v", info)
	}
	if got := r.info(han).Roles; !sameSet(got, []string{RoleUser, RoleOperator}) {
		t.Fatalf("roles: %v", got)
	}
	for _, to := range []string{park, han} {
		if m := r.mail(MailChangeResult, to); m.Result != ReqApproved || len(m.By) != 2 {
			t.Fatalf("result mail to %s: %+v", to, m)
		}
	}
	r.audited(`"roles":"operator -\u003e operator+user"`)
}

func TestNobodyDecidesOnTheirOwnAccount(t *testing.T) {
	r := ready(t)
	r.account()
	// han gets the approval right: four approvers.
	_, err := r.ask(han, Change{Kind: ChangeApprover, Subject: han, Grant: true, Reason: "결재자 부재 대비"})
	want(t, err, ErrDenied)
	rc := r.mustAsk(park, Change{Kind: ChangeApprover, Subject: han, Grant: true, Reason: "결재자 부재 대비"})
	if names(rc.Approvers) != jung+" "+kim {
		t.Fatalf("who decides: %s", names(rc.Approvers))
	}
	r.approveChange(rc.ID, jung, kim)
	if !r.info(han).Approver {
		t.Fatal("han did not get the approval right")
	}
	_, err = r.ask(park, Change{Kind: ChangeApprover, Subject: han, Grant: true, Reason: "x"})
	want(t, err, ErrState) // has it

	// Now kim's roles can be changed: jung and han decide. kim, whom it
	// is about, holds the right and still does not.
	rc = r.mustAsk(park, Change{Kind: ChangeRoles, Subject: kim, Roles: []string{RoleUser}, Reason: "운영 업무 이관"})
	if names(rc.Approvers) != han+" "+jung {
		t.Fatalf("who decides: %s", names(rc.Approvers))
	}
	_, err = r.d.ApproveChange(portal, rc.ID, kim, r.otp(kim))
	want(t, err, ErrDenied)
	_, err = r.d.RejectChange(portal, rc.ID, kim, r.otp(kim), "싫음")
	want(t, err, ErrDenied)
	r.approveChange(rc.ID, han, jung)
	if got := r.info(kim).Roles; !sameSet(got, []string{RoleUser}) {
		t.Fatalf("kim's roles: %v", got)
	}

	// Taking the right away leaves at least three who hold it.
	rc = r.mustAsk(park, Change{Kind: ChangeApprover, Subject: kim, Grant: false, Reason: "운영 업무 이관"})
	r.approveChange(rc.ID, han, jung)
	if r.info(kim).Approver {
		t.Fatal("kim kept the approval right")
	}
	_, err = r.ask(park, Change{Kind: ChangeApprover, Subject: han, Grant: false, Reason: "x"})
	if Reason(err) != "last.approver" {
		t.Fatalf("fewer than three approvers: %v (%q)", err, Reason(err))
	}
}

func TestMFAReset(t *testing.T) {
	r := ready(t)
	r.account()
	sess := r.login(DoorPortal, han, "203.0.113.9")
	r.mails = nil
	_, err := r.ask(han, Change{Kind: ChangeMFAReset, Subject: han, Reason: "휴대폰 분실"})
	want(t, err, ErrDenied)
	rc := r.mustAsk(park, Change{Kind: ChangeMFAReset, Subject: han, Reason: "휴대폰 분실"})
	// han hears of it at once: a reset nobody asked for is how an
	// account is taken over.
	if m := r.mail(MailChangeNotice, han); m.Change != ChangeMFAReset || m.Code != "" {
		t.Fatalf("notice: %+v", m)
	}
	r.approveChange(rc.ID, jung)
	if r.state(han) != StateActive {
		t.Fatal("one approval reset the MFA")
	}
	r.approveChange(rc.ID, kim)

	// The account waits for activation: no login, no session, no IP let in.
	a := r.info(han)
	if a.State != StateActivating || a.MFA || a.Recovery != 0 || r.allowed(hanIP) {
		t.Fatalf("after the reset: %+v", a)
	}
	if _, err := r.d.Session(portal, DoorPortal, sess.Session, "203.0.113.9"); !errors.Is(err, ErrNoSession) {
		t.Fatalf("the session after the reset: %v", err)
	}
	tk, _ := r.d.LoginStart(portal, DoorPortal, han, goodPassword, hanIP)
	r.noMail(MailLoginCode, han)
	_, err = r.d.LoginFinish(portal, DoorPortal, tk, r.otp(han), "123456", "", hanIP)
	want(t, err, ErrCode)
	// Whoever asked is told the result; han gets the code, and no second
	// mail that would say the same without it.
	r.mail(MailChangeResult, park)
	r.noMail(MailChangeResult, han)
	m := r.mail(MailMFAReset, han)
	if m.Code == "" || m.Request != rc.ID || len(m.By) != 2 {
		t.Fatalf("reset mail: %+v", m)
	}
	if s := fmt.Sprintf("%v %+v %#v", m, m, m); strings.Contains(s, m.Code) {
		t.Fatalf("a printed mail shows its code: %s", s)
	}

	// Thirty days of waiting do not remove an account that was in use.
	r.tick(ActivationWindow + time.Hour)
	if _, err := r.d.Sweep(portal); err != nil {
		t.Fatal(err)
	}
	if r.state(han) != StateActivating {
		t.Fatalf("a reset account was removed: %q", r.state(han))
	}
	// The code ran out long ago; a security administrator sends a new one.
	if _, err := r.d.ActivationStart(portal, m.Code); !errors.Is(err, ErrCode) {
		t.Fatalf("an old code: %v", err)
	}
	if err := r.d.ResendActivation(portal, park, han); err != nil {
		t.Fatal(err)
	}
	oldSeed := string(r.seeds[han])
	code := r.mail(MailActivationCode, han).Code
	r.mails = nil
	r.activate(han, code)
	if string(r.seeds[han]) == oldSeed {
		t.Fatal("the OTP seed is the one from before the reset")
	}
	// Those who approved the reset are told that it is finished.
	for _, to := range []string{han, jung, kim} {
		r.mail(MailActivated, to)
	}
	r.noMail(MailActivated, park)
	r.login(DoorConsole, han, hanIP)
	r.audited(`"action":"account.change.approve"`, `"note":"after an MFA reset"`)
}

// Days can lie between a request and its last approval. What was true
// then is asked again now.
func TestAChangeIsCheckedAgainWhenItIsMade(t *testing.T) {
	r := ready(t)
	r.account()
	// A locked account's MFA is not reset: the reset would undo the lock.
	rc := r.mustAsk(park, Change{Kind: ChangeMFAReset, Subject: han, Reason: "휴대폰 분실"})
	r.approveChange(rc.ID, jung)
	if err := r.d.Lock(portal, park, han, "퇴사"); err != nil {
		t.Fatal(err)
	}
	r.mails = nil
	_, err := r.d.ApproveChange(portal, rc.ID, kim, r.otp(kim))
	want(t, err, ErrState)
	if r.state(han) != StateLocked || !r.info(han).MFA {
		t.Fatalf("a locked account was reset: %+v", r.info(han))
	}
	if len(r.mails) != 0 {
		t.Fatalf("mails of a change that was not made: %v", r.mails)
	}
	if c := r.change(rc.ID); c.State != ReqPending || len(c.Approvals) != 1 {
		t.Fatalf("the refused approval was kept: %+v", c)
	}
	_, err = r.ask(park, Change{Kind: ChangeRoles, Subject: han, Roles: []string{RoleUser}, Reason: "x"})
	if err != nil {
		t.Fatalf("the roles of a locked account can be cut: %v", err)
	}
	// A locked account asks for nothing.
	_, err = r.ask(han, Change{Kind: ChangeIP, IP: hanNewIP, Reason: "x"})
	want(t, err, ErrDenied)
}

func TestChangesExpire(t *testing.T) {
	r := ready(t)
	r.account()
	rc := r.mustAsk(han, Change{Kind: ChangeIP, IP: hanNewIP, Reason: "자리 이동"})
	r.mails = nil
	r.tick(RequestTTL)
	// Out of time even before the sweep comes by.
	_, err := r.d.ApproveChange(portal, rc.ID, jung, r.otp(jung))
	want(t, err, ErrState)
	if _, err := r.d.Sweep(portal); err != nil {
		t.Fatal(err)
	}
	if c := r.change(rc.ID); c.State != ReqExpired || c.Closed.IsZero() {
		t.Fatalf("after seven days: %+v", c)
	}
	if m := r.mail(MailChangeResult, han); m.Result != ReqExpired {
		t.Fatalf("expiry mail: %+v", m)
	}
	if n, err := r.d.Sweep(portal); err != nil || n != 0 {
		t.Fatalf("a second sweep: %d %v", n, err)
	}
	// And asked for again.
	r.mustAsk(han, Change{Kind: ChangeIP, IP: hanNewIP, Reason: "자리 이동"})
}

func (r *rig) delivery(list []Delivery, kind, to string) Delivery {
	r.t.Helper()
	for _, dl := range list {
		if dl.Kind == kind && dl.To == to {
			return dl
		}
	}
	r.t.Fatalf("no %s mail to %s among %+v", kind, to, list)
	return Delivery{}
}

func TestMailDelivery(t *testing.T) {
	r := ready(t)
	id := r.received().ID
	reqMails := func() []Delivery {
		list, _, err := r.d.Requests()
		if err != nil {
			t.Fatal(err)
		}
		return list[0].Mails
	}
	// The receipt and three approval requests are on their way. The mail
	// with the signup code belonged to no request yet and is not followed.
	if got := reqMails(); len(got) != 4 || r.delivery(got, MailReceipt, han).State != MailQueued {
		t.Fatalf("mails: %+v", got)
	}
	receipt := r.mail(MailReceipt, han)
	r.d.MailReport(receipt, MailRetrying, 1)
	if dl := r.delivery(reqMails(), MailReceipt, han); dl.State != MailRetrying || dl.Tries != 1 {
		t.Fatalf("after one try: %+v", dl)
	}
	r.d.MailReport(r.mail(MailApprovalRequest, jung), MailSent, 1)
	// Nothing has failed: nothing is sent again.
	r.mails = nil
	if _, err := r.d.ResendMail(portal, park, id); !errors.Is(err, ErrState) {
		t.Fatalf("resend with nothing failed: %v", err)
	}
	r.d.MailReport(receipt, MailFailed, 3)
	if dl := r.delivery(reqMails(), MailReceipt, han); dl.State != MailFailed || !dl.Again {
		t.Fatalf("after three tries: %+v", dl)
	}
	// The operators are told once, about the request and not the address.
	if m := r.mail(MailUndelivered, kim); m.Request != id || m.Failed != MailReceipt {
		t.Fatalf("notice: %+v", m)
	}
	r.noMail(MailUndelivered, jung)
	r.d.MailReport(receipt, MailFailed, 3)
	r.noMail(MailUndelivered, kim)

	// Only a security administrator sends it again, and only it.
	if _, err := r.d.ResendMail(portal, jung, id); !errors.Is(err, ErrDenied) {
		t.Fatalf("resend by an auditor: %v", err)
	}
	if n, err := r.d.ResendMail(portal, park, id); err != nil || n != 1 {
		t.Fatalf("resend: %d %v", n, err)
	}
	if m := r.mail(MailReceipt, han); fmt.Sprint(m.Approvers) != fmt.Sprint(receipt.Approvers) || !m.At.Equal(receipt.At) || m.Role != receipt.Role {
		t.Fatalf("the mail sent again differs:\n%+v\n%+v", m, receipt)
	}
	if len(r.mails) != 0 {
		t.Fatalf("more was sent: %v", r.mails)
	}
	if dl := r.delivery(reqMails(), MailReceipt, han); dl.State != MailQueued || dl.Tries != 0 {
		t.Fatalf("after the resend: %+v", dl)
	}
	r.d.MailReport(receipt, MailSent, 1)

	// Two mails to approvers never left: the key node stopped. The sweep
	// marks them, and tells the operators.
	r.tick(MailLostAfter)
	if n, err := r.d.Sweep(portal); err != nil || n != 2 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	if dl := r.delivery(reqMails(), MailApprovalRequest, park); dl.State != MailFailed {
		t.Fatalf("a lost mail: %+v", dl)
	}
	r.mail(MailUndelivered, kim)
	if n, err := r.d.ResendMail(portal, park, id); err != nil || n != 2 {
		t.Fatalf("resend: %d %v", n, err)
	}

	// The approval carries a code: it is not kept, so it is not sent
	// again. A new code is.
	for _, who := range []string{jung, park} {
		if _, err := r.d.Approve(portal, id, who, r.otp(who)); err != nil {
			t.Fatal(err)
		}
	}
	approved := r.mail(MailApproved, han)
	r.d.MailReport(approved, MailFailed, 3)
	r.mails = nil
	if _, err := r.d.ResendMail(portal, park, id); !errors.Is(err, ErrState) {
		t.Fatalf("resend of a code: %v", err)
	}
	if err := r.d.ResendActivation(portal, park, han); err != nil {
		t.Fatal(err)
	}
	m := r.mail(MailActivationCode, han)
	if m.Code == approved.Code || m.Request != id {
		t.Fatalf("the new code: %+v", m)
	}
	if dl := r.delivery(reqMails(), MailActivationCode, han); dl.State != MailQueued {
		t.Fatalf("the new code's mail: %+v", dl)
	}
	// What is reported about mails nobody follows changes nothing.
	r.d.MailReport(Mail{Kind: MailLoginCode, To: han}, MailFailed, 3)
	r.d.MailReport(Mail{Kind: MailReceipt, To: "nobody@corp.example", Request: id}, MailSent, 1)
	r.d.MailReport(m, "delivered", 1)
	if dl := r.delivery(reqMails(), MailActivationCode, han); dl.State != MailQueued {
		t.Fatalf("after a report that means nothing: %+v", dl)
	}
	r.audited(`"action":"account.mail.resend"`)
}

func TestMailsOfAChangeAreSentAgain(t *testing.T) {
	r := ready(t)
	r.account()
	rc := r.mustAsk(park, Change{Kind: ChangeMFAReset, Subject: han, Reason: "휴대폰 분실"})
	sent := append([]Mail{}, r.mails...)
	r.mails = nil
	n := 0
	for _, m := range sent {
		if m.Request == rc.ID {
			n++
			r.d.MailReport(m, MailFailed, 3)
		}
	}
	if n != 4 { // the receipt, two requests, the notice
		t.Fatalf("%d mails of the change", n)
	}
	r.mails = nil
	if got, err := r.d.ResendMail(portal, park, rc.ID); err != nil || got != n {
		t.Fatalf("resend: %d %v", got, err)
	}
	for _, m := range sent {
		if m.Request != rc.ID {
			continue
		}
		if again := r.mail(m.Kind, m.To); fmt.Sprintf("%+v", again) != fmt.Sprintf("%+v", m) || again.Reason != m.Reason || again.Change != m.Change {
			t.Fatalf("sent again:\n%#v\n%#v", again, m)
		}
	}
	// Once it is decided, only the result is worth sending again.
	r.approveChange(rc.ID, jung, kim)
	for _, m := range append([]Mail{}, r.mails...) {
		if m.Request == rc.ID {
			r.d.MailReport(m, MailFailed, 3)
		}
	}
	for _, m := range sent {
		if m.Request == rc.ID {
			r.d.MailReport(m, MailFailed, 3)
		}
	}
	r.mails = nil
	if got, err := r.d.ResendMail(portal, park, rc.ID); err != nil || got != 1 {
		t.Fatalf("resend after the decision: %d %v: %v", got, err, r.mails)
	}
	if m := r.mail(MailChangeResult, park); m.Result != ReqApproved || len(m.By) != 2 {
		t.Fatalf("result: %+v", m)
	}
}

func TestResendMailRefusals(t *testing.T) {
	r := ready(t)
	r.received()
	for _, id := range []string{"", "R-", "R-9999", "C-0001", "../sys", "R-0001/receipt"} {
		if _, err := r.d.ResendMail(portal, park, id); !errors.Is(err, ErrState) {
			t.Errorf("%q: %v", id, err)
		}
	}
	if _, err := r.d.ResendMail(portal, park, strings.Repeat("R", 40)); !errors.Is(err, ErrInvalid) {
		t.Errorf("a long number: %v", err)
	}
}

// A change is made with its record or not at all.
func TestWithoutTheAuditLogNoChangeIsMade(t *testing.T) {
	r := ready(t)
	r.account()
	rc := r.mustAsk(han, Change{Kind: ChangeIP, IP: hanNewIP, Reason: "자리 이동"})
	r.mails = nil
	code := r.otp(jung)
	r.log.Close()
	if _, err := r.d.ApproveChange(portal, rc.ID, jung, code); err == nil {
		t.Fatal("an approval without the audit log was accepted")
	}
	if r.info(han).IP != hanIP || r.change(rc.ID).State != ReqPending || len(r.mails) != 0 {
		t.Fatal("the change was made without its record")
	}
	if _, err := r.d.RequestChange(portal, DoorConsole, jung, r.otp(jung), Change{Kind: ChangeIP, IP: "10.20.1.99", Reason: "x"}); err == nil {
		t.Fatal("a request without the audit log was accepted")
	}
}

// A mail that carried a code is not sent again; a new code is, and then
// it no longer matters whether the first one arrived.
func TestAFailedCodeIsReplaced(t *testing.T) {
	r := ready(t)
	id := r.received().ID
	for _, who := range []string{jung, park} {
		if _, err := r.d.Approve(portal, id, who, r.otp(who)); err != nil {
			t.Fatal(err)
		}
	}
	mails := func() []Delivery {
		list, _, err := r.d.Requests()
		if err != nil {
			t.Fatal(err)
		}
		return list[0].Mails
	}
	r.d.MailReport(r.mail(MailApproved, han), MailFailed, 3)
	if dl := r.delivery(mails(), MailApproved, han); dl.State != MailFailed || dl.Again {
		t.Fatalf("the approval mail: %+v", dl)
	}
	if err := r.d.ResendActivation(portal, park, han); err != nil {
		t.Fatal(err)
	}
	for _, dl := range mails() {
		if dl.Kind == MailApproved {
			t.Fatalf("the void code is still followed: %+v", dl)
		}
	}
	if dl := r.delivery(mails(), MailActivationCode, han); dl.State != MailQueued {
		t.Fatalf("the new code: %+v", dl)
	}
}

func TestTheLastApproverIsNotLocked(t *testing.T) {
	r := ready(t)
	if err := r.d.Lock(portal, park, kim, "확인 중"); err != nil {
		t.Fatal(err)
	}
	// park could unlock jung again, but one administrator alone, or
	// whoever has taken over that account, is not to shut out all others.
	r.join(yoonApplies(), jung, park)
	if err := r.d.Lock(portal, park, jung, "확인 중"); Reason(err) != "last.approver" {
		t.Fatalf("every approver but the one who locks was locked: %v", err)
	}
	if err := r.d.Lock(portal, park, park, "확인 중"); err != nil {
		t.Fatalf("one's own account, with jung there to unlock it: %v", err)
	}
	if err := r.d.Unlock(portal, jung, r.otp(jung), park); err != nil {
		t.Fatal(err)
	}
}

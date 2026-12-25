package account

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

func (r *rig) rekeyOf(holders ...string) Rekey {
	return Rekey{Holders: holders, Threshold: 2, Reason: "이○○ 부서 이동"}
}

func (r *rig) approvals(who ...string) (out []Approved) {
	r.tick(30 * time.Second)
	for _, w := range who {
		out = append(out, Approved{w, r.otp(w)})
	}
	return out
}

// handOver has every holder look at their share and enter it again.
func (r *rig) handOver(h kms.Handover) (shares [][]byte) {
	r.t.Helper()
	for i := 1; i <= h.Shares; i++ {
		s, err := r.core.Share(atServer, h.ID, i)
		if err != nil {
			r.t.Fatal(err)
		}
		if _, err := r.core.ConfirmShare(atServer, h.ID, i, s); err != nil {
			r.t.Fatal(err)
		}
		shares = append(shares, s)
	}
	return shares
}

func (r *rig) shareOf(email string) int {
	r.t.Helper()
	return r.info(email).Share
}

func TestRekey(t *testing.T) {
	r := ready(t)
	r.account() // han, who may not approve anything and keeps a share
	r.mails = nil
	q := r.rekeyOf("Jung.CISO@corp.example ", han, park, HolderSafe)
	p, err := r.d.PlanRekey(q)
	if err != nil || p.Need != 3 || p.Approvals != 2 || p.NoSpare || len(p.Before) != 0 || strings.Join(p.Holders, "|") != jung+" (정○○)|"+han+" (한○○)|"+park+" (박○○)|safe" {
		t.Fatalf("plan: %+v %v", p, err)
	}
	set := r.core.KeySet()
	h, err := r.d.BeginRekey(atServer, q, r.shares[1:4], r.approvals(jung, park))
	if err != nil {
		t.Fatal(err)
	}
	// Who watches hears of it while it can still be stopped.
	for _, to := range []string{jung, park, kim} {
		if m := r.mail(MailRekey, to); m.Result != RekeyBegun || m.Reason != q.Reason || strings.Join(m.By, " ") != jung+" "+park {
			t.Fatalf("mail to %s: %+v", to, m)
		}
	}
	if len(r.mails) != 0 || r.core.KeySet() != set || r.shareOf(park) != ShareUnknown {
		t.Fatalf("before the end: mails %v", r.mails)
	}
	want(t, r.d.FinishRekey(atServer, h.ID), kms.ErrInvalid)
	shares := r.handOver(h)
	if err := r.d.FinishRekey(atServer, h.ID); err != nil {
		t.Fatal(err)
	}
	if r.core.KeySet() == set {
		t.Fatal("the root key is the same")
	}
	for to, share := range map[string]int{jung: 1, han: 2, park: 3, kim: 0} {
		if m := r.mail(MailRekey, to); m.Result != RekeyDone || m.Share != share || m.Need != 2 {
			t.Fatalf("mail to %s: %+v", to, m)
		}
		if r.shareOf(to) != share {
			t.Fatalf("%s keeps share %d", to, r.shareOf(to))
		}
	}
	if len(r.mails) != 0 {
		t.Fatalf("mails left: %v", r.mails)
	}
	r.audited(`"action":"sys.quorum","target":"sys.rekey","outcome":"ok"`, `"action":"sys.rekey.approve","target":"`+jung+` `+park+`","outcome":"ok"`,
		`"action":"sys.rekey","outcome":"ok","detail":{"approver_1":"`+jung+`"`)
	if e := r.recent(park)[0]; e.What != "sys.rekey.approve" || !e.OK {
		t.Fatalf("what the approver sees of it: %+v", e)
	}
	// The accounts still open with what the root key protects, and the new
	// shares do what the old ones did.
	r.tick(time.Minute)
	r.login(DoorConsole, park, "10.20.1.30")
	r.shares = [][]byte{nil, shares[3], shares[0]}
	e := Emergency{Kind: ChangeIP, Subject: park, IP: "10.20.9.30", Reason: "사무실 이전"}
	if err := r.d.Emergency(atServer, e, shares[2:]); err != nil {
		t.Fatal(err)
	}
	r.mails = nil

	// Whoever is locked and keeps a share: time for new ones.
	if err := r.d.Lock(console, park, han, "퇴사"); err != nil {
		t.Fatal(err)
	}
	if m := r.mail(MailShut, jung); m.Share != 2 {
		t.Fatalf("the mail about the lock: %+v", m)
	}
	r.audited(`"key_share":"2"`)
	_, err = r.d.PlanRekey(r.rekeyOf(jung, han))
	want(t, err, ErrInvalid)
	if p, err := r.d.PlanRekey(r.rekeyOf(jung, park)); err != nil || !p.NoSpare || strings.Join(p.Before, " ") != jung+" "+han+" "+park+" safe" {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestRekeyIsRefused(t *testing.T) {
	r := ready(t)
	r.account()
	r.mails = nil
	set := r.core.KeySet()
	good := r.rekeyOf(jung, park, kim)
	for name, q := range map[string]Rekey{
		"no reason":          {Holders: good.Holders, Threshold: 2},
		"no holders":         {Threshold: 2, Reason: "x"},
		"one is enough":      {Holders: good.Holders, Threshold: 1, Reason: "x"},
		"more than there":    {Holders: good.Holders, Threshold: 4, Reason: "x"},
		"somebody twice":     r.rekeyOf(jung, park, "JUNG.ciso@corp.example"),
		"two in the safe":    r.rekeyOf(jung, HolderSafe, HolderSafe),
		"nobody's address":   r.rekeyOf(jung, "nobody@corp.example"),
		"something else yet": r.rekeyOf(jung, "drawer"),
	} {
		if _, err := r.d.PlanRekey(q); !errors.Is(err, ErrInvalid) {
			t.Errorf("plan, %s: %v", name, err)
		}
		if _, err := r.d.BeginRekey(atServer, q, r.shares[:3], r.approvals(jung, park)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	try := func(name string, shares [][]byte, by []Approved, target error) {
		t.Helper()
		if _, err := r.d.BeginRekey(atServer, good, shares, by); !errors.Is(err, target) {
			t.Errorf("%s: %v, want %v", name, err, target)
		}
	}
	try("one approver", r.shares[:3], r.approvals(jung), ErrInvalid)
	try("one approver twice", r.shares[:3], r.approvals(jung, jung), ErrInvalid)
	try("too few shares", r.shares[:2], r.approvals(jung, park), kms.ErrInvalid)
	try("no approver", r.shares[:3], r.approvals(jung, han), ErrDenied)
	try("nobody", r.shares[:3], append(r.approvals(jung), Approved{"nobody@corp.example", "123456"}), ErrDenied)
	try("a wrong OTP", r.shares[:3], append(r.approvals(jung), Approved{park, "000000"}), ErrCode)
	// An OTP counts once, also here.
	used := r.approvals(jung, park)
	if _, err := r.d.BeginRekey(atServer, good, r.shares[:3], used); err != nil {
		t.Fatal(err)
	}
	try("used OTPs", r.shares[:3], used, ErrCode)
	if r.core.KeySet() != set {
		t.Fatal("the root key was changed")
	}
	want(t, r.d.FinishRekey(atServer, "0"), kms.ErrHandover)
	if n := slices.IndexFunc(r.mails, func(m Mail) bool { return m.Kind == MailRekey && m.Result == RekeyDone }); n >= 0 {
		t.Fatal("a mail says it is done")
	}
	if err := r.core.Seal(kms.System); err != nil {
		t.Fatal(err)
	}
	_, err := r.d.PlanRekey(good)
	want(t, err, kms.ErrSealed)
}

// Between the approvals and the end an hour can pass. Whoever is locked in
// it, or loses the right to approve, takes the change with them.
func TestRekeyStandsOnPeople(t *testing.T) {
	for name, c := range map[string]struct {
		holders []string
		who     string
	}{
		"an approver is locked": {[]string{jung, kim, han}, park},
		"a holder is locked":    {[]string{jung, park, han}, han},
	} {
		t.Run(name, func(t *testing.T) {
			r := ready(t)
			r.account()
			set := r.core.KeySet()
			h, err := r.d.BeginRekey(atServer, r.rekeyOf(c.holders...), r.shares[:3], r.approvals(jung, park))
			if err != nil {
				t.Fatal(err)
			}
			r.handOver(h)
			// By hand: that somebody else has to be left who can do it is
			// another test's business.
			if err := r.store.Update(func(tx *storage.Tx) error {
				a, err := get[account](tx, storage.BucketAccounts, c.who)
				if err != nil {
					return err
				}
				a.State = StateLocked
				return put(tx, storage.BucketAccounts, c.who, a)
			}); err != nil {
				t.Fatal(err)
			}
			r.mails = nil
			want(t, r.d.FinishRekey(atServer, h.ID), ErrState)
			if r.core.KeySet() != set {
				t.Fatal("the root key was changed on the word of somebody who is out")
			}
			if m := r.mail(MailRekey, jung); m.Result != RekeyStopped {
				t.Fatalf("mail: %+v", m)
			}
			r.audited(`"action":"sys.rekey.dropped","outcome":"ok","detail":{"reason":"the account can no longer be used, or lost the approval right: ` + c.who + `"}`)
			want(t, r.d.FinishRekey(atServer, h.ID), kms.ErrHandover)
		})
	}
	t.Run("the right to approve is gone", func(t *testing.T) {
		r := ready(t)
		h, err := r.d.BeginRekey(atServer, r.rekeyOf(jung, kim), r.shares[:3], r.approvals(jung, park))
		if err != nil {
			t.Fatal(err)
		}
		r.handOver(h)
		r.store.Update(func(tx *storage.Tx) error {
			a, err := get[account](tx, storage.BucketAccounts, park)
			if err != nil {
				return err
			}
			a.Approver = false
			return put(tx, storage.BucketAccounts, park, a)
		})
		want(t, r.d.FinishRekey(atServer, h.ID), ErrState)
	})
}

// Whoever reads the mail and knows nothing of it can stop it.
func TestStopRekey(t *testing.T) {
	r := ready(t)
	if was, err := r.d.StopRekey(atServer, "x"); was || err != nil {
		t.Fatalf("stopped nothing: %v %v", was, err)
	}
	begin := func() kms.Handover {
		t.Helper()
		h, err := r.d.BeginRekey(atServer, r.rekeyOf(jung, kim), r.shares[:3], r.approvals(jung, park))
		if err != nil {
			t.Fatal(err)
		}
		r.mails = nil
		return h
	}
	h := begin()
	if _, err := r.d.StopRekey(atServer, " "); !errors.Is(err, ErrInvalid) {
		t.Fatalf("without a reason: %v", err)
	}
	if was, err := r.d.StopRekey(atServer, "모르는 작업"); !was || err != nil {
		t.Fatalf("%v %v", was, err)
	}
	for _, to := range []string{jung, park, kim} {
		if m := r.mail(MailRekey, to); m.Result != RekeyStopped || m.Reason != "모르는 작업" || len(m.By) != 0 {
			t.Fatalf("mail to %s: %+v", to, m)
		}
	}
	want(t, r.d.FinishRekey(atServer, h.ID), kms.ErrHandover)
	want(t, r.d.DropRekey(atServer, h.ID), kms.ErrHandover)
	// Whoever leads it breaks it off: those who heard of it hear of that.
	h = begin()
	if err := r.d.DropRekey(atServer, h.ID); err != nil {
		t.Fatal(err)
	}
	if m := r.mail(MailRekey, park); m.Result != RekeyStopped {
		t.Fatalf("mail: %+v", m)
	}
}

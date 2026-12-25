package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/backup"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// room is a terminal with people around it. Each time something is to be
// typed, the next of them does, having seen the screen so far.
type room struct {
	t    *testing.T
	seen bytes.Buffer
	next []func(r *room) string
	rest []byte
}

func (r *room) Write(b []byte) (int, error) { return r.seen.Write(b) }

func (r *room) Read(b []byte) (int, error) {
	if len(r.rest) == 0 {
		if len(r.next) == 0 {
			return 0, io.EOF // the line is cut
		}
		r.rest = []byte(r.next[0](r) + "\n")
		r.next = r.next[1:]
	}
	n := copy(b, r.rest)
	r.rest = r.rest[n:]
	return n, nil
}

func (r *room) sit() (*lines, screen) {
	f, err := os.Open(os.DevNull) // not a terminal, so it is read as it is
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { f.Close() })
	return &lines{f, bufio.NewReader(r)}, screen{r, false}
}

func types(s string) func(*room) string { return func(*room) string { return s } }

var shareOnScreen = regexp.MustCompile(`(?s)Key share \d+ of \d+\n\n(.*?)\n\nWrite`)

// onScreen is the share that was shown last.
func onScreen(r *room) string {
	r.t.Helper()
	all := shareOnScreen.FindAllStringSubmatch(r.seen.String(), -1)
	if len(all) == 0 {
		r.t.Fatalf("no share on the screen:\n%s", r.seen.String())
	}
	return strings.Join(strings.Fields(all[len(all)-1][1]), " ")
}

// holder is one who looks at their share and enters it again. got is where
// they keep it.
func holder(got *string) []func(*room) string {
	return []func(*room) string{types(""), types(""), func(r *room) string { *got = onScreen(r); return *got }}
}

// hall is a key node with a clock the test moves, and the admin command.
type hall struct {
	t     *testing.T
	dir   string
	clock time.Time
	core  *kms.Core
	d     *account.Directory
	a     *admin
	mails []account.Mail
}

func (h *hall) Send(m account.Mail) { h.mails = append(h.mails, m) }

type direct struct{ http.Handler }

func (d direct) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	d.ServeHTTP(w, r)
	return w.Result(), nil
}

// faulty loses what has to do with one path: the question, or only the
// answer to it. If dead, the key node is not heard from again after that.
type faulty struct {
	direct
	path         string
	served, dead bool
	lost         bool
}

func (f *faulty) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path != f.path && !(f.lost && f.dead) {
		return f.direct.RoundTrip(r)
	}
	f.lost = true
	if r.URL.Path == f.path && f.served {
		f.direct.RoundTrip(r)
	}
	return nil, errors.New("the line is cut")
}

func newHall(t *testing.T) *hall {
	t.Helper()
	h := &hall{t: t, dir: t.TempDir(), clock: time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)}
	now := func() time.Time { return h.clock }
	store, err := storage.Open(filepath.Join(h.dir, "kms.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	log, err := audit.Open(filepath.Join(h.dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	if h.core, err = kms.New(kms.Config{Store: store, Audit: log, Region: "kr", Now: now}); err != nil {
		t.Fatal(err)
	}
	if h.d, err = account.New(account.Config{Store: store, Keys: h.core, Audit: log, Mail: h, Domains: []string{"corp.example"}, Now: now}); err != nil {
		t.Fatal(err)
	}
	s, err := api.New(h.core, nil, api.Hardening{})
	if err != nil {
		t.Fatal(err)
	}
	s.SetAccounts(h.d)
	h.a = &admin{http: &http.Client{Transport: direct{s.LocalHandler()}}}
	return h
}

func (h *hall) audit() string {
	h.t.Helper()
	b, err := os.ReadFile(filepath.Join(h.dir, "audit.log"))
	if err != nil {
		h.t.Fatal(err)
	}
	return string(b)
}

func (h *hall) unseal(shares ...string) {
	h.t.Helper()
	for _, s := range shares {
		if err := h.a.do("POST", "/v1/sys/unseal", map[string]string{"share": s}, nil); err != nil {
			h.t.Fatal(err)
		}
	}
	if h.core.Status().Sealed {
		h.t.Fatal("still sealed")
	}
}

func TestInitHandsOut(t *testing.T) {
	h := newHall(t)
	// The third holder goes home.
	shares := make([]string, 5)
	r := &room{t: t}
	r.next = append(append(append(r.next, holder(&shares[0])...), holder(&shares[1])...), types(""))
	in, out := r.sit()
	if err := initHandOver(h.a, in, out, 5, 3); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("broken off: %v", err)
	}
	if h.core.Status().Initialized || !strings.Contains(h.audit(), `"action":"sys.init.dropped"`) {
		t.Fatal("it is not as if nothing had happened")
	}

	// The second writes it down wrong, looks again, and has it right.
	r = &room{t: t}
	r.next = append(r.next, holder(&shares[0])...)
	r.next = append(r.next, types(""), types(""), types("0"+"0000"), types(""), types(""))
	r.next = append(r.next, func(r *room) string { shares[1] = onScreen(r); return strings.ToUpper(shares[1]) })
	for i := 2; i < 5; i++ {
		r.next = append(r.next, holder(&shares[i])...)
	}
	in, out = r.sit()
	if err := initHandOver(h.a, in, out, 5, 3); err != nil {
		t.Fatalf("%v\n%s", err, r.seen.String())
	}
	if len(r.next) != 0 || !strings.Contains(r.seen.String(), "The key node is initialized") {
		t.Fatalf("%d more would have typed\n%s", len(r.next), r.seen.String())
	}
	h.unseal(shares[1], shares[2], shares[4])
	if err := cmdStatus(h.a, nil); err != nil {
		t.Fatal(err)
	}
	if err := initPrintAll(h.a, io.Discard, 5, 3); err == nil {
		t.Fatal("initialized twice")
	}
	for _, s := range shares {
		raw := strings.Join(strings.Fields(s), "")
		if strings.Contains(h.audit(), raw[2:]) {
			t.Fatal("the audit log holds a share")
		}
	}
}

func TestInitPrintAll(t *testing.T) {
	h := newHall(t)
	var out bytes.Buffer
	if err := initPrintAll(h.a, &out, 5, 3); err != nil {
		t.Fatal(err)
	}
	all := regexp.MustCompile(`(?m)^ *share \d: ([0-9a-f]{66})$`).FindAllStringSubmatch(out.String(), -1)
	if len(all) != 5 || !strings.Contains(out.String(), "can open the key node alone") {
		t.Fatalf("it said:\n%s", out.String())
	}
	h.unseal(all[0][1], all[1][1], all[4][1])
}

func TestRekeyCommand(t *testing.T) {
	h := newHall(t)
	const jung, park, kim = "jung.ciso@corp.example", "park.sec@corp.example", "kim.storage@corp.example"
	var printed bytes.Buffer
	if err := initPrintAll(h.a, &printed, 5, 3); err != nil {
		t.Fatal(err)
	}
	var old []string
	for _, m := range regexp.MustCompile(`: ([0-9a-f]{66})`).FindAllStringSubmatch(printed.String(), -1) {
		old = append(old, m[1])
	}
	h.unseal(old[:3]...)
	admins := []account.Admin{
		{Name: "정○○", Email: jung, Phone: "02-555-0101", IP: "10.20.1.11", Roles: []string{account.RoleAuditor}, Approver: true},
		{Name: "박○○", Email: park, Phone: "02-555-0102", IP: "10.20.1.30", Roles: []string{account.RoleSecurity, account.RoleKeyAdmin}, Approver: true},
		{Name: "김○○", Email: kim, Phone: "02-555-0103", IP: "10.20.1.15", Roles: []string{account.RoleUser, account.RoleOperator}, Approver: true},
	}
	node := kms.Actor{Name: "portal"}
	if err := h.d.Bootstrap(kms.Actor{Name: "local-admin"}, admins); err != nil {
		t.Fatal(err)
	}
	uris := map[string]string{}
	for _, m := range append([]account.Mail{}, h.mails...) {
		if m.Kind != account.MailActivationCode {
			continue
		}
		act, err := h.d.ActivationStart(node, m.Code)
		if err != nil {
			t.Fatal(err)
		}
		uris[m.To] = act.URI
		if _, err := h.d.ActivationFinish(node, m.Code, "Correct-horse-42!", otpNow(t, act.URI, h.clock)); err != nil {
			t.Fatal(err)
		}
	}
	otp := func(who string) func(*room) string {
		return func(*room) string { return otpNow(t, uris[who], h.clock) }
	}
	next := func() { h.clock = h.clock.Add(time.Minute); h.mails = nil }

	const reason = "이○○ 부서 이동"
	who := []string{jung, park, kim, account.HolderSafe}
	run := func(threshold int, holders []string, people ...func(*room) string) (string, error) {
		t.Helper()
		next()
		r := &room{t: t, next: people}
		in, out := r.sit()
		err := rekey(h.a, in, out, holders, threshold)
		if err == nil && len(r.next) != 0 {
			t.Fatalf("%d more would have typed\n%s", len(r.next), r.seen.String())
		}
		return r.seen.String(), err
	}
	set := h.core.KeySet()
	for name, c := range map[string]struct {
		holders []string
		people  []func(*room) string
	}{
		"no reason":              {who, []func(*room) string{types("")}},
		"a holder nobody knows":  {[]string{jung, park, "lee@corp.example"}, []func(*room) string{types(reason)}},
		"two shares":             {who, []func(*room) string{types(reason), types(old[0]), types(old[1]), types("")}},
		"one share twice":        {who, []func(*room) string{types(reason), types(old[0]), types(old[1]), types(old[1]), types(jung), otp(jung), types(park), otp(park)}},
		"one approver":           {who, []func(*room) string{types(reason), types(old[0]), types(old[1]), types(old[2]), types(jung), otp(jung), types("")}},
		"one approver, twice":    {who, []func(*room) string{types(reason), types(old[0]), types(old[1]), types(old[2]), types(jung), otp(jung), types(jung), otp(jung)}},
		"a wrong OTP":            {who, []func(*room) string{types(reason), types(old[0]), types(old[1]), types(old[2]), types(jung), otp(jung), types(park), types("000000")}},
		"nobody takes the share": {who, []func(*room) string{types(reason), types(old[0]), types(old[1]), types(old[2]), types(jung), otp(jung), types(park), otp(park)}},
	} {
		if said, err := run(3, c.holders, c.people...); err == nil || errors.Is(err, errGone) || h.core.KeySet() != set {
			t.Errorf("%s: %v\n%s", name, err, said)
		}
	}

	shares := make([]string, 4)
	people := []func(*room) string{types(reason), types(old[4]), types(old[1]), types(old[2]), types(" Jung.CISO@corp.example"), otp(jung), types(park), otp(park)}
	for i := range shares {
		people = append(people, holder(&shares[i])...)
	}
	said, err := run(2, who, people...)
	if err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
	for _, want := range []string{"any 2 of 4 new key shares", "1. " + jung + " (정○○)", "4. safe", "Share 2 of 4 is for " + park, "for the envelope in the safe", "then destroy them"} {
		if !strings.Contains(said, want) {
			t.Errorf("it did not say %q:\n%s", want, said)
		}
	}
	if h.core.KeySet() == set {
		t.Fatal("the root key is the same")
	}
	done := 0
	for _, m := range h.mails {
		if m.Kind == account.MailRekey && m.Result == account.RekeyDone && m.Reason == reason {
			done++
		}
	}
	if done != 3 {
		t.Fatalf("%d were told, want 3: %v", done, h.mails)
	}
	if err := cmdStatus(h.a, nil); err != nil {
		t.Fatal(err)
	}
	if err := h.core.Seal(node); err != nil {
		t.Fatal(err)
	}
	if err := h.a.do("POST", "/v1/sys/unseal", map[string]string{"share": old[0]}, nil); err == nil || !strings.Contains(err.Error(), "before the root key was changed") {
		t.Fatalf("an old share: %v", err)
	}
	h.unseal(shares[3], shares[0])
	for _, s := range append(append([]string{}, shares...), old...) {
		raw, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(h.audit(), hex.EncodeToString(raw[1:])) {
			t.Fatal("the audit log holds a share")
		}
	}
}

func TestGrouped(t *testing.T) {
	s := strings.Repeat("0123456789abcdef", 5)[:66]
	g := grouped(s)
	if strings.Join(strings.Fields(g), "") != s || strings.Count(g, "\n") != 2 {
		t.Fatalf("%q", g)
	}
}

// The answer to the last step is lost. People are about to throw away one
// of two sets of shares: what they are told has to be right, or that it is
// not known.
func TestTheLastAnswerIsLost(t *testing.T) {
	defer func(a, b time.Duration) { askFor, askEvery = a, b }(askFor, askEvery)
	askFor, askEvery = 50*time.Millisecond, time.Millisecond
	for name, c := range map[string]struct {
		served, dead bool
		want, screen string
	}{
		"it was done":            {true, false, "", "It is done: the new key shares count."},
		"it never arrived":       {false, false, "was not initialized", ""},
		"nobody answers, done":   {true, true, "NOT KNOWN", ""},
		"nobody answers, undone": {false, true, "NOT KNOWN", ""},
	} {
		t.Run("init, "+name, func(t *testing.T) {
			h := newHall(t)
			whole := h.a.http.Transport.(direct)
			h.a.http.Transport = &faulty{direct: whole, path: "/v1/sys/init/finish", served: c.served, dead: c.dead}
			r := &room{t: t}
			shares := make([]string, 3)
			for i := range shares {
				r.next = append(r.next, holder(&shares[i])...)
			}
			in, out := r.sit()
			err := initHandOver(h.a, in, out, 3, 2)
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) || !strings.Contains(r.seen.String(), c.screen) {
				t.Fatalf("%v\n%s", err, r.seen.String())
			}
			if h.core.Status().Initialized != c.served {
				t.Fatalf("initialized: %v", !c.served)
			}
		})
	}

	// The same for another root key: "since when" is what tells the two apart.
	h := newHall(t)
	var printed bytes.Buffer
	if err := initPrintAll(h.a, &printed, 3, 2); err != nil {
		t.Fatal(err)
	}
	first := regexp.MustCompile(`: ([0-9a-f]{66})`).FindAllStringSubmatch(printed.String(), -1)
	h.unseal(first[0][1], first[1][1])
	whole := h.a.http.Transport.(direct)
	var before kms.RootKey
	if err := h.a.do("GET", "/v1/sys/root-key", nil, &before); err != nil {
		t.Fatal(err)
	}
	local := kms.Actor{Name: "local-admin"}
	begin := func() kms.Handover {
		t.Helper()
		h.clock = h.clock.Add(time.Minute)
		o, err := h.core.BeginRekey(local, kms.Rekey{Holders: []string{"a@corp.example", "b@corp.example"}, Threshold: 2, Reason: "x"})
		if err != nil {
			t.Fatal(err)
		}
		for i := 1; i <= 2; i++ {
			s, _ := h.core.Share(local, o.ID, i)
			if _, err := h.core.ConfirmShare(local, o.ID, i, s); err != nil {
				t.Fatal(err)
			}
		}
		return o
	}
	var screen bytes.Buffer
	o := begin()
	h.a.http.Transport = &faulty{direct: whole, path: "/v1/sys/rekey/finish"}
	if err := h.a.finish(&screen, "/v1/sys/rekey/finish", o.ID, before.Since); err == nil || !strings.Contains(err.Error(), "the key shares of before count, and the new ones are void") {
		t.Fatalf("not done: %v", err)
	}
	if err := h.core.FinishHandover(local, o.ID, kms.HandoverRekey); !errors.Is(err, kms.ErrHandover) {
		t.Fatalf("people were told that it did not happen, and it still can: %v", err)
	}
	o = begin()
	if err := h.core.FinishHandover(local, o.ID, kms.HandoverRekey); err != nil {
		t.Fatal(err)
	}
	if err := h.a.finish(&screen, "/v1/sys/rekey/finish", o.ID, before.Since); err != nil || !strings.Contains(screen.String(), "It is done") {
		t.Fatalf("done: %v\n%s", err, screen.String())
	}
	h.a.http.Transport = &faulty{direct: whole, path: "/v1/sys/rekey/finish", dead: true}
	if err := h.a.finish(&screen, "/v1/sys/rekey/finish", o.ID, before.Since); err == nil || !strings.Contains(err.Error(), "NOT KNOWN") || !strings.Contains(err.Error(), when(before.Since)) {
		t.Fatalf("nobody answers: %v", err)
	}
	// A plain no is a no.
	h.a.http.Transport = whole
	if err := h.a.finish(&screen, "/v1/sys/init/finish", begin().ID, before.Since); err == nil || !strings.Contains(err.Error(), "not what these key shares are handed over for") {
		t.Fatalf("the end of another kind: %v", err)
	}
}

func TestRekeyStopCommand(t *testing.T) {
	h := newHall(t)
	r := &room{t: t, next: []func(*room) string{types("모르는 작업")}}
	in, out := r.sit()
	if err := rekeyStop(h.a, in, out); err == nil || !strings.Contains(err.Error(), "nothing to break off") {
		t.Fatalf("%v", err)
	}
	if _, err := h.core.BeginInit(kms.Actor{Name: "local-admin"}, 3, 2); err != nil {
		t.Fatal(err)
	}
	r.next = []func(*room) string{types("모르는 작업")}
	if err := rekeyStop(h.a, in, out); err != nil || !strings.Contains(r.seen.String(), "broken off") {
		t.Fatalf("%v\n%s", err, r.seen.String())
	}
	if !strings.Contains(h.audit(), `"action":"sys.init.dropped"`) {
		t.Fatal("not on record")
	}
}

// Ctrl-C ends what this command leads, and nothing else.
func TestDropWhatIsLed(t *testing.T) {
	h := newHall(t)
	h.a.drop() // nothing is led
	o, err := h.core.BeginInit(kms.Actor{Name: "local-admin"}, 3, 2)
	if err != nil {
		t.Fatal(err)
	}
	h.a.drop()
	if _, err := h.core.Share(kms.Actor{Name: "local-admin"}, o.ID, 1); err != nil {
		t.Fatalf("somebody else's was dropped: %v", err)
	}
	h.a.lead(o.ID)
	h.a.drop()
	if _, err := h.core.Share(kms.Actor{Name: "local-admin"}, o.ID, 1); !errors.Is(err, kms.ErrHandover) {
		t.Fatalf("the new shares are still there: %v", err)
	}
}

// A change of the root key that a restore undoes is the first thing that
// has to be said: old shares count again.
func TestRestoreTellsOfARekey(t *testing.T) {
	later := []audit.Entry{{Action: "sys.unseal", Outcome: audit.OutcomeOK}, {Action: "sys.rekey.begin", Outcome: audit.OutcomeOK}}
	var out bytes.Buffer
	report(&out, backup.Restored{Manifest: backup.Manifest{Set: "0a1b2c3d"}, LogKept: true, Later: later}, false)
	if s := out.String(); strings.Contains(s, "CAREFUL") || !strings.Contains(s, "0a1b2c3d") || !strings.Contains(s, "shows no change after it") {
		t.Fatalf("it said:\n%s", s)
	}
	out.Reset()
	later = append(later, audit.Entry{Action: "sys.rekey", Outcome: audit.OutcomeOK, Actor: "local-admin"})
	report(&out, backup.Restored{Manifest: backup.Manifest{Set: "0a1b2c3d"}, LogKept: true, Later: later}, false)
	if s := out.String(); !strings.Contains(s, "CAREFUL: the root key was changed after this backup") || !strings.Contains(s, "These 1\nchanges") {
		t.Fatalf("it said:\n%s", s)
	}
}

package account

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// slow makes working a password through wait until it is told to go on. It
// returns a channel that gets one value for every password begun, and the
// function that lets them finish.
func (r *rig) slow() (begun chan struct{}, finish func()) {
	begun = make(chan struct{}, 1000)
	hold := make(chan struct{})
	quick := r.d.kdf
	r.d.kdf = func(pw, salt []byte) []byte {
		begun <- struct{}{}
		<-hold
		return quick(pw, salt)
	}
	return begun, sync.OnceFunc(func() { close(hold) })
}

// denied counts the logins refused for a reason, by the audit log.
func (r *rig) denied(reason string) int {
	r.t.Helper()
	return strings.Count(r.auditText(), `"reason":"`+reason+`"`)
}

// A password is slow to work through on purpose, and anybody on the
// network can send one. The rest of the key node must not wait for it.
func TestALoginDoesNotHoldUpTheOthers(t *testing.T) {
	r := ready(t)
	r.account()
	begun, finish := r.slow()
	defer finish()
	login := make(chan error, 1)
	go func() {
		_, err := r.d.LoginStart(portal, DoorPortal, han, goodPassword, stranger)
		login <- err
	}()
	<-begun
	other := make(chan error, 1)
	go func() {
		_, err := r.d.FirewallSync(portal, "", "")
		other <- err
	}()
	select {
	case err := <-other:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a firewall waited for somebody's password")
	}
	finish()
	if err := <-login; err != nil {
		t.Fatal(err)
	}
}

// Guesses sent all at once get no further than guesses sent one by one.
func TestGuessesAtOnce(t *testing.T) {
	r := ready(t)
	r.account()
	r.mails = nil
	begun, finish := r.slow()
	defer finish()
	var all sync.WaitGroup
	turned := make(chan error, 200)
	try := func(password string) {
		all.Add(1)
		go func() {
			defer all.Done()
			_, err := r.d.LoginStart(portal, DoorPortal, han, password, stranger)
			turned <- err
		}()
	}
	for range 99 {
		try("Wrong-password-1!")
	}
	for range loginsAtOnce {
		<-begun
	}
	finish()
	all.Wait()
	close(turned)
	in := 0
	for err := range turned {
		switch {
		case err == nil:
			in++
		case !errors.Is(err, ErrTooMany):
			t.Fatal(err)
		}
	}
	if in > SourceLogins {
		t.Errorf("%d guesses of one address were taken in, %d are allowed", in, SourceLogins)
	}
	if n := r.denied("wrong password"); n != LoginFailures {
		t.Errorf("%d guesses were judged, %d are allowed", n, LoginFailures)
	}
	if len(r.d.begun) != 0 {
		t.Errorf("logins are still counted as going on: %v", r.d.begun)
	}
	if s := r.shut(han); len(s) != 1 || s[0].From != stranger {
		t.Errorf("what is shut: %+v", s)
	}
}

// Of guesses sent at once, the right one is worth nothing once the wrong
// ones have shut the address, though it was begun before that.
func TestARightGuessAmongMany(t *testing.T) {
	r := ready(t)
	r.account()
	r.mails = nil
	quick := r.d.kdf
	begun, finish := r.slow()
	defer finish()
	right := make(chan error, 1)
	go func() {
		_, err := r.d.LoginStart(portal, DoorPortal, han, goodPassword, stranger)
		right <- err
	}()
	<-begun
	// The wrong ones overtake it: they are judged while it is held.
	held := r.d.kdf
	r.d.kdf = quick
	r.guess(han, stranger, LoginFailures)
	r.d.kdf = held
	finish()
	if err := <-right; err != nil {
		t.Fatal(err)
	}
	r.noMail(MailLoginCode, han)
	if r.denied("the address is shut after wrong passwords") != 1 {
		t.Error("the record does not say why")
	}
}

// A password that was right when it was sent and has been changed since
// opens nothing, and does not count as a wrong one either.
func TestAPasswordChangedDuringALogin(t *testing.T) {
	r := ready(t)
	r.account()
	tk := r.login(DoorPortal, han, "10.20.30.41").Session
	otp := r.otp(han)
	r.mails = nil
	quick := r.d.kdf
	begun, finish := r.slow()
	defer finish()
	old := make(chan error, 1)
	go func() {
		_, err := r.d.LoginStart(portal, DoorPortal, han, goodPassword, stranger)
		old <- err
	}()
	<-begun
	held := r.d.kdf
	r.d.kdf = quick
	if err := r.d.ChangePassword(portal, DoorPortal, tk, "10.20.30.41", goodPassword, "Another-password-22!", otp); err != nil {
		t.Fatal(err)
	}
	r.d.kdf = held
	finish()
	if err := <-old; err != nil {
		t.Fatal(err)
	}
	r.noMail(MailLoginCode, han)
	if r.denied("the password was changed meanwhile") != 1 || r.denied("wrong password") != 0 {
		t.Error("the record does not say what happened")
	}
}

// A crowd at the portal does not keep anybody from the console.
func TestTheDoorsDoNotWaitForEachOther(t *testing.T) {
	r := ready(t)
	r.account()
	for range loginsAtOnce {
		if !r.d.hashing[DoorPortal].enter() {
			t.Fatal("the gate is narrower than it says")
		}
	}
	if _, err := r.d.LoginStart(portal, DoorConsole, park, goodPassword, "10.20.1.30"); err != nil {
		t.Fatal(err)
	}
	r.mail(MailLoginCode, park)
	if _, err := r.d.LoginStart(portal, DoorPortal, han, goodPassword, stranger); !errors.Is(err, ErrTooMany) {
		t.Fatalf("a login past the limit: %v", err)
	}
	if r.denied("too many logins at once") != 1 {
		t.Error("the refusal is not on record")
	}
	r.d.hashing[DoorPortal].leave()
	if _, err := r.d.LoginStart(portal, DoorPortal, han, goodPassword, stranger); err != nil {
		t.Fatal(err)
	}
}

func TestGateWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := make(gate, 1)
		if !g.enter() {
			t.Fatal("an empty gate turned somebody away")
		}
		start := time.Now()
		if g.enter() || time.Since(start) != loginWait {
			t.Fatalf("turned away after %s", time.Since(start))
		}
		go func() { time.Sleep(loginWait / 2); g.leave() }()
		if !g.enter() {
			t.Fatal("did not wait for its turn")
		}
	})
}

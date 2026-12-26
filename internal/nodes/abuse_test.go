package nodes

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/identity"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// copyOf is somebody with a copy of the node's file.
func (p *peer) copy() *peer {
	p.r.t.Helper()
	raw, err := os.ReadFile(p.path)
	if err != nil {
		p.r.t.Fatal(err)
	}
	path := filepath.Join(p.r.t.TempDir(), "node.pem")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		p.r.t.Fatal(err)
	}
	return p.r.peer(path)
}

// A node that renews without end does not make the key node's record of it
// grow without end, and keeps the certificate it has.
func TestRenewingWithoutEnd(t *testing.T) {
	r := ready(t)
	r.serve()
	p := r.enroll("gate-kr-01")
	p.good()
	got := 0
	round := func() {
		_, csr := csrFor(t)
		n, _ := r.d.find("gate-kr-01")
		is, err := r.d.Renew(admin, Who{Name: n.Name, print: n.Cert.Print}, csr)
		if err != nil {
			want(t, err, ErrTooSoon)
			return
		}
		got++
		c, _ := x509.ParseCertificate(is.Cert)
		if _, err := r.d.Check(admin, c); err != nil {
			t.Fatal(err)
		}
	}
	for range 100 {
		round()
	}
	if got != 1 {
		t.Errorf("%d renewals in no time", got)
	}
	for range 3 * 24 * 60 { // three days, every minute
		r.tick(time.Minute)
		if r.now().Minute()%5 == 0 {
			round()
		}
	}
	if got > 3*2*(renewMost+1) || got < 3*2*(renewMost-1) {
		t.Errorf("%d renewals in three days", got)
	}
	n, err := r.d.find("gate-kr-01")
	if err != nil || len(n.Past) > pastKept || len(n.Fresh) > freshKept {
		t.Errorf("%d and %d are kept: %v", len(n.Past), len(n.Fresh), err)
	}
	if left := n.Cert.Until.Sub(r.now()); left < CertFor-renewSpan {
		t.Errorf("the certificate it has lasts %s more", left)
	}
	// An enrolment starts the count anew.
	r.enroll("gate-kr-01").good()
	n, _ = r.d.find("gate-kr-01")
	if n.often(r.now()) {
		t.Error("a node that was enrolled just now renews too often")
	}
}

// Somebody has the key of the node CA of before. It was replaced for that,
// and a new node is not to fall for it: with the code it would give away
// who it is.
func TestAStolenNodeCAAndANewNode(t *testing.T) {
	r := ready(t)
	r.serve()
	stolen, err := r.d.authority()
	if err != nil {
		t.Fatal(err)
	}
	key := newKey(t)
	forged, err := r.d.issue(admin, stolen, "kms-kr.corp.example", &key.PublicKey, true)
	if err != nil {
		t.Fatal(err)
	}
	early, _, err := r.d.NewCode(admin, "portal-kr-01", "x", "")
	if err != nil {
		t.Fatal(err)
	}
	r.tick(time.Minute)
	r.install(true)
	code, _, err := r.d.NewCode(admin, "gate-kr-01", "x", "")
	if err != nil {
		t.Fatal(err)
	}
	said := make(chan int, 1)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{identity.EnrolProto},
		Certificates: []tls.Certificate{{Certificate: [][]byte{forged.Raw, stolen.Cert, stolen.Anchor}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		n, _ := c.Read(make([]byte, 100))
		said <- n
	}()
	path := filepath.Join(t.TempDir(), "node.pem")
	if _, _, err := (identity.Enrolment{Addresses: []string{ln.Addr().String()}, Code: code.String(), Path: path, Now: r.now}).Do(t.Context()); err == nil || !strings.Contains(err.Error(), "replaced since") {
		t.Fatalf("a new node took the node CA of before: %v", err)
	}
	if n := <-said; n != 0 {
		t.Fatalf("it said %d bytes to it", n)
	}
	// A code of before is void at the key node, too.
	_, csr := csrFor(t)
	_, err = r.d.enroll(kms.Actor{}, early.Secret[:], csr)
	want(t, err, ErrCode)
	if _, _, err := (identity.Enrolment{Addresses: []string{r.addr}, Code: code.String(), Path: path, Now: r.now}).Do(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// With another root CA nobody of before gets in: not a node, and not
// somebody with a copy of what it had.
func TestANewRootShutsEverybodyOut(t *testing.T) {
	r := ready(t)
	r.serve()
	p := r.enroll("gate-kr-01")
	p.good()
	raw, err := tls.LoadX509KeyPair(p.path, p.path)
	if err != nil {
		t.Fatal(err)
	}
	r.tick(time.Minute)
	req, _, err := r.d.Request(admin, true)
	if err != nil {
		t.Fatal(err)
	}
	r.root = newRoot(t, "new root", r.now())
	r.forget()
	if _, err := r.d.Install(admin, r.root.certify(t, req, r.now(), nil), r.root.pem(), true, ""); err != nil {
		t.Fatal(err)
	}
	r.notice(NoticeRoot)
	_, err = r.d.Check(admin, raw.Leaf)
	want(t, err, ErrRefused)
	_, csr := csrFor(t)
	_, err = r.d.Renew(admin, Who{Name: "gate-kr-01", print: printOf(raw.Leaf.Raw)}, csr)
	want(t, err, ErrRefused)
	o, _ := r.d.List()
	if o.Nodes[0].State != StateRevoked || !strings.Contains(o.Nodes[0].Reason, "root CA") {
		t.Errorf("%+v", o.Nodes[0])
	}
	r.audited(`"shut_out":"1"`)
	r.enroll("gate-kr-01").good()
}

// The node was off for longer than its certificate lasts, and somebody with
// a copy of it was not. When it comes back, that shows.
func TestACopyShowsAfterTheCertificateEnded(t *testing.T) {
	r := ready(t)
	r.serve()
	p := r.enroll("gate-kr-01")
	p.good()
	thief := p.copy()
	for range 12 { // four days
		r.tick(RenewAfter + time.Minute)
		thief.step()
		thief.good()
	}
	r.forget()
	p.refused("the node, long after somebody renewed in its name")
	r.notice(NoticeCopied)
	thief.refused("the thief, after the node came")
	r.audited(`"action":"node.copied"`)
}

func TestTheClockOfTheKeyNode(t *testing.T) {
	r := ready(t)
	r.serve()
	p := r.enroll("gate-kr-01")
	p.good()
	r.d.Tick(true)

	// Ahead for a moment, and put right.
	r.tick(48 * time.Hour)
	if _, err := r.d.own(); err != nil {
		t.Fatal(err)
	}
	r.d.Tick(true)
	r.tick(-48 * time.Hour)
	p.good() // with a certificate of the key node that is good now
	r.d.Tick(true)
	r.d.store.View(func(tx *storage.Tx) error {
		if last, err := get[time.Time](tx, keyAlive); err != nil || last.After(r.now()) {
			t.Errorf("it was last there at %v, which is still to come: %v", last, err)
		}
		return nil
	})

	// A certificate that was replaced while the clock was ahead is not good
	// for as long as the clock says that this is still to come.
	old := p.copy()
	r.tick(RenewAfter + time.Hour)
	p.step()
	p.good()
	r.tick(-6 * time.Hour)
	p.good()
	r.forget()
	old.refused("a certificate that was replaced, with the clock put back")
	p.good()
	r.quietly(NoticeCopied)
	r.audited("the key node's clock was put back")
}

// The machine the key node runs on was halted, and it with it. It did not
// notice, and the nodes had nobody to ask.
func TestTheKeyNodeWasHalted(t *testing.T) {
	r := ready(t)
	r.serve()
	p := r.enroll("gate-kr-01")
	p.good()
	up := r.d.Tick(true)
	r.tick(25 * time.Hour)
	if up = r.d.Tick(up); !up {
		t.Fatal("not up")
	}
	p.refused("a certificate that ended, for anything but the next one")
	p.step()
	p.good()
	// Not so when it was there all the time.
	for range 25 * 60 {
		r.tick(time.Minute)
		r.d.Tick(true)
	}
	p.step()
	p.refused("a certificate that ended while the key node was there")
}

// The CA above writes another name into the certificate of the node CA, for
// the same key. The nodes go on.
func TestAnotherNameForTheSameKey(t *testing.T) {
	r := ready(t)
	r.serve()
	p := r.enroll("gate-kr-01")
	p.good()
	r.tick(time.Hour)
	req, _, err := r.d.Request(admin, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.d.Install(admin, r.root.certify(t, req, r.now(), func(c *x509.Certificate) { c.Subject.CommonName = "Corp Node CA 1" }), r.root.pem(), false, ""); err != nil {
		t.Fatal(err)
	}
	p.good()
	p.step()
	p.good()
	r.tick(RenewAfter + time.Minute)
	p.step()
	p.good()
}

// Anybody can open connections. A signature that is refused goes on record
// once in a while, not for each of them.
func TestADisabledCAKeyAndStrangers(t *testing.T) {
	r := ready(t)
	r.serve()
	if _, err := r.core.DisableKey(admin, kms.NodeCAKey); err != nil {
		t.Fatal(err)
	}
	r.tick(RenewAfter + time.Second)
	r.d.self = self{}
	was := strings.Count(r.audit(), "\n")
	for range 30 {
		if c, err := tls.Dial("tcp", r.addr, &tls.Config{InsecureSkipVerify: true}); err == nil {
			c.Close()
			t.Fatal("it has a certificate")
		}
	}
	if n := strings.Count(r.audit(), "\n") - was; n != 1 {
		t.Errorf("%d records of 30 connections", n)
	}
	if _, err := r.core.EnableKey(admin, kms.NodeCAKey); err != nil {
		t.Fatal(err)
	}
	r.tick(restless)
	if _, err := r.d.own(); err != nil {
		t.Errorf("enabled again: %v", err)
	}
}

// With a stolen key of the node CA somebody makes certificates in any
// number of names. People hear of it, and the log does not fill with it.
func TestManyStrays(t *testing.T) {
	r := ready(t)
	r.serve()
	p := r.enroll("gate-kr-01")
	p.good()
	ca, _ := r.d.authority()
	key := newKey(t)
	forged := func(name string) *x509.Certificate {
		c, err := r.d.issue(admin, ca, name, &key.PublicKey, false)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	// The server that was shut out keeps knocking. That does not hide a
	// forged certificate in its name.
	old, _ := tls.LoadX509KeyPair(p.path, p.path)
	if err := r.d.Revoke(admin, "gate-kr-01", "x", ""); err != nil {
		t.Fatal(err)
	}
	_, err := r.d.Check(admin, old.Leaf)
	want(t, err, ErrRefused)
	r.enroll("gate-kr-01").good()
	_, err = r.d.Check(admin, old.Leaf)
	want(t, err, ErrRefused)
	r.forget()
	_, err = r.d.Check(admin, forged("gate-kr-01"))
	want(t, err, ErrRefused)
	r.notice(NoticeUnknown)

	was := strings.Count(r.audit(), `"action":"node.refused"`)
	for i := range 60 {
		_, err := r.d.Check(admin, forged("node-"+strconv.Itoa(i)))
		want(t, err, ErrRefused)
	}
	if n := strings.Count(r.audit(), `"action":"node.refused"`) - was; n != strayAlarms-1 {
		t.Errorf("%d records", n)
	}
	r.audited(`"more":"further ones are not recorded before `)
	r.tick(time.Hour)
	r.forget()
	_, err = r.d.Check(admin, forged("node-1"))
	want(t, err, ErrRefused)
	r.notice(NoticeUnknown)

	// Once the key was replaced, what it signs does not even get that far.
	last := forged("node-2")
	r.tick(time.Minute)
	r.install(true)
	if err := r.d.signed(last); err == nil {
		t.Error("a node CA that was replaced still counts")
	}
}

// The old key could not be destroyed when it was replaced. That is made up
// for.
func TestTheOldKeyGoesLater(t *testing.T) {
	r := ready(t)
	keys := &failing{Keys: r.core, fail: true}
	r.d.keys = keys
	r.tick(time.Minute)
	req, _, err := r.d.Request(admin, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.d.Install(admin, r.root.certify(t, req, r.now(), nil), r.root.pem(), false, ""); err == nil {
		t.Fatal("this test does not fail")
	}
	can := func(want int) {
		t.Helper()
		k, err := r.core.NodeCAPublic()
		if err != nil || len(k) != want {
			t.Fatalf("%d versions can sign: %v", len(k), err)
		}
	}
	can(2)
	r.d.Tick(true)
	r.d.Tick(true)
	if keys.tries != 2 {
		t.Errorf("tried %d times in a row", keys.tries)
	}
	keys.fail = false
	r.tick(retryStep)
	r.d.Tick(true)
	can(1)
}

type failing struct {
	Keys
	fail  bool
	tries int
}

func (f *failing) RetireNodeCA(a kms.Actor, before int) error {
	f.tries++
	if f.fail {
		return errors.New("the disk is full")
	}
	return f.Keys.RetireNodeCA(a, before)
}

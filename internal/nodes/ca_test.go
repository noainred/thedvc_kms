package nodes

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/identity"
	"github.com/noainred/thedvc_kms/internal/kms"
)

func TestInstallRefuses(t *testing.T) {
	r := newRig(t)
	if _, _, err := r.d.NewCode(admin, "gate-kr-01", "x", ""); !errors.Is(err, ErrNoCA) {
		t.Fatalf("a code without a CA: %v", err)
	}
	req, print, err := r.d.Request(admin, false)
	if err != nil || len(print) != 64 {
		t.Fatalf("%q %v", print, err)
	}
	now := r.now()
	other := newRoot(t, "other", now)
	noCA := newRoot(t, "corp root", now)
	noCA.cert = sign(t, &x509.Certificate{SerialNumber: serial(), Subject: noCA.cert.Subject, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(9, 0, 0)}, noCA.cert, &noCA.key.PublicKey, noCA.key)
	good := r.root.certify(t, req, now, nil)
	stranger := newKey(t)
	for name, c := range map[string]struct {
		cert, root []byte
		says       string
	}{
		"nothing":                 {nil, r.root.pem(), "not a certificate"},
		"the request":             {req, r.root.pem(), "not a certificate"},
		"both in one file":        {append(append([]byte{}, good...), r.root.pem()...), r.root.pem(), "more than one"},
		"no root":                 {good, nil, "not a certificate"},
		"another root":            {good, other.pem(), "not signed by that root"},
		"the wrong way round":     {r.root.pem(), good, "not for the key"},
		"another key":             {pemOf(sign(t, &x509.Certificate{SerialNumber: serial(), IsCA: true, BasicConstraintsValid: true, NotBefore: now, NotAfter: now.AddDate(1, 0, 0)}, r.root.cert, &stranger.PublicKey, r.root.key)), r.root.pem(), "not for the key"},
		"no CA":                   {r.root.certify(t, req, now, func(c *x509.Certificate) { c.IsCA, c.MaxPathLenZero = false, false }), r.root.pem(), "not one of a CA"},
		"it may not sign":         {r.root.certify(t, req, now, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageCRLSign }), r.root.pem(), "not one of a CA"},
		"it is not good yet":      {r.root.certify(t, req, now, func(c *x509.Certificate) { c.NotBefore = now.Add(time.Hour) }), r.root.pem(), "not good before"},
		"it ends soon":            {r.root.certify(t, req, now, func(c *x509.Certificate) { c.NotAfter = now.AddDate(0, 0, 29) }), r.root.pem(), "30 days"},
		"the root ends before it": {r.root.certify(t, req, now, func(c *x509.Certificate) { c.NotAfter = now.AddDate(11, 0, 0) }), r.root.pem(), "does not cover"},
		"for servers only":        {r.root.certify(t, req, now, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }), r.root.pem(), "not good under the root"},
		"for other names only": {r.root.certify(t, req, now, func(c *x509.Certificate) {
			c.PermittedDNSDomainsCritical, c.PermittedDNSDomains = true, []string{"other.example"}
		}), r.root.pem(), "not good under the root"},
		"for other addresses only": {r.root.certify(t, req, now, func(c *x509.Certificate) {
			_, n, _ := net.ParseCIDR("10.9.0.0/16")
			c.PermittedIPRanges = []*net.IPNet{n}
		}), r.root.pem(), "not good under the root"},
		"the root is no CA": {good, noCA.pem(), "not one of a CA"},
	} {
		_, err := r.d.Install(admin, c.cert, c.root, false, "")
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if o, err := r.d.List(); err != nil || o.CA != nil {
		t.Fatalf("something was installed: %+v %v", o, err)
	}
	a, err := r.d.Install(admin, good, r.root.pem(), false, "park.sec@corp.example")
	if err != nil {
		t.Fatal(err)
	}
	if a.KeyVersion != 1 || !strings.Contains(a.Root, "corp root") || a.RootPrint != printOf(r.root.cert.Raw) {
		t.Fatalf("%+v", a)
	}
	if n := r.notice(NoticeCA); n.By != "park.sec@corp.example" {
		t.Fatalf("%+v", n)
	}
	if _, err := r.d.Install(admin, good, r.root.pem(), false, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("the same again: %v", err)
	}
	r.core.Seal(admin)
	_, err = r.d.Install(admin, good, r.root.pem(), false, "")
	want(t, err, kms.ErrSealed)
	_, _, err = r.d.Request(admin, true)
	want(t, err, kms.ErrSealed)
}

// Once a year, or when the key of the node CA may be known: another key,
// another certificate. The nodes follow by themselves.
func TestANewNodeCA(t *testing.T) {
	r := ready(t)
	r.serve()
	p, off := r.enroll("gate-kr-01"), r.enroll("portal-kr-01")
	p.good()
	off.good()
	before, err := r.d.authority()
	if err != nil {
		t.Fatal(err)
	}
	// What somebody with the key of the node CA can make: a certificate that
	// says it is the key node's.
	fkey := newKey(t)
	forged, err := r.d.issue(admin, before, "kms-kr.corp.example", &fkey.PublicKey, true)
	if err != nil {
		t.Fatal(err)
	}
	r.tick(time.Hour)
	req, _, err := r.d.Request(admin, true)
	if err != nil {
		t.Fatal(err)
	}
	// Until the new certificate is there, the old CA goes on.
	r.enroll("gate-kr-01-fw").good()
	if _, err := r.core.RetireVersion(admin, kms.NodeCAKey, 1); !errors.Is(err, kms.ErrInvalid) {
		t.Fatalf("the key in use could be destroyed: %v", err)
	}
	a, err := r.d.Install(admin, r.root.certify(t, req, r.now(), nil), r.root.pem(), false, "")
	if err != nil || a.KeyVersion != 2 {
		t.Fatalf("%+v %v", a, err)
	}
	keys, err := r.core.NodeCAPublic()
	if err != nil || len(keys) != 1 || keys[2] == nil {
		t.Fatalf("keys that can sign: %d %v", len(keys), err)
	}
	p.good() // on the certificate of before, seeing the new CA
	_, was := p.id.Name()
	p.step() // so it asks for the next one now, not in seven hours
	if _, is := p.id.Name(); !is.After(was) {
		t.Fatalf("not renewed at the sight of a new node CA: %s", strings.Join(r.logs, "\n"))
	}
	p.good()

	// Whoever has the old key cannot play the key node any more, to a node
	// that has seen the new one.
	cert := tls.Certificate{Certificate: [][]byte{forged.Raw, before.Cert}, PrivateKey: fkey}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	dial := func(p *peer) error {
		c, err := tls.Dial("tcp", ln.Addr().String(), p.id.TLS("127.0.0.1"))
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := dial(off); err != nil {
		t.Fatalf("this test does not forge well: %v", err)
	}
	if err := dial(p); err == nil || !strings.Contains(err.Error(), "was replaced") {
		t.Fatalf("a node went back to a node CA that was replaced: %v", err)
	}

	// Another root CA: every node starts anew, and that has to be meant.
	r.root = newRoot(t, "new root", r.now())
	r.tick(time.Hour)
	req, _, _ = r.d.Request(admin, true)
	next := r.root.certify(t, req, r.now(), nil)
	if _, err := r.d.Install(admin, next, r.root.pem(), false, ""); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "-new-root") {
		t.Fatalf("another root, not meant: %v", err)
	}
	if _, err := r.d.Install(admin, next, r.root.pem(), true, ""); err != nil {
		t.Fatal(err)
	}
	p.refused("a node that holds on to the root of before")
	r.enroll("gate-kr-01").good()
}

func TestOwnCertificate(t *testing.T) {
	r := newRig(t)
	r.serve()
	hello := func() (*tls.Conn, error) {
		return tls.Dial("tcp", r.addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, NextProtos: []string{identity.EnrolProto}})
	}
	if c, err := hello(); err == nil {
		c.Close()
		t.Fatal("it answers without a CA")
	}
	r.install(false)
	if c, err := hello(); err == nil {
		c.Close()
		t.Fatal("an enrolment without a code")
	}
	s, err := r.d.own()
	if err != nil {
		t.Fatal(err)
	}
	if s.leaf.NotAfter.Sub(r.now()) != CertFor || s.leaf.DNSNames[0] != "kms-kr.corp.example" || s.leaf.IPAddresses[0].String() != "127.0.0.1" {
		t.Fatalf("%v %v %v", s.leaf.NotAfter, s.leaf.DNSNames, s.leaf.IPAddresses)
	}
	// A new one after a third of its life, and its key nowhere on the disk.
	r.tick(RenewAfter + time.Second)
	n, err := r.d.own()
	if err != nil || n.leaf.Equal(s.leaf) {
		t.Fatalf("not renewed: %v", err)
	}
	// While it cannot be renewed the last one is used on.
	r.core.Seal(admin)
	r.tick(RenewAfter + time.Second)
	if k, err := r.d.own(); err != nil || !k.leaf.Equal(n.leaf) {
		t.Fatalf("%v", err)
	}
	r.tick(CertFor)
	if _, err := r.d.own(); !errors.Is(err, kms.ErrSealed) {
		t.Fatalf("a certificate that ended: %v", err)
	}
	// It is a server's certificate: it does not get in as a caller.
	if err := r.d.signed(s.leaf); err == nil {
		t.Fatal("the key node's own certificate is good for a caller")
	}
	for _, name := range []string{"kms.db", "audit.log"} {
		b, err := os.ReadFile(filepath.Join(r.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "PRIVATE KEY") {
			t.Fatalf("%s holds a private key", name)
		}
	}
	// A caller without a certificate is turned away.
	c, err := tls.Dial("tcp", r.addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13})
	if err == nil {
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err = c.Read(make([]byte, 1)); err == nil {
			t.Fatal("served without a certificate")
		}
		c.Close()
	}
}

func TestNewRefuses(t *testing.T) {
	r := newRig(t)
	for _, names := range [][]string{nil, {""}, {"KMS"}, {"a b"}, {"10.0.0.1/8"}} {
		if _, err := New(Config{Store: r.store, Audit: r.log, Keys: r.core, Names: names, Listed: func(string) bool { return true }}); err == nil {
			t.Errorf("names %q were taken", names)
		}
	}
	if _, err := New(Config{}); err == nil {
		t.Error("made of nothing")
	}
}

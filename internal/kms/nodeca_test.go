package kms

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

// caFor is the certificate a CA above gave the node CA for a version.
func caFor(t *testing.T, public []byte) *x509.Certificate {
	t.Helper()
	pub, err := x509.ParsePKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "node CA"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, &x509.Certificate{Subject: pkix.Name{CommonName: "root"}}, pub, k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNodeCA(t *testing.T) {
	n := ready(t)
	pubs, err := n.core.NodeCAPublic()
	if err != nil || len(pubs) != 1 {
		t.Fatalf("%v %v", pubs, err)
	}
	der, err := n.core.NodeCARequest(tester, 1, "DVC node CA kr")
	if err != nil {
		t.Fatal(err)
	}
	req, err := x509.ParseCertificateRequest(der)
	if err != nil || req.CheckSignature() != nil || string(req.RawSubjectPublicKeyInfo) != string(pubs[1]) || req.Subject.CommonName != "DVC node CA kr" {
		t.Fatalf("the request: %v", err)
	}
	_, err = n.core.NodeCARequest(tester, 2, "x")
	mustErr(t, err, ErrNotFound)

	ca := caFor(t, pubs[1])
	nodeKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := func() *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(0x2a), Subject: pkix.Name{CommonName: "gate-kr-01"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	}
	if der, err = n.core.SignNodeCert(tester, 1, leaf(), ca, &nodeKey.PublicKey); err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil || c.CheckSignatureFrom(ca) != nil || c.IsCA || !c.BasicConstraintsValid || !nodeKey.PublicKey.Equal(c.PublicKey) {
		t.Fatalf("the certificate: %v", err)
	}
	// Never another CA, in whichever way it is asked for.
	for name, change := range map[string]func(*x509.Certificate){
		"a CA":               func(c *x509.Certificate) { c.IsCA = true },
		"one that may sign":  func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageCertSign },
		"one that may block": func(c *x509.Certificate) { c.KeyUsage |= x509.KeyUsageCRLSign },
	} {
		l := leaf()
		change(l)
		if _, err := n.core.SignNodeCert(tester, 1, l, ca, &nodeKey.PublicKey); err == nil {
			t.Errorf("it signed %s", name)
		}
	}
	// Nor under a certificate that is not that of the version.
	if _, err := n.core.RotateKey(tester, NodeCAKey); err != nil {
		t.Fatal(err)
	}
	_, err = n.core.SignNodeCert(tester, 2, leaf(), ca, &nodeKey.PublicKey)
	mustErr(t, err, ErrInvalid)
	// The version before signs until it is retired, and then never again.
	if _, err := n.core.SignNodeCert(tester, 1, leaf(), ca, &nodeKey.PublicKey); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second time there is nothing to do
		if err := n.core.RetireNodeCA(tester, 2); err != nil {
			t.Fatal(err)
		}
	}
	if err := n.core.RetireNodeCA(tester, 9); err != nil {
		t.Fatal(err)
	}
	if pubs, err = n.core.NodeCAPublic(); err != nil || len(pubs) != 1 || pubs[2] == nil {
		t.Fatalf("the newest version stays, whatever is asked: %v %v", pubs, err)
	}
	_, err = n.core.SignNodeCert(tester, 1, leaf(), ca, &nodeKey.PublicKey)
	mustErr(t, err, ErrNotFound)

	// Callers of the API have no way to it.
	if _, err := n.core.Sign(tester, NodeCAKey, []byte("x")); err == nil {
		t.Error("anything can be signed with the node CA key")
	}
	if _, err := n.core.Encrypt(tester, NodeCAKey, []byte("x"), nil); err == nil {
		t.Error("the node CA key encrypts")
	}
	if strings.Count(n.auditText(), `"what":"node certificate"`) < 6 {
		t.Error("signatures, and those refused, are not on record")
	}
	n.log.Close()
	if _, err := n.core.SignNodeCert(tester, 2, leaf(), caFor(t, pubs[2]), &nodeKey.PublicKey); err == nil {
		t.Error("a certificate that is on no record")
	}
	n.restart()
	_, err = n.core.SignNodeCert(tester, 2, leaf(), ca, &nodeKey.PublicKey)
	mustErr(t, err, ErrSealed)
	_, err = n.core.NodeCARequest(tester, 2, "x")
	mustErr(t, err, ErrSealed)
}

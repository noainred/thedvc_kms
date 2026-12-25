package nodes

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// CASubject is the name the node CA asks to be certified under.
const CASubject = "dvc-node-ca"

// Authority describes the node CA and the CA above it.
type Authority struct {
	Subject    string    `json:"subject"`
	Serial     string    `json:"serial"`
	From       time.Time `json:"from"`
	Until      time.Time `json:"until"`
	KeyVersion int       `json:"key_version"`
	Installed  time.Time `json:"installed"`
	Root       string    `json:"root"`
	RootPrint  string    `json:"root_print"` // SHA-256 of its certificate
	RootUntil  time.Time `json:"root_until"`
}

func (v *authority) info() *Authority {
	return &Authority{Subject: v.cert.Subject.String(), Serial: serialOf(v.cert), From: v.cert.NotBefore, Until: v.cert.NotAfter, KeyVersion: v.Version,
		Installed: v.At, Root: v.anchor.Subject.String(), RootPrint: printOf(v.Anchor), RootUntil: v.anchor.NotAfter}
}

// Request returns a certificate request for the node CA, for the CA above
// it to sign. It is made with the newest version of the key. fresh makes a
// new version first: once a year, and when the one in use may be known to
// somebody else. The node CA goes on with the certificate it has until the
// next one is installed.
//
// print is the SHA-256 of the public key, which whoever signs the request
// compares with what this key node showed.
func (d *Directory) Request(a kms.Actor, fresh bool) (request []byte, print string, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.ready(); err != nil {
		return nil, "", err
	}
	if fresh {
		if _, err := d.keys.RotateKey(a, kms.NodeCAKey); err != nil {
			return nil, "", err
		}
	}
	keys, err := d.keys.NodeCAPublic()
	if err != nil {
		return nil, "", err
	}
	version := 0
	for v := range keys {
		version = max(version, v)
	}
	der, err := d.keys.NodeCARequest(a, version, CASubject)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(keys[version])
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), hex.EncodeToString(sum[:]), nil
}

func onePEM(what string, raw []byte) (*x509.Certificate, error) {
	b, rest := pem.Decode(raw)
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, invalid("%s is not a certificate in PEM form", what)
	}
	if more, _ := pem.Decode(rest); more != nil {
		return nil, invalid("%s holds more than one certificate", what)
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, invalid("%s cannot be read as a certificate", what)
	}
	return c, nil
}

// Install puts the signed certificate of the node CA into use, with that
// of the CA that signed it. Certificates issued before stay good until
// they end or are renewed, which the nodes do at once when they see the
// new node CA; the private key of the version before is destroyed.
//
// The nodes hold on to the CA above the node CA from their enrolment. With
// another one every node has to be enrolled again; newRoot says that this
// is meant. by is who approved it.
func (d *Directory) Install(a kms.Actor, certPEM, rootPEM []byte, newRoot bool, by string) (*Authority, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.ready(); err != nil {
		return nil, err
	}
	next, err := d.fit(a, certPEM, rootPEM, newRoot)
	if err != nil {
		return nil, err
	}
	before, err := d.authorities()
	if err != nil {
		return nil, err
	}
	// Under another root CA the nodes stop trusting this key node by
	// themselves. Whoever holds a copy of a node's certificate would not,
	// and would be the only one left: so no certificate of before is good
	// here either.
	other := len(before) > 0 && !slices.Equal(before[0].Anchor, next.Anchor)
	err = d.change(a, func(tx *storage.Tx) (outcome, error) {
		detail := map[string]string{"serial": serialOf(next.cert), "until": next.cert.NotAfter.UTC().Format(time.RFC3339), "key_version": strconv.Itoa(next.Version),
			"root": printOf(next.Anchor)}
		if by != "" {
			detail["approved_by"] = by
		}
		what, out := NoticeCA, 0
		err := each(tx, keyNode, func(n *node) error {
			switch {
			case other && (n.Cert != nil || n.Code != nil || len(n.Fresh) > 0):
				n.shut(next.At, "the key node", "the root CA was replaced: every node is enrolled again")
				out++
			case n.Code != nil:
				// It names the node CA of before, and leads nowhere now.
				n.Code = nil
			default:
				return nil
			}
			return put(tx, keyNode+n.Name, n)
		})
		if other {
			what, detail["shut_out"] = NoticeRoot, strconv.Itoa(out)
		}
		return outcome{action: "node.ca.install", target: next.cert.Subject.String(), detail: detail,
				notice: &Notice{What: what, By: by, At: next.At, Until: next.cert.NotAfter}},
			errors.Join(err, put(tx, fmt.Sprintf("%s%06d", keyCA, next.Version), next))
	})
	if err != nil {
		return nil, err
	}
	d.self, d.tried = self{}, time.Time{}
	// The new certificate counts from here on, whether or not the old key
	// can be destroyed right now. If not, Tick tries again.
	if err := d.keys.RetireNodeCA(a, next.Version); err != nil {
		return next.info(), fmt.Errorf("the certificate is installed, but the key it replaces could not be destroyed: %w", err)
	}
	return next.info(), nil
}

// Fits describes a certificate for the node CA that Install would take, or
// says why it would not.
func (d *Directory) Fits(a kms.Actor, certPEM, rootPEM []byte, newRoot bool) (*Authority, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.ready(); err != nil {
		return nil, err
	}
	next, err := d.fit(a, certPEM, rootPEM, newRoot)
	if err != nil {
		return nil, err
	}
	return next.info(), nil
}

// fit checks everything about a certificate for the node CA that could
// make it fail later, at a node, when nobody is looking.
func (d *Directory) fit(a kms.Actor, certPEM, rootPEM []byte, newRoot bool) (*authority, error) {
	c, err := onePEM("the certificate of the node CA", certPEM)
	if err != nil {
		return nil, err
	}
	root, err := onePEM("the certificate of the root CA", rootPEM)
	if err != nil {
		return nil, err
	}
	keys, err := d.keys.NodeCAPublic()
	if err != nil {
		return nil, err
	}
	now := d.now().UTC()
	next := &authority{Cert: c.Raw, Anchor: root.Raw, At: now, cert: c, anchor: root}
	newest := 0
	for v, pub := range keys {
		newest = max(newest, v)
		if slices.Equal(pub, c.RawSubjectPublicKeyInfo) {
			next.Version = v
		}
	}
	switch {
	case next.Version == 0:
		return nil, invalid("the certificate is not for the key of this key node's CA; sign the request \"kmsd ca request\" prints")
	case next.Version != newest:
		return nil, invalid("the certificate is for version %d of the key, and there is a newer one, %d; sign the request made last", next.Version, newest)
	case !c.IsCA || !c.BasicConstraintsValid || c.KeyUsage&x509.KeyUsageCertSign == 0:
		return nil, invalid("the certificate is not one of a CA: it has to allow signing certificates")
	case now.Before(c.NotBefore):
		return nil, invalid("the certificate is not good before %s; look at the clocks", c.NotBefore.UTC().Format(time.DateTime))
	case now.Add(warnCA).After(c.NotAfter):
		return nil, invalid("the certificate ends on %s; it has to be good for %d days or more", c.NotAfter.UTC().Format(time.DateOnly), int(warnCA/(24*time.Hour)))
	case !root.IsCA:
		return nil, invalid("the second certificate is not one of a CA")
	case now.Before(root.NotBefore) || root.NotAfter.Before(c.NotAfter):
		return nil, invalid("the certificate of the root CA is good from %s to %s, which does not cover that of the node CA",
			root.NotBefore.UTC().Format(time.DateOnly), root.NotAfter.UTC().Format(time.DateOnly))
	case c.CheckSignatureFrom(root) != nil:
		return nil, invalid("the certificate of the node CA was not signed by that root CA")
	}
	before, err := d.authorities()
	if err != nil {
		return nil, err
	}
	if len(before) > 0 {
		// Nodes take a newer node CA and never an older one.
		if !c.NotBefore.After(before[0].cert.NotBefore) {
			return nil, invalid("the certificate is no newer than the one in use, which is from %s; the nodes would not take it", before[0].cert.NotBefore.UTC().Format(time.DateTime))
		}
		if !slices.Equal(before[0].Anchor, next.Anchor) && !newRoot {
			return nil, invalid("the root CA is another one than before: every node would have to be enrolled again. If that is meant, say so with -new-root")
		}
	}
	// A CA above can limit what comes from below it, in names, in uses, in
	// how far down. So a certificate is made and checked the way a node
	// does it.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	for _, server := range []bool{true, false} {
		leaf, err := d.issue(a, next, d.names[0], &key.PublicKey, server)
		if err != nil {
			return nil, err
		}
		if err := chainOK(leaf, []*authority{next}, root, server, d.names, now); err != nil {
			return nil, invalid("a certificate from this node CA is not good under the root CA: %v", err)
		}
	}
	return next, nil
}

// chainOK checks a certificate up to the root CA, for one use.
func chainOK(leaf *x509.Certificate, cas []*authority, root *x509.Certificate, server bool, names []string, at time.Time) error {
	opts := x509.VerifyOptions{Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool(), CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	opts.Roots.AddCert(root)
	for _, v := range cas {
		opts.Intermediates.AddCert(v.cert)
	}
	if !server {
		_, err := leaf.Verify(opts)
		return err
	}
	opts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	for _, name := range names {
		opts.DNSName = name
		if _, err := leaf.Verify(opts); err != nil {
			return err
		}
	}
	return nil
}

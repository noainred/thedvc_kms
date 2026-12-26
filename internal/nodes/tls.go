package nodes

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"time"

	"github.com/noainred/thedvc_kms/internal/identity"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// self is the key node's own certificate. Its private key is in memory
// only: after a restart the key node answers on the network once it is
// unsealed, and not before.
type self struct {
	cert  tls.Certificate
	leaf  *x509.Certificate
	ca    *authority
	renew time.Time
}

// absence is a time the key node was sealed or not running. A node whose
// certificate ended meanwhile had no way to renew it, and gets one until
// the end of it.
type absence struct{ from, until time.Time }

func (b absence) covers(until, now time.Time) bool {
	return !b.from.IsZero() && !until.Before(b.from) && now.Before(b.until)
}

// alt sorts names into those of hosts and addresses.
func alt(names []string) (dns []string, ips []net.IP) {
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			ips = append(ips, ip)
		} else {
			dns = append(dns, n)
		}
	}
	return dns, ips
}

// own returns the key node's certificate, making a new one when it is
// time. One that is still good is used on when no new one can be made.
func (d *Directory) own() (self, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	// One that is not good yet was made while the clock was ahead.
	has := d.self.leaf != nil && !now.Before(d.self.leaf.NotBefore)
	if has && now.Before(d.self.renew) {
		return d.self, nil
	}
	var err error
	if since := now.Sub(d.tried); d.why != nil && since >= 0 && since < restless {
		// Every connection asks for this. A signature that is refused goes
		// on record, and anybody can open connections.
		err = d.why
	} else {
		var s self
		if s, err = d.newSelf(); err == nil {
			d.self, d.why = s, nil
			return s, nil
		}
	}
	if has && now.Before(d.self.leaf.NotAfter) {
		return d.self, nil
	}
	return self{}, err
}

func (d *Directory) newSelf() (self, error) {
	if err := d.ready(); err != nil {
		return self{}, err
	}
	ca, err := d.authority()
	if err != nil {
		return self{}, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return self{}, err
	}
	leaf, err := d.issue(kms.System, ca, d.names[0], &key.PublicKey, true)
	if err != nil {
		d.tried, d.why = d.now(), err
		return self{}, err
	}
	return self{leaf: leaf, ca: ca, renew: d.now().Add(RenewAfter),
		cert: tls.Certificate{Certificate: [][]byte{leaf.Raw, ca.Cert}, PrivateKey: key, Leaf: leaf}}, nil
}

// TLS returns the settings of the key API: TLS 1.3, the key node's own
// certificate, and a certificate from every caller. Whether that one is
// still the caller's is asked at every request, with Check.
//
// A new node has no certificate yet. It says so by the protocol it asks
// for, and gets a connection that leads to ServeEnrol and nowhere else,
// while there is a code to enroll with.
func (d *Directory) TLS() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		own, err := d.own()
		if err != nil {
			return nil, err
		}
		cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{own.cert}, SessionTicketsDisabled: true, Time: d.now}
		if slices.Contains(hello.SupportedProtos, identity.EnrolProto) {
			open, err := d.enrolling()
			if err != nil {
				return nil, err
			}
			if !open {
				return nil, errors.New("nodes: no enrolment is open")
			}
			cfg.NextProtos = []string{identity.EnrolProto}
			// The new node knows the root CA by its hash only.
			cfg.Certificates[0].Certificate = append(slices.Clone(own.cert.Certificate), own.ca.Anchor)
			return cfg, nil
		}
		// The library would refuse a certificate that ended, and with it
		// whoever shows that there are two of it. See signed and Check.
		cfg.ClientAuth = tls.RequireAnyClientCert
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("nodes: no certificate")
			}
			return d.signed(cs.PeerCertificates[0])
		}
		return cfg, nil
	}}
}

// signed lets those through that Check has something to say to: a
// certificate that is on record, or one that the node CA signed for a
// caller. A node CA that was replaced counts for nothing: what it signed
// for the nodes is on record. Neither does it matter here whether the
// certificate has ended. That the caller holds its key is not known at
// this point of a connection, so nothing is concluded from it but this.
func (d *Directory) signed(c *x509.Certificate) error {
	if c.IsCA {
		return errors.New("nodes: a CA is not a caller")
	}
	n, err := d.find(c.Subject.CommonName)
	if err != nil {
		return err
	}
	if n != nil && n.has(printOf(c.Raw)) {
		return nil
	}
	ca, err := d.authority()
	if err != nil {
		return err
	}
	opts := x509.VerifyOptions{Roots: x509.NewCertPool(), CurrentTime: c.NotAfter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	opts.Roots.AddCert(ca.cert)
	if _, err := c.Verify(opts); err != nil {
		return fmt.Errorf("nodes: %w", err)
	}
	return nil
}

func (n *node) has(print string) bool {
	is := func(c cert) bool { return c.Print == print }
	return n.Cert != nil && is(*n.Cert) || slices.ContainsFunc(n.Fresh, is) || slices.ContainsFunc(n.Past, is)
}

// enrolling reports whether there is a code to enroll with.
func (d *Directory) enrolling() (open bool, err error) {
	now := d.now()
	err = d.store.View(func(tx *storage.Tx) error {
		return each(tx, keyNode, func(n *node) error {
			open = open || n.Code != nil && now.Before(n.Code.Until)
			return nil
		})
	})
	return open, err
}

// Protocols returns what an HTTP server of the key API needs to know of
// the enrolment protocol.
func (d *Directory) Protocols() map[string]func(*http.Server, *tls.Conn, http.Handler) {
	return map[string]func(*http.Server, *tls.Conn, http.Handler){
		identity.EnrolProto: func(_ *http.Server, conn *tls.Conn, _ http.Handler) { d.ServeEnrol(conn) },
	}
}

// ServeEnrol takes one enrolment on a connection made for it.
func (d *Directory) ServeEnrol(conn *tls.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	var in identity.EnrolRequest
	if err := json.NewDecoder(io.LimitReader(conn, identity.MaxMessage)).Decode(&in); err != nil {
		return
	}
	is, err := d.enroll(kms.Actor{Name: "(new node)", Source: conn.RemoteAddr().String()}, in.Secret, in.CSR)
	ans := identity.EnrolAnswer{Issued: is}
	switch {
	case err == nil:
	case errors.Is(err, ErrCode):
		ans = identity.EnrolAnswer{Error: "the enrolment code is not good: it was used, it ran out, or another one was made"}
	case errors.Is(err, ErrInvalid):
		ans = identity.EnrolAnswer{Error: err.Error()}
	default:
		d.logf("nodes: an enrolment failed: %v", err)
		ans = identity.EnrolAnswer{Error: "the key node could not issue a certificate; look at its log"}
	}
	json.NewEncoder(conn).Encode(ans)
}

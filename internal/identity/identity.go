// Package identity is how a node proves to the key node who it is: a
// private key and a certificate the key node issued, good for a day.
//
// A node gets its first certificate with an enrolment code, which an
// administrator makes at the key node ("kmsd node enroll"). From then on
// it asks for the next one itself, with a new private key each time, long
// before the one it has ends. All of it is in one file that only the
// node's service can read.
//
// The key node's side is package nodes.
package identity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

// EnrolProto is the application protocol of an enrolment. The key node
// takes connections without a certificate under this name only, and only
// while there is a code to enroll with.
const EnrolProto = "dvc-enroll/1"

// EnrolRequest is what a new node sends, EnrolAnswer what it gets back.
type EnrolRequest struct {
	Secret []byte `json:"secret"`
	CSR    []byte `json:"csr"` // PKCS #10, made with the node's new key
}

type EnrolAnswer struct {
	Error string `json:"error,omitempty"`
	Issued
}

// Issued is a new certificate, with those above it.
type Issued struct {
	Name   string `json:"name,omitempty"`
	Cert   []byte `json:"cert,omitempty"`
	CA     []byte `json:"ca,omitempty"`     // of the node CA that signed it
	Anchor []byte `json:"anchor,omitempty"` // of the CA above the node CA
}

// MaxMessage bounds both.
const MaxMessage = 16 << 10

// Code is an enrolment code: a secret good for one node once, and which
// CAs the key node has. The second part is why a node can tell the key
// node from anybody else before it has a certificate of any kind.
type Code struct {
	Secret [16]byte
	CAs    [32]byte // see PrintCAs
}

// PrintCAs stands for the node CA and the CA above it. The latter alone
// would not do: a node CA whose key was stolen and that was replaced for it
// is still one of that CA, and a new node cannot know that there is a newer
// one.
func PrintCAs(ca, anchor []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("dvc-kms/node-cas/v1\x00"))
	for _, der := range [][]byte{anchor, ca} {
		sum := sha256.Sum256(der)
		h.Write(sum[:])
	}
	return [32]byte(h.Sum(nil))
}

const codeVersion = 2

var codeText = base32.StdEncoding.WithPadding(base32.NoPadding)

// String is the code as it is shown and typed: one word of capital
// letters and digits.
func (c Code) String() string { return codeString(codeVersion, c.Secret, c.CAs) }

// PairCode is the code that brings a key node together with a recovery
// server: a secret good once, and the key the recovery server has.
type PairCode struct {
	Secret [16]byte
	Key    [32]byte // SHA-256 of the public key of the recovery server
}

const pairVersion = 0x81

// String is the code as it is shown and typed.
func (c PairCode) String() string { return codeString(pairVersion, c.Secret, c.Key) }

// GoString keeps the secret out of what is printed with %#v.
func (c PairCode) GoString() string { return "identity.PairCode(hidden)" }

// ParsePairCode reads one.
func ParsePairCode(s string) (PairCode, error) {
	secret, key, err := parseCode(s, pairVersion)
	if err != nil {
		return PairCode{}, errors.New("this is not a code of a recovery server, or a part of it is missing")
	}
	return PairCode{secret, key}, nil
}

// JoinCode is the code that brings a new key node into a cluster: a secret
// good once, and the key of the leader that made it.
type JoinCode struct {
	Secret [16]byte
	Key    [32]byte // SHA-256 of the public key of the leader
}

const joinVersion = 0x82

// String is the code as it is shown and typed.
func (c JoinCode) String() string { return codeString(joinVersion, c.Secret, c.Key) }

// GoString keeps the secret out of what is printed with %#v.
func (c JoinCode) GoString() string { return "identity.JoinCode(hidden)" }

// ParseJoinCode reads one.
func ParseJoinCode(s string) (JoinCode, error) {
	secret, key, err := parseCode(s, joinVersion)
	if err != nil {
		return JoinCode{}, errors.New("this is not a code from \"kmsd cluster invite\", or a part of it is missing")
	}
	return JoinCode{secret, key}, nil
}

func codeString(version byte, secret [16]byte, print [32]byte) string {
	b := append([]byte{version}, secret[:]...)
	b = append(b, print[:]...)
	sum := sha256.Sum256(b)
	text := codeText.EncodeToString(append(b, sum[:3]...))
	// In groups, because people read it from one screen and type it at
	// another.
	var groups []string
	for ; len(text) > 6; text = text[6:] {
		groups = append(groups, text[:6])
	}
	return strings.Join(append(groups, text), "-")
}

// GoString keeps the secret out of what is printed with %#v.
func (c Code) GoString() string { return "identity.Code(hidden)" }

// ParseCode reads a code. The check at its end catches one that was cut
// off or mistyped, before anybody is asked.
func ParseCode(s string) (Code, error) {
	secret, cas, err := parseCode(s, codeVersion)
	if err != nil {
		return Code{}, errors.New("this is not an enrolment code, or a part of it is missing")
	}
	return Code{secret, cas}, nil
}

func parseCode(s string, version byte) (secret [16]byte, print [32]byte, err error) {
	bad := errors.New("not a code")
	b, err := codeText.DecodeString(strings.ToUpper(strings.ReplaceAll(strings.Join(strings.Fields(s), ""), "-", "")))
	if err != nil || len(b) != 1+16+32+3 {
		return secret, print, bad
	}
	sum := sha256.Sum256(b[:49])
	if b[0] != version || !bytes.Equal(sum[:3], b[49:]) {
		return secret, print, bad
	}
	return [16]byte(b[1:17]), [32]byte(b[17:49]), nil
}

// state is what the file holds.
type state struct {
	key    *ecdsa.PrivateKey
	cert   *x509.Certificate
	ca     *x509.Certificate // the newest node CA this node has seen
	anchor *x509.Certificate
	tls    tls.Certificate
	stamp  time.Time // of the file
}

const (
	pemKey  = "PRIVATE KEY"
	pemCert = "CERTIFICATE"
)

func newState(key *ecdsa.PrivateKey, is Issued) (*state, error) {
	s := &state{key: key}
	for _, c := range []struct {
		to  **x509.Certificate
		der []byte
	}{{&s.cert, is.Cert}, {&s.ca, is.CA}, {&s.anchor, is.Anchor}} {
		var err error
		if *c.to, err = x509.ParseCertificate(c.der); err != nil {
			return nil, errors.New("a certificate cannot be read")
		}
	}
	pub, ok := s.cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, errors.New("the certificate is not for this node's key")
	}
	if err := s.ca.CheckSignatureFrom(s.anchor); err != nil {
		return nil, fmt.Errorf("the node CA is not one of the root CA this node knows: %w", err)
	}
	s.tls = tls.Certificate{Certificate: [][]byte{s.cert.Raw}, PrivateKey: key, Leaf: s.cert}
	return s, nil
}

func (s *state) pem() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(s.key)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	for _, b := range []pem.Block{{Type: pemKey, Bytes: der}, {Type: pemCert, Bytes: s.cert.Raw}, {Type: pemCert, Bytes: s.ca.Raw}, {Type: pemCert, Bytes: s.anchor.Raw}} {
		pem.Encode(&buf, &b)
	}
	clear(der)
	return buf.Bytes(), nil
}

func parseState(raw []byte) (*state, error) {
	var key *ecdsa.PrivateKey
	var certs [][]byte
	for {
		var b *pem.Block
		if b, raw = pem.Decode(raw); b == nil {
			break
		}
		switch b.Type {
		case pemKey:
			k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
			clear(b.Bytes)
			ec, ok := k.(*ecdsa.PrivateKey)
			if err != nil || !ok || key != nil {
				return nil, errors.New("the private key cannot be read")
			}
			key = ec
		case pemCert:
			certs = append(certs, b.Bytes)
		}
	}
	if key == nil || len(certs) != 3 {
		return nil, errors.New("it does not hold one private key and three certificates")
	}
	return newState(key, Issued{Cert: certs[0], CA: certs[1], Anchor: certs[2]})
}

// save writes the file so that there is always a whole one: the old or
// the new.
func (s *state) save(path string) error {
	raw, err := s.pem()
	if err != nil {
		return err
	}
	defer clear(raw)
	f, err := os.CreateTemp(filepath.Dir(path), ".node-*") // 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		return err
	}
	if fi, err := os.Stat(path); err == nil {
		s.stamp = fi.ModTime()
	}
	// The name has to be on the disk as well: the certificate before this
	// one is about to be void.
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// leftovers removes what a save left behind that was killed halfway: a file
// with a private key in it. One that is new may be of a save under way.
func leftovers(path string) {
	files, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".node-*"))
	for _, f := range files {
		if fi, err := os.Lstat(f); err == nil && fi.Mode().IsRegular() && time.Since(fi.ModTime()) > 10*time.Minute {
			os.Remove(f)
		}
	}
}

func load(path string) (*state, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s can be read by others (mode %04o); make it 0600", path, fi.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	s, err := parseState(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w; enroll this node again", path, err)
	}
	s.stamp = fi.ModTime()
	return s, nil
}

// request makes a new private key and the request for its certificate.
func request() (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	// The key node knows by the code, or by the certificate it is asked
	// with, whom it is talking to. What stands in here is not looked at.
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	return key, csr, err
}

// ErrNotEnrolled is why a node without a certificate cannot ask the key
// node anything.
var ErrNotEnrolled = errors.New("identity: this node is not enrolled")

// Identity is a node's certificate in use. It follows the file: an
// enrolment while the service runs is taken up by itself.
type Identity struct {
	path string
	now  func() time.Time
	cur  atomic.Pointer[state]
	// Changed is called after another certificate came into use, so that
	// connections made with the one before it are not used again.
	changed atomic.Pointer[func()]
	// newer is set when the key node showed a newer node CA than the one
	// in the file. The next certificate is then asked for at once: it
	// brings that CA with it.
	newer atomic.Bool
	said  string    // last trouble logged
	due   time.Time // when to ask the key node again at the earliest
	rest  time.Time // and when to renew the last certificate at the earliest
}

// Open reads the file. That there is none yet is not an error: the node
// is not enrolled, and Run waits for it.
func Open(path string) (*Identity, error) {
	id := &Identity{path: path, now: time.Now}
	leftovers(path)
	s, err := load(path)
	switch {
	case err == nil:
		id.cur.Store(s)
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("identity: %w", err)
	}
	return id, nil
}

// SetClock puts another clock in the place of the server's, for tests. It
// is called before the identity is used.
func (id *Identity) SetClock(now func() time.Time) { id.now = now }

// OnChange sets what is called when another certificate came into use.
func (id *Identity) OnChange(fn func()) { id.changed.Store(&fn) }

// Name returns the name in the certificate and when it ends. The name is
// empty when the node is not enrolled.
func (id *Identity) Name() (string, time.Time) {
	s := id.cur.Load()
	if s == nil {
		return "", time.Time{}
	}
	return s.cert.Subject.CommonName, s.cert.NotAfter
}

// TLS returns the settings of a connection to the key node at host, a
// name or an address.
func (id *Identity) TLS(host string) *tls.Config {
	return &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS13,
		// The key node's certificate is checked below, against the root CA
		// this node holds at that moment, and against the newest node CA it
		// has seen. The library's own check has room for neither.
		InsecureSkipVerify: true,
		VerifyConnection:   func(cs tls.ConnectionState) error { return id.verify(cs, host) },
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			s := id.cur.Load()
			if s == nil {
				return nil, ErrNotEnrolled
			}
			return &s.tls, nil
		},
	}
}

func (id *Identity) verify(cs tls.ConnectionState, host string) error {
	s := id.cur.Load()
	if s == nil {
		return ErrNotEnrolled
	}
	ca, err := verifyServer(cs, host, s.anchor, id.now())
	if err != nil {
		return err
	}
	// A node CA is replaced once a year, or when its key may have been
	// stolen. A node that has seen the new one does not go back to the
	// old: whoever has the old key cannot play the key node to it.
	if ca.NotBefore.Before(s.ca.NotBefore) {
		return errors.New("identity: the key node shows a node CA that was replaced")
	}
	if ca.NotBefore.After(s.ca.NotBefore) {
		id.newer.Store(true)
	}
	return nil
}

// verifyServer checks the certificate of a key node against a root CA and
// the name it was reached by, and returns the node CA it comes from. The
// name is not taken from the connection: there it is empty when the key
// node is reached by an IP address, and then no name would be checked.
func verifyServer(cs tls.ConnectionState, host string, anchor *x509.Certificate, now time.Time) (*x509.Certificate, error) {
	if host == "" {
		return nil, errors.New("identity: the key node has to be named")
	}
	if len(cs.PeerCertificates) == 0 {
		return nil, errors.New("identity: the key node shows no certificate")
	}
	roots, between := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(anchor)
	for _, c := range cs.PeerCertificates[1:] {
		between.AddCert(c)
	}
	chains, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: between, DNSName: host, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	if err != nil {
		return nil, fmt.Errorf("identity: this is not the key node: %w", err)
	}
	for _, c := range chains {
		if len(c) == 3 {
			return c[1], nil
		}
	}
	return nil, errors.New("identity: the key node's certificate is not from a node CA")
}

// Enrolment is how a node gets its first certificate, or one in place of a
// revoked one.
type Enrolment struct {
	// Addresses of the key API, host:port. Where several key nodes work as
	// one, the one that leads is asked.
	Addresses []string
	Code      string // as it was shown at the key node
	Path      string // of the file that is written
	Now       func() time.Time
}

// Do asks for the certificate and writes the file. It returns the name the
// node was enrolled under and when the certificate ends.
func (e Enrolment) Do(ctx context.Context) (name string, until time.Time, err error) {
	path, now := e.Path, e.Now
	if now == nil {
		now = time.Now
	}
	none := time.Time{}
	code, err := ParseCode(e.Code)
	if err != nil {
		return "", none, err
	}
	if len(e.Addresses) == 0 {
		return "", none, errors.New("no address of the key API is given")
	}
	for _, address := range e.Addresses {
		if host, _, err := net.SplitHostPort(address); err != nil || host == "" {
			return "", none, fmt.Errorf("the key API address must be host:port, not %q", address)
		}
	}
	// Whether the file can be written is known before the code is used up,
	// and the service that may be running here does not write it meanwhile.
	if err := writable(path); err != nil {
		return "", none, err
	}
	release, err := lock(path)
	if err != nil {
		return "", none, err
	}
	defer release()
	key, csr, err := request()
	if err != nil {
		return "", none, err
	}
	settings := func(host string) *tls.Config {
		return &tls.Config{
			MinVersion: tls.VersionTLS13, ServerName: host, NextProtos: []string{EnrolProto},
			// There is no CA to go by yet, but the code says which ones it has
			// to be: the key node's certificate, that of the node CA and that of
			// the CA above it, and nothing else.
			InsecureSkipVerify: true,
			VerifyConnection: func(cs tls.ConnectionState) error {
				c := cs.PeerCertificates
				if len(c) != 3 || PrintCAs(c[1].Raw, c[2].Raw) != code.CAs {
					return errors.New("the code is not from this key node, or its node CA was replaced since; make another code")
				}
				if cs.NegotiatedProtocol != EnrolProto {
					return errors.New("the key node does not take enrolments now")
				}
				_, err := verifyServer(cs, host, c[2], now())
				return err
			},
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var conn net.Conn
	var errs []error
	for _, address := range e.Addresses {
		host, _, _ := net.SplitHostPort(address)
		// Nothing of the code goes out before the key node has shown that
		// it is the one the code is from.
		conn, err = (&tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: settings(host)}).DialContext(ctx, "tcp", address)
		if err == nil {
			break
		}
		errs = append(errs, fmt.Errorf("the key node at %s cannot be asked: %w", address, err))
	}
	if conn == nil {
		return "", none, fmt.Errorf("%w (it takes an enrolment only while a code is good, for an hour after \"kmsd node enroll\")", errors.Join(errs...))
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := json.NewEncoder(conn).Encode(EnrolRequest{Secret: code.Secret[:], CSR: csr}); err != nil {
		return "", none, fmt.Errorf("asking the key node: %w", err)
	}
	var ans EnrolAnswer
	if err := json.NewDecoder(io.LimitReader(conn, MaxMessage)).Decode(&ans); err != nil {
		return "", none, fmt.Errorf("the key node's answer cannot be read: %w", err)
	}
	if ans.Error != "" {
		return "", none, errors.New(ans.Error)
	}
	if PrintCAs(ans.CA, ans.Anchor) != code.CAs {
		return "", none, errors.New("the answer names other CAs than the code")
	}
	s, err := newState(key, ans.Issued)
	if err != nil {
		return "", none, err
	}
	if err := s.cert.CheckSignatureFrom(s.ca); err != nil {
		return "", none, fmt.Errorf("the certificate is not signed by the node CA: %w", err)
	}
	if err := s.save(path); err != nil {
		return "", none, fmt.Errorf("the certificate was issued and could not be kept: %w; make another code", err)
	}
	return s.cert.Subject.CommonName, s.cert.NotAfter, nil
}

func writable(path string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".node-*")
	if err != nil {
		return err
	}
	f.Close()
	return os.Remove(f.Name())
}

// Renewer asks the key node for the next certificate, under the one the
// node has.
type Renewer func(ctx context.Context, csr []byte) (Issued, error)

// When Run looks and how long it waits after a failure. The first two
// thirds of a certificate's life are left for it to work.
const (
	look  = 5 * time.Second
	again = 2 * time.Minute
)

// Run keeps the certificate from ending, and takes up a file that somebody
// else wrote: an enrolment. It returns when ctx is done.
func (id *Identity) Run(ctx context.Context, renew Renewer, logf func(string, ...any)) {
	tick := time.NewTicker(look)
	defer tick.Stop()
	for {
		id.Step(ctx, renew, logf)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Step does what is due, once. Run calls it again and again.
func (id *Identity) Step(ctx context.Context, renew Renewer, logf func(string, ...any)) {
	id.due = id.step(ctx, renew, logf, id.due)
}

// step does what is due and returns when to ask the key node again at the
// earliest.
func (id *Identity) step(ctx context.Context, renew Renewer, logf func(string, ...any), next time.Time) time.Time {
	say := func(format string, args ...any) {
		if s := fmt.Sprintf(format, args...); s != id.said {
			id.said = s
			logf("%s", s)
		}
	}
	s := id.cur.Load()
	fi, err := os.Stat(id.path)
	switch {
	case s == nil && errors.Is(err, os.ErrNotExist):
		say("this node is not enrolled at the key node; make a code there (kmsd node enroll NAME) and enter it here")
		return next
	case err == nil && (s == nil || !fi.ModTime().Equal(s.stamp)):
		read, err := load(id.path)
		if err != nil {
			say("the node's certificate: %v", err)
			break
		}
		s, next, id.rest = read, time.Time{}, time.Time{}
		id.use(s)
		say("the node's certificate: %s, until %s", s.cert.Subject.CommonName, s.cert.NotAfter.UTC().Format(time.DateTime))
	}
	if s == nil {
		return next
	}
	now := id.now()
	life := s.cert.NotAfter.Sub(s.cert.NotBefore)
	if early := now.Before(s.cert.NotBefore.Add(life/3)) || now.Before(id.rest); now.Before(next) || early && !id.newer.Load() {
		return next
	}
	next = now.Add(again)
	// Not while somebody enrolls this node: what they get counts, and the
	// next Step takes it up.
	release, err := lock(id.path)
	if err != nil {
		say("the node's certificate: %v", err)
		return next
	}
	defer release()
	if fi, err := os.Stat(id.path); err != nil || !fi.ModTime().Equal(s.stamp) {
		return time.Time{}
	}
	key, csr, err := request()
	if err != nil {
		say("the node's certificate: making a key: %v", err)
		return next
	}
	is, err := renew(ctx, csr)
	if err != nil {
		say("the node's certificate ends at %s and could not be renewed: %v", s.cert.NotAfter.UTC().Format(time.DateTime), err)
		return next
	}
	fresh, err := id.next(s, key, is)
	if err == nil {
		// On the disk first. With the first use of the new certificate the
		// old one is void.
		err = fresh.save(id.path)
	}
	if err != nil {
		say("the node's certificate: the new one cannot be used: %v", err)
		return next
	}
	id.use(fresh)
	say("the node's certificate: renewed, until %s", fresh.cert.NotAfter.UTC().Format(time.DateTime))
	// Not again before some time has passed here, whatever the clock says:
	// one that is hours ahead finds every new certificate old.
	id.rest = now.Add(fresh.cert.NotAfter.Sub(fresh.cert.NotBefore) / 12)
	return time.Time{}
}

// next checks a renewed certificate against what the node has.
func (id *Identity) next(s *state, key *ecdsa.PrivateKey, is Issued) (*state, error) {
	// The root CA stays the one of the enrolment.
	is.Anchor = s.anchor.Raw
	fresh, err := newState(key, is)
	switch {
	case err != nil:
		return nil, err
	case fresh.cert.Subject.CommonName != s.cert.Subject.CommonName:
		return nil, errors.New("it is for another node")
	case fresh.cert.CheckSignatureFrom(fresh.ca) != nil:
		return nil, errors.New("it is not signed by the node CA that came with it")
	case fresh.ca.NotBefore.Before(s.ca.NotBefore):
		return nil, errors.New("it is from a node CA that was replaced")
	}
	return fresh, nil
}

func (id *Identity) use(s *state) {
	id.newer.Store(false)
	id.cur.Store(s)
	if fn := id.changed.Load(); fn != nil {
		(*fn)()
	}
}

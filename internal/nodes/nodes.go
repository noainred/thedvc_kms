// Package nodes gives the nodes around a key node their certificates and
// decides, at every request, whether one is still good.
//
//	root CA      offline, or the company's own; signs the node CA
//	node CA      its key is a purpose key of the key node (kms.NodeCAKey)
//	node certs   24 hours, for the key node itself and for every node
//	             that calls it
//
// The key node is both who issues a node's certificate and who is shown
// it. So it does not go by a list of what was revoked: it knows the one
// certificate each node has now, and takes no other. A certificate made
// with a stolen CA key is not on record and opens nothing.
//
// A node renews its certificate long before it ends, with a new private
// key each time. From the first use of the new one the one before it is
// void. When a certificate that was replaced is used again, there are two
// holders of what should be one identity: the node's certificate was
// copied, and which of the two is the node cannot be told. Both are shut
// out until the node is enrolled again.
//
// A new node is enrolled with a code that is good once, for an hour. The
// code names the CA too, so that the node knows it is talking to the key
// node before it says anything.
//
// Not reviewed by an independent party yet.
package nodes

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// How long things last. 24 hours is the mockup's; the others are assumed
// values.
const (
	CertFor    = 24 * time.Hour  // a node's certificate
	RenewAfter = CertFor / 3     // when a new one is asked for
	CodeFor    = time.Hour       // an enrolment code
	backdate   = 5 * time.Minute // for a node whose clock is behind
	overlap    = time.Minute     // for requests under way while a node changes certificates
	backFor    = time.Hour       // after the key node was away, for nodes whose certificate ended meanwhile
	warnNode   = 6 * time.Hour   // left on a certificate that should have been renewed long ago
	warnCA     = 30 * 24 * time.Hour
	freshKept  = 4  // certificates issued and not used yet
	wrongCodes = 20 // recorded one by one while a code is open

	// How often a node may renew its certificate. Three times a day is what
	// it takes; more is a node whose clock is wrong, or one in other hands.
	renewGap  = time.Minute
	renewSpan = 12 * time.Hour // of the 24 a certificate lasts: it can never run out over this
	renewMost = 12             // in that time

	// How long a certificate that was replaced is remembered, so that
	// whoever comes with it is known to hold a copy.
	pastFor  = 30 * 24 * time.Hour
	pastKept = 100

	// Records an hour of certificates that are not good. A stolen key of
	// the node CA makes them without end.
	strayAlarms = 20
	strayOthers = 100

	restless  = time.Minute      // between two tries to make the key node's own certificate
	pause     = 5 * time.Minute  // without a Tick: the key node was away
	retryStep = 10 * time.Minute // between two tries to destroy a replaced key of the node CA
)

var (
	ErrNoCA     = errors.New("nodes: the node CA has no certificate yet")
	ErrRefused  = errors.New("nodes: this certificate is not good any more")
	ErrCode     = errors.New("nodes: the enrolment code is not good")
	ErrAudit    = errors.New("nodes: audit log unavailable")
	ErrInvalid  = kms.ErrInvalid
	ErrNotFound = kms.ErrNotFound
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)

// Keys is what the package needs of the key node's core.
type Keys interface {
	Status() kms.Status
	NodeCAPublic() (map[int][]byte, error)
	NodeCARequest(a kms.Actor, version int, subject string) ([]byte, error)
	SignNodeCert(a kms.Actor, version int, tmpl, issuer *x509.Certificate, pub *ecdsa.PublicKey) ([]byte, error)
	RotateKey(a kms.Actor, name string) (kms.KeyInfo, error)
	RetireNodeCA(a kms.Actor, before int) error
}

// What a Notice tells.
const (
	NoticeCode     = "code"     // an enrolment code was made
	NoticeEnrolled = "enrolled" // a node was enrolled with one
	NoticeRevoked  = "revoked"  // somebody revoked a node's certificate
	NoticeCopied   = "copied"   // a replaced certificate was used again; the node is shut out
	NoticeUnknown  = "unknown"  // a certificate the CA signed and the key node has no record of
	NoticeEnding   = "ending"   // a node has not renewed its certificate, which ends soon
	NoticeCA       = "ca"       // the node CA got a certificate
	NoticeRoot     = "ca-root"  // and one of another root CA: every node is shut out
	NoticeCAEnding = "ca-ending"
)

// Notice is something people are to hear of.
type Notice struct {
	What   string
	Node   string
	From   string // address it came from
	Reason string
	By     string
	At     time.Time
	Until  time.Time
}

// Config is what New needs.
type Config struct {
	Store *storage.Store
	Audit *audit.Log
	Keys  Keys
	// Names are the names and addresses nodes reach this key node by; the
	// first is its own name. They go into its certificate.
	Names []string
	// Listed says whether a name is that of a caller in the configuration.
	// Nobody else is enrolled: a certificate alone would open nothing.
	Listed func(name string) bool
	// Tell passes a notice on. It may be nil and must not block.
	Tell func(kms.Actor, Notice)
	Logf func(format string, args ...any)
	Now  func() time.Time // nil means time.Now
}

// Directory keeps the certificates. Its methods are safe for concurrent
// use.
type Directory struct {
	mu     sync.Mutex // held for every change
	store  *storage.Store
	log    *audit.Log
	keys   Keys
	names  []string
	listed func(string) bool
	tell   func(kms.Actor, Notice)
	logf   func(string, ...any)
	now    func() time.Time

	self    self
	tried   time.Time // when making the certificate in self failed
	why     error
	back    absence   // the last time the key node was away
	strays  strays    // what was said about certificates that are not good
	wrong   int       // wrong codes since the last one was made
	retired time.Time // when destroying a replaced key failed
}

// strays counts, for an hour, what was put on record about certificates
// that are not good: each once, by node and reason.
type strays struct {
	since          time.Time
	told           map[string]bool
	alarms, others int
}

// New opens the directory on the key node's store.
func New(cfg Config) (*Directory, error) {
	if cfg.Store == nil || cfg.Audit == nil || cfg.Keys == nil || cfg.Listed == nil {
		return nil, errors.New("nodes: a store, an audit log, keys and the list of callers are required")
	}
	if len(cfg.Names) == 0 || !nameRE.MatchString(cfg.Names[0]) {
		return nil, errors.New("nodes: the key node needs a name: lower-case letters, digits, dots and hyphens")
	}
	d := &Directory{store: cfg.Store, log: cfg.Audit, keys: cfg.Keys, names: cfg.Names, listed: cfg.Listed, tell: cfg.Tell, logf: cfg.Logf, now: cfg.Now}
	if d.tell == nil {
		d.tell = func(kms.Actor, Notice) {}
	}
	if d.logf == nil {
		d.logf = func(string, ...any) {}
	}
	if d.now == nil {
		d.now = time.Now
	}
	return d, nil
}

// authority is a certificate of the node CA, by the version of its key.
type authority struct {
	Version int       `json:"version"`
	Cert    []byte    `json:"cert"`   // of the node CA
	Anchor  []byte    `json:"anchor"` // of the CA above it, which the nodes hold on to
	At      time.Time `json:"at"`
	Warned  bool      `json:"warned,omitempty"` // its end was announced

	cert, anchor *x509.Certificate
}

// node is what is kept of one node.
type node struct {
	Name  string    `json:"name"`
	Added time.Time `json:"added"`
	Code  *code     `json:"code,omitempty"`
	// Cert is the certificate in use. Fresh are the ones issued since that
	// the node has not used yet: an answer can get lost on its way. The
	// first one used takes the place of all others.
	Cert  *cert  `json:"cert,omitempty"`
	Fresh []cert `json:"fresh,omitempty"`
	// Past are those that were replaced, kept to tell a copy by.
	Past    []cert   `json:"past,omitempty"`
	Revoked *revoked `json:"revoked,omitempty"`
	Warned  string   `json:"warned,omitempty"` // serial of the certificate whose end was announced
}

type code struct {
	Key   string    `json:"key"` // SHA-256 of the secret in it
	Until time.Time `json:"until"`
	By    string    `json:"by,omitempty"` // who approved it
}

type cert struct {
	// Line counts the enrolments of a node. Certificates renewed one from
	// another have the same.
	Line     int       `json:"line"`
	Serial   string    `json:"serial"`
	Print    string    `json:"print"` // SHA-256 of the certificate
	From     time.Time `json:"from"`
	Until    time.Time `json:"until"`
	Used     time.Time `json:"used,omitzero"`     // first
	Replaced time.Time `json:"replaced,omitzero"` // when another came into use
}

type revoked struct {
	At     time.Time `json:"at"`
	By     string    `json:"by"`
	Reason string    `json:"reason"`
	Serial string    `json:"serial,omitempty"`
}

const (
	keyNode  = "node/"
	keyCA    = "ca/"
	keyAlive = "alive"
)

func get[T any](tx *storage.Tx, key string) (*T, error) {
	raw := tx.Get(storage.BucketNodes, key)
	if raw == nil {
		return nil, ErrNotFound
	}
	v := new(T)
	if err := json.Unmarshal(raw, v); err != nil {
		return nil, fmt.Errorf("nodes: stored %s is unreadable: %w", key, err)
	}
	return v, nil
}

func put(tx *storage.Tx, key string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return tx.Put(storage.BucketNodes, key, raw)
}

func each[T any](tx *storage.Tx, prefix string, fn func(v *T) error) error {
	var all []*T
	if err := tx.ForEach(storage.BucketNodes, func(key string, raw []byte) error {
		if !strings.HasPrefix(key, prefix) {
			return nil
		}
		v := new(T)
		if err := json.Unmarshal(raw, v); err != nil {
			return fmt.Errorf("nodes: stored %s is unreadable: %w", key, err)
		}
		all = append(all, v)
		return nil
	}); err != nil {
		return err
	}
	for _, v := range all {
		if err := fn(v); err != nil {
			return err
		}
	}
	return nil
}

// outcome is how a change ended, for the audit log and the caller.
type outcome struct {
	action string
	target string
	detail map[string]string
	result error // what the caller gets although the change is kept
	notice *Notice
}

// change runs fn in one store transaction and writes its outcome to the
// audit log before it is committed. Without the record nothing changes.
func (d *Directory) change(a kms.Actor, fn func(tx *storage.Tx) (outcome, error)) error {
	var out outcome
	recorded := false
	err := d.store.Update(func(tx *storage.Tx) error {
		var err error
		if out, err = fn(tx); err != nil {
			return err
		}
		ev := audit.Event{Actor: a.Name, Source: a.Source, Action: out.action, Target: out.target, Outcome: audit.OutcomeOK, Detail: out.detail}
		if out.result != nil {
			ev.Outcome = audit.OutcomeDenied
		}
		if _, err := d.log.Append(ev); err != nil {
			return fmt.Errorf("%w: %v", ErrAudit, err)
		}
		recorded = true
		return nil
	})
	if err != nil {
		if recorded {
			d.log.Append(audit.Event{Actor: a.Name, Source: a.Source, Action: storage.Undone(out.action, err), Target: out.target,
				Outcome: audit.OutcomeError, Detail: map[string]string{"error": err.Error()}})
		}
		return err
	}
	if out.notice != nil {
		d.tell(a, *out.notice)
	}
	return out.result
}

// ready says why no certificate can be signed now, if so.
func (d *Directory) ready() error {
	st := d.keys.Status()
	switch {
	case !st.Initialized:
		return kms.ErrNotInitialized
	case st.Sealed:
		return kms.ErrSealed
	}
	return nil
}

// authorities returns the certificates of the node CA, the latest first.
func (d *Directory) authorities() ([]*authority, error) {
	var out []*authority
	err := d.store.View(func(tx *storage.Tx) error {
		return each(tx, keyCA, func(v *authority) error {
			var err error
			if v.cert, err = x509.ParseCertificate(v.Cert); err != nil {
				return fmt.Errorf("nodes: a stored certificate of the node CA is unreadable: %w", err)
			}
			if v.anchor, err = x509.ParseCertificate(v.Anchor); err != nil {
				return fmt.Errorf("nodes: a stored certificate of the root CA is unreadable: %w", err)
			}
			out = append(out, v)
			return nil
		})
	})
	sort.Slice(out, func(i, j int) bool { return out[i].cert.NotBefore.After(out[j].cert.NotBefore) })
	return out, err
}

// authority returns the certificate the node CA signs under now.
func (d *Directory) authority() (*authority, error) {
	all, err := d.authorities()
	if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return nil, ErrNoCA
	}
	if now := d.now(); now.After(all[0].cert.NotAfter) {
		return nil, fmt.Errorf("%w: the last one ended on %s", ErrNoCA, all[0].cert.NotAfter.UTC().Format(time.DateOnly))
	}
	return all[0], nil
}

// issue signs a certificate. Nothing is on record yet: the caller stores
// it, or throws it away.
func (d *Directory) issue(a kms.Actor, ca *authority, name string, pub *ecdsa.PublicKey, server bool) (*x509.Certificate, error) {
	serial := make([]byte, 16)
	if _, err := rand.Read(serial); err != nil {
		return nil, err
	}
	serial[0] = serial[0]&0x7f | 0x40 // positive, and always as long
	now := d.now().UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(serial),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    now.Add(-backdate), NotAfter: now.Add(CertFor),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames, tmpl.IPAddresses = alt(d.names)
	}
	if tmpl.NotAfter.After(ca.cert.NotAfter) {
		tmpl.NotAfter = ca.cert.NotAfter
	}
	der, err := d.keys.SignNodeCert(a, ca.Version, tmpl, ca.cert, pub)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func printOf(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func serialOf(c *x509.Certificate) string { return hex.EncodeToString(c.SerialNumber.Bytes()) }

// requested reads the public key out of a certificate request and checks
// that whoever sends it holds the private one. The name in it counts for
// nothing.
func requested(der []byte) (*ecdsa.PublicKey, error) {
	req, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, invalid("the certificate request cannot be read")
	}
	if err := req.CheckSignature(); err != nil {
		return nil, invalid("the certificate request is not signed with its own key")
	}
	pub, ok := req.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, invalid("a node's key is an ECDSA key on P-256")
	}
	return pub, nil
}

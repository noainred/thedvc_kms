// Package kmstest runs a whole key node inside a test: store, audit log,
// keys, the account directory, the mailer with a mail server to talk to,
// and the key API on a TLS 1.3 listener that wants client certificates.
// A test of anything that calls the key node runs against the real one.
package kmstest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/mailer"
	"github.com/noainred/thedvc_kms/internal/mailer/mailtest"
	"github.com/noainred/thedvc_kms/internal/nodes"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// Domain is the company mail domain of the test key node.
const Domain = "corp.example"

// Node is a running key node.
type Node struct {
	t *testing.T
	// Addr is the key API, CAFile the node CA.
	Addr, CAFile string
	// Dir holds the data files: kms.db and audit.log.
	Dir string
	// Shares are the key shares, any 3 of which unseal it.
	Shares [][]byte

	Core      *kms.Core
	Directory *account.Directory
	Mail      *mailtest.Server
	Nodes     *nodes.Directory // nil unless the key node certifies its callers

	store  *storage.Store
	srv    *api.Server
	signed int // certificates for the node CA
	mu     sync.Mutex
	clock  time.Time
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	serial int64
	uris   map[string]string // the OTP address of each activated account
	pass   map[string]string // and its password
	read   int               // how many mails WaitMail has gone past
}

// Admin is the actor of what a test does at the key node itself.
var Admin = kms.Actor{Name: "local-admin", Source: "test"}

// Start runs a key node that lists the given callers. It is initialized
// and unsealed, and has no accounts yet.
func Start(t *testing.T, clients ...api.Client) *Node {
	t.Helper()
	return start(t, false, clients)
}

func start(t *testing.T, issuing bool, clients []api.Client) *Node {
	t.Helper()
	n := &Node{t: t, Dir: t.TempDir(), clock: time.Now().UTC().Truncate(time.Second), serial: 1, uris: map[string]string{}, pass: map[string]string{}}
	store, err := storage.Open(filepath.Join(n.Dir, "kms.db"))
	if err != nil {
		t.Fatal(err)
	}
	n.store = store
	t.Cleanup(func() { store.Close() })
	log, err := audit.Open(filepath.Join(n.Dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	t.Cleanup(func() {
		// An answer does not say why something was refused; the log does.
		if raw, err := os.ReadFile(filepath.Join(n.Dir, "audit.log")); t.Failed() && err == nil {
			lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
			t.Logf("the end of the audit log:\n%s", strings.Join(lines[max(0, len(lines)-12):], "\n"))
		}
	})
	if n.Core, err = kms.New(kms.Config{Store: store, Audit: log, Region: "kr"}); err != nil {
		t.Fatal(err)
	}
	if n.Shares, err = n.Core.Init(Admin, 5, 3); err != nil {
		t.Fatal(err)
	}
	for _, s := range n.Shares[:3] {
		if _, err := n.Core.Unseal(Admin, bytes.Clone(s)); err != nil {
			t.Fatal(err)
		}
	}

	n.Mail = &mailtest.Server{StartTLS: true}
	mailAddr, mailCA := mailtest.Start(t, n.Mail)
	mails, err := mailer.New(mailer.Config{Server: mailAddr, CAFile: mailCA, From: "dvc-gate@" + Domain,
		Contact: "보안팀(내선 1234)", Audit: log, Logf: t.Logf,
		Report: func(m account.Mail, state string, tries int) { n.Directory.MailReport(m, state, tries) }})
	if err != nil {
		t.Fatal(err)
	}
	n.Directory, err = account.New(account.Config{Store: store, Audit: log, Keys: n.Core, Mail: mails,
		Domains: []string{Domain}, Now: n.Now})
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); mails.Run(ctx) }()
	t.Cleanup(func() { stop(); <-done })

	n.newCA()
	srv, err := api.New(n.Core, clients, api.Hardening{})
	if err != nil {
		t.Fatal(err)
	}
	srv.SetAccounts(n.Directory)
	n.srv = srv
	hs := &http.Server{ReadHeaderTimeout: 5 * time.Second, ErrorLog: nil}
	var tlsCfg *tls.Config
	if issuing {
		n.issuing(store, log, clients)
		srv.SetNodes(n.Nodes)
		tlsCfg, hs.TLSNextProto = n.Nodes.TLS(), n.Nodes.Protocols()
	} else {
		certFile, keyFile := n.issue("kms-kr-01", x509.ExtKeyUsageServerAuth)
		if tlsCfg, err = api.TLSConfig(certFile, keyFile, n.CAFile); err != nil {
			t.Fatal(err)
		}
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	n.Addr = ln.Addr().String()
	hs.Handler = srv.NetworkHandler()
	go hs.Serve(ln)
	t.Cleanup(func() { hs.Close() })
	return n
}

// Now is the key node's clock. It stands still unless a test moves it.
func (n *Node) Now() time.Time {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.clock
}

// Advance moves the key node's clock on.
func (n *Node) Advance(d time.Duration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.clock = n.clock.Add(d)
}

func (n *Node) newKey() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		n.t.Fatal(err)
	}
	return k
}

func (n *Node) writePEM(name, typ string, der []byte) string {
	path := filepath.Join(n.Dir, name)
	// A file written again gets its mode anew, whatever a test did to it.
	os.Remove(path)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		n.t.Fatal(err)
	}
	return path
}

func (n *Node) newCA() {
	n.caKey = n.newKey()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "node-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(5, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &n.caKey.PublicKey, n.caKey)
	if err != nil {
		n.t.Fatal(err)
	}
	n.caCert, _ = x509.ParseCertificate(der)
	n.CAFile = n.writePEM("ca.pem", "CERTIFICATE", der)
}

func (n *Node) issue(name string, usage x509.ExtKeyUsage) (certFile, keyFile string) {
	n.mu.Lock()
	n.serial++
	serial := n.serial
	n.mu.Unlock()
	key := n.newKey()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, n.caCert, &key.PublicKey, n.caKey)
	if err != nil {
		n.t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		n.t.Fatal(err)
	}
	return n.writePEM(name+".pem", "CERTIFICATE", der), n.writePEM(name+".key", "EC PRIVATE KEY", keyDER)
}

// ClientCert writes a client certificate in the given name, signed by
// the node CA, and returns its files.
func (n *Node) ClientCert(name string) (certFile, keyFile string) {
	n.t.Helper()
	return n.issue(name, x509.ExtKeyUsageClientAuth)
}

// ServerCert writes a server certificate for 127.0.0.1 in the given
// name, signed by the node CA, and returns its files.
func (n *Node) ServerCert(name string) (certFile, keyFile string) {
	n.t.Helper()
	return n.issue(name, x509.ExtKeyUsageServerAuth)
}

// OtherCA writes a client certificate in the given name signed by a CA
// the key node does not know.
func (n *Node) OtherCA(name string) (certFile, keyFile string) {
	n.t.Helper()
	other := &Node{t: n.t, Dir: n.t.TempDir(), serial: 1}
	other.newCA()
	return other.issue(name, x509.ExtKeyUsageClientAuth)
}

// OTP is RFC 6238, written out apart from the key node's own: the six
// digits an authenticator app holding the seed of uri shows at the time
// at.
func OTP(t *testing.T, uri string, at time.Time) string {
	t.Helper()
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(u.Query().Get("secret"))
	if err != nil || len(seed) == 0 {
		t.Fatalf("no seed in the OTP address: %v", err)
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(at.Unix()/30))
	mac := hmac.New(sha1.New, seed)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1000000)
}

// WaitMail waits for a mail to the address whose text matches the
// pattern, and returns the pattern's last group (or the whole match).
// It looks only at mails that came after the one it returned last, so a
// test that asks for a code again gets the new one. It is for one
// goroutine.
func (n *Node) WaitMail(to, pattern string) string {
	n.t.Helper()
	re := regexp.MustCompile(pattern)
	deadline := time.Now().Add(10 * time.Second)
	for {
		mails := n.Mail.Mails()
		for i := n.read; i < len(mails); i++ {
			head, body, err := mailtest.Read(mails[i])
			if err != nil {
				n.t.Fatal(err)
			}
			if !strings.Contains(head["To"], to) {
				continue
			}
			if m := re.FindStringSubmatch(head["Subject"] + "\n" + body); m != nil {
				n.read = i + 1
				return m[len(m)-1]
			}
		}
		if time.Now().After(deadline) {
			n.t.Fatalf("no mail to %s matching %s", to, pattern)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// ActivationCodeRE finds the activation code in the text of a mail.
const ActivationCodeRE = `([A-Z0-9]{5}(?:-[A-Z0-9]{5}){4})`

// Approvers registers the first administrators (three approvers, one of
// them the auditor) and activates them, as the installation does.
func (n *Node) Approvers() []string {
	n.t.Helper()
	admins := []account.Admin{
		{Name: "정감사", Email: "jung.ciso@" + Domain, Phone: "02-555-0101", IP: "10.20.1.11", Roles: []string{account.RoleAuditor}, Approver: true},
		{Name: "박보안", Email: "park.sec@" + Domain, Phone: "02-555-0102", IP: "10.20.1.12", Roles: []string{account.RoleSecurity, account.RoleKeyAdmin}, Approver: true},
		{Name: "김운영", Email: "kim.storage@" + Domain, Phone: "02-555-0103", IP: "10.20.1.13", Roles: []string{account.RoleUser, account.RoleOperator}, Approver: true},
	}
	if err := n.Directory.Bootstrap(Admin, admins); err != nil {
		n.t.Fatal(err)
	}
	var emails []string
	for i, a := range admins {
		code := n.WaitMail(a.Email, ActivationCodeRE)
		act, err := n.Directory.ActivationStart(Admin, code)
		if err != nil {
			n.t.Fatal(err)
		}
		if _, err := n.Directory.ActivationFinish(Admin, code, fmt.Sprintf("Admin-Pass-%d!x", i), OTP(n.t, act.URI, n.Now())); err != nil {
			n.t.Fatal(err)
		}
		n.mu.Lock()
		n.uris[a.Email], n.pass[a.Email] = act.URI, fmt.Sprintf("Admin-Pass-%d!x", i)
		n.mu.Unlock()
		emails = append(emails, a.Email)
	}
	return emails
}

// Approve has the approver approve the request, with a fresh OTP.
func (n *Node) Approve(id, approver string) {
	n.t.Helper()
	// An OTP is good once: move to a step the approver has not used.
	n.Advance(30 * time.Second)
	n.mu.Lock()
	uri := n.uris[approver]
	n.mu.Unlock()
	if uri == "" {
		n.t.Fatalf("%s is not an activated approver of this test", approver)
	}
	if _, err := n.Directory.Approve(Admin, id, approver, OTP(n.t, uri, n.Now())); err != nil {
		n.t.Fatal(err)
	}
}

// Password is the password of an account this fixture activated.
func (n *Node) Password(email string) string {
	n.t.Helper()
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.pass[email] == "" {
		n.t.Fatalf("%s is not an account this test activated", email)
	}
	return n.pass[email]
}

// NextOTP is what the authenticator app of an activated account shows
// at the next step. The clock is moved there: an OTP is good once, so
// each one asked for is new.
func (n *Node) NextOTP(email string) string {
	n.t.Helper()
	n.Advance(30 * time.Second)
	n.mu.Lock()
	uri := n.uris[email]
	n.mu.Unlock()
	if uri == "" {
		n.t.Fatalf("%s is not an account this test activated", email)
	}
	return OTP(n.t, uri, n.Now())
}

// Apply files an application and proves its mail address, as a person
// does at the portal. It returns the number of the application.
func (n *Node) Apply(app account.Application) string {
	n.t.Helper()
	handle, err := n.Directory.Signup(Admin, app)
	if err != nil {
		n.t.Fatal(err)
	}
	rc, err := n.Directory.VerifyEmail(Admin, handle, n.WaitMail(app.Email, `인증번호 · (\d{6})`))
	if err != nil {
		n.t.Fatal(err)
	}
	return rc.ID
}

// Activate sets the password and the OTP of an account whose
// application was approved, with the activation code it was mailed.
func (n *Node) Activate(email, password string) {
	n.t.Helper()
	code := n.WaitMail(email, ActivationCodeRE)
	act, err := n.Directory.ActivationStart(Admin, code)
	if err != nil {
		n.t.Fatal(err)
	}
	if _, err := n.Directory.ActivationFinish(Admin, code, password, OTP(n.t, act.URI, n.Now())); err != nil {
		n.t.Fatal(err)
	}
	n.mu.Lock()
	n.uris[email], n.pass[email] = act.URI, password
	n.mu.Unlock()
}

// UseOTP tells the fixture that an account registered another OTP app.
func (n *Node) UseOTP(email, uri string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.uris[email] = uri
}

// Audit returns the audit log as it is on disk.
func (n *Node) Audit() string {
	n.t.Helper()
	raw, err := os.ReadFile(filepath.Join(n.Dir, "audit.log"))
	if err != nil {
		n.t.Fatal(err)
	}
	return string(raw)
}

// Confirm has new keys confirmed by c before they count.
func (n *Node) Confirm(c storage.Confirmer) {
	n.t.Helper()
	n.store.SetConfirmer(c)
	if err := n.store.Update(func(tx *storage.Tx) error { _, err := tx.KeepJournal(true); return err }); err != nil {
		n.t.Fatal(err)
	}
}

// SetRecovery gives the key node a way to a recovery server.
func (n *Node) SetRecovery(r api.Recovery) { n.srv.SetRecovery(r) }

// SetCluster gives the key node others it works with.
func (n *Node) SetCluster(c api.Cluster) { n.srv.SetCluster(c) }

// FollowerHandler is what its local admin socket answers while another one
// leads.
func (n *Node) FollowerHandler(leader func() string) http.Handler {
	return n.srv.FollowerHandler(leader)
}

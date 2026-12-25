package nodes

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/identity"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

var admin = kms.Actor{Name: "local-admin", Source: "admin socket"}

// root is a CA above the node CA, as an administrator has it offline.
type root struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	return n
}

func sign(t testing.TB, tmpl, by *x509.Certificate, pub any, key any) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, by, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newRoot(t testing.TB, name string, at time.Time) root {
	t.Helper()
	k := newKey(t)
	tmpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: name}, NotBefore: at.Add(-time.Hour), NotAfter: at.AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	return root{k, sign(t, tmpl, tmpl, &k.PublicKey, k)}
}

func (r root) pem() []byte { return pemOf(r.cert) }

func pemOf(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// certify signs the request of a node CA; edit changes what it signs.
func (r root) certify(t testing.TB, request []byte, at time.Time, edit func(*x509.Certificate)) []byte {
	t.Helper()
	b, _ := pem.Decode(request)
	req, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: serial(), Subject: req.Subject, NotBefore: at.Add(-time.Minute), NotAfter: at.AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign}
	if edit != nil {
		edit(tmpl)
	}
	return pemOf(sign(t, tmpl, r.cert, req.PublicKey, r.key))
}

// rig is a key node, as far as its nodes are concerned: with a real core,
// a real store and a real TLS listener.
type rig struct {
	t      *testing.T
	dir    string
	store  *storage.Store
	log    *audit.Log
	core   *kms.Core
	d      *Directory
	shares [][]byte
	root   root
	names  []string
	addr   string

	mu      sync.Mutex
	clock   time.Time
	notices []Notice
	listed  map[string]bool
	logs    []string
}

func (r *rig) now() time.Time { r.mu.Lock(); defer r.mu.Unlock(); return r.clock }

func (r *rig) tick(d time.Duration) { r.mu.Lock(); defer r.mu.Unlock(); r.clock = r.clock.Add(d) }

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, dir: t.TempDir(), clock: time.Now().UTC().Truncate(time.Second), names: []string{"kms-kr.corp.example", "127.0.0.1"},
		listed: map[string]bool{"gate-kr-01": true, "gate-kr-01-fw": true, "portal-kr-01": true}}
	r.root = newRoot(t, "corp root", r.clock)
	r.open()
	var err error
	if r.shares, err = r.core.Init(admin, 3, 2); err != nil {
		t.Fatal(err)
	}
	r.unseal()
	return r
}

func (r *rig) open() {
	r.t.Helper()
	var err error
	if r.store, err = storage.Open(filepath.Join(r.dir, "kms.db")); err != nil {
		r.t.Fatal(err)
	}
	if r.log, err = audit.Open(filepath.Join(r.dir, "audit.log")); err != nil {
		r.t.Fatal(err)
	}
	if r.core, err = kms.New(kms.Config{Store: r.store, Audit: r.log, Region: "kr", Now: r.now}); err != nil {
		r.t.Fatal(err)
	}
	r.d, err = New(Config{Store: r.store, Audit: r.log, Keys: r.core, Names: r.names, Now: r.now,
		Listed: func(n string) bool { r.mu.Lock(); defer r.mu.Unlock(); return r.listed[n] },
		Tell:   func(_ kms.Actor, n Notice) { r.mu.Lock(); defer r.mu.Unlock(); r.notices = append(r.notices, n) },
		Logf: func(f string, a ...any) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.logs = append(r.logs, fmt.Sprintf(f, a...))
		}})
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(r.close)
}

func (r *rig) close() { r.core.Seal(kms.System); r.log.Close(); r.store.Close() }

func (r *rig) unseal() {
	r.t.Helper()
	for _, s := range r.shares[:2] {
		if _, err := r.core.Unseal(admin, s); err != nil {
			r.t.Fatal(err)
		}
	}
}

// install gives the node CA its certificate.
func (r *rig) install(fresh bool) *Authority {
	r.t.Helper()
	req, _, err := r.d.Request(admin, fresh)
	if err != nil {
		r.t.Fatal(err)
	}
	a, err := r.d.Install(admin, r.root.certify(r.t, req, r.now(), nil), r.root.pem(), false, "")
	if err != nil {
		r.t.Fatal(err)
	}
	return a
}

func ready(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	r.install(false)
	return r
}

// serve starts the key API: it answers with the name of the caller, and
// renews.
func (r *rig) serve() {
	r.t.Helper()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		r.t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /who", func(w http.ResponseWriter, q *http.Request) {
		who, err := r.d.Check(kms.Actor{Source: q.RemoteAddr}, q.TLS.PeerCertificates[0])
		if err != nil || who.RenewOnly {
			http.Error(w, fmt.Sprint(err), http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, who.Name)
	})
	mux.HandleFunc("POST /renew", func(w http.ResponseWriter, q *http.Request) {
		a := kms.Actor{Source: q.RemoteAddr}
		who, err := r.d.Check(a, q.TLS.PeerCertificates[0])
		if err == nil {
			a.Name = who.Name
			csr, _ := io.ReadAll(q.Body)
			var is identity.Issued
			if is, err = r.d.Renew(a, who, csr); err == nil {
				json.NewEncoder(w).Encode(is)
				return
			}
		}
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
	})
	srv := &http.Server{Handler: mux, TLSNextProto: r.d.Protocols(), ErrorLog: log.New(io.Discard, "", 0)}
	go srv.Serve(tls.NewListener(raw, r.d.TLS()))
	r.t.Cleanup(func() { srv.Close() })
	r.addr = raw.Addr().String()
}

// peer is a node with a file of its own.
type peer struct {
	r    *rig
	path string
	id   *identity.Identity
	http *http.Client
}

func (r *rig) peer(path string) *peer {
	r.t.Helper()
	p := &peer{r: r, path: path}
	var err error
	if p.id, err = identity.Open(path); err != nil {
		r.t.Fatal(err)
	}
	p.id.SetClock(r.now)
	tr := &http.Transport{TLSClientConfig: p.id.TLS("127.0.0.1"), ForceAttemptHTTP2: true}
	p.id.OnChange(tr.CloseIdleConnections)
	p.http = &http.Client{Transport: tr, Timeout: 5 * time.Second}
	r.t.Cleanup(tr.CloseIdleConnections)
	return p
}

func (p *peer) who() (string, error) {
	p.http.CloseIdleConnections()
	resp, err := p.http.Get("https://" + p.r.addr + "/who")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return "", errors.New(strings.TrimSpace(string(b)))
	}
	return string(b), nil
}

func (p *peer) renew(ctx context.Context, csr []byte) (is identity.Issued, err error) {
	req, _ := http.NewRequestWithContext(ctx, "POST", (&url.URL{Scheme: "https", Host: p.r.addr, Path: "/renew"}).String(), strings.NewReader(string(csr)))
	resp, err := p.http.Do(req)
	if err != nil {
		return is, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		return is, errors.New(strings.TrimSpace(string(b)))
	}
	return is, json.NewDecoder(resp.Body).Decode(&is)
}

// step lets the node look after its certificate once.
func (p *peer) step() { p.id.Step(p.r.t.Context(), p.renew, p.r.d.logf) }

func (p *peer) good() {
	p.r.t.Helper()
	if name, err := p.who(); err != nil || name == "" {
		p.r.t.Fatalf("the node is refused: %v\n%s", err, strings.Join(p.r.logs, "\n"))
	}
}

func (p *peer) refused(why string) {
	p.r.t.Helper()
	if name, err := p.who(); err == nil {
		p.r.t.Fatalf("%s: the node got in as %q", why, name)
	}
}

func (r *rig) enroll(name string) *peer {
	r.t.Helper()
	code, _, err := r.d.NewCode(admin, name, "new node", "jung.ciso@corp.example")
	if err != nil {
		r.t.Fatal(err)
	}
	dir := r.t.TempDir()
	path := filepath.Join(dir, "node.pem")
	got, _, err := identity.Enrolment{Addresses: []string{r.addr}, Code: code.String(), Path: path, Now: r.now}.Do(r.t.Context())
	if err != nil || got != name {
		r.t.Fatalf("enrolled as %q: %v", got, err)
	}
	return r.peer(path)
}

func (r *rig) notice(what string) Notice {
	r.t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	i := slices.IndexFunc(r.notices, func(n Notice) bool { return n.What == what })
	if i < 0 {
		r.t.Fatalf("nobody was told of %q: %+v", what, r.notices)
	}
	n := r.notices[i]
	r.notices = nil
	return n
}

func (r *rig) quiet() {
	r.t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.notices) != 0 {
		r.t.Fatalf("people were told of %+v", r.notices)
	}
}

func (r *rig) forget() { r.mu.Lock(); defer r.mu.Unlock(); r.notices = nil }

func (r *rig) audit() string {
	r.t.Helper()
	b, err := os.ReadFile(filepath.Join(r.dir, "audit.log"))
	if err != nil {
		r.t.Fatal(err)
	}
	return string(b)
}

func (r *rig) audited(parts ...string) {
	r.t.Helper()
	log := r.audit()
	for _, p := range parts {
		if !strings.Contains(log, p) {
			r.t.Errorf("not on record: %s", p)
		}
	}
}

func want(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("got %v, want %v", err, target)
	}
}

// From the first code to the renewal, over real connections.
func TestTheLifeOfANode(t *testing.T) {
	r := ready(t)
	r.serve()
	r.forget()
	p := r.enroll("gate-kr-01")
	n := r.notice(NoticeEnrolled)
	if n.Node != "gate-kr-01" || n.By != "jung.ciso@corp.example" || n.From == "" || !n.Until.Equal(r.now().Add(CertFor)) {
		t.Fatalf("notice: %+v", n)
	}
	if name, err := p.who(); err != nil || name != "gate-kr-01" {
		t.Fatalf("%q %v", name, err)
	}
	// Nothing to do for the first third of its life.
	_, first := p.id.Name()
	r.tick(RenewAfter - time.Hour)
	p.step()
	if _, until := p.id.Name(); until != first {
		t.Fatal("renewed too early")
	}
	r.tick(time.Hour + time.Minute)
	p.step()
	if _, until := p.id.Name(); !until.After(first) {
		t.Fatalf("not renewed: %s", strings.Join(r.logs, "\n"))
	}
	p.good()
	// Days later, with nobody doing anything.
	for i := 0; i < 20; i++ {
		r.tick(RenewAfter + time.Minute)
		p.step()
		p.good()
	}
	r.quiet()
	o, err := r.d.List()
	if err != nil || len(o.Nodes) != 1 || o.Nodes[0].State != StateGood || !o.Nodes[0].Listed || o.CA == nil || o.Until.IsZero() {
		t.Fatalf("%+v %v", o, err)
	}
	r.audited(`"action":"node.code"`, `"action":"node.enroll","target":"gate-kr-01","outcome":"ok"`, `"action":"node.cert.renew"`, `"action":"node.cert.use"`, `"approved_by":"jung.ciso@corp.example"`)
	// The file is the node's own.
	if fi, err := os.Stat(p.path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}
}

// The code opens the door once, for an hour, to one node.
func TestCodes(t *testing.T) {
	r := ready(t)
	r.serve()
	join := func(text string) error {
		_, _, err := identity.Enrolment{Addresses: []string{r.addr}, Code: text, Path: filepath.Join(t.TempDir(), "node.pem"), Now: r.now}.Do(t.Context())
		return err
	}
	closed := func(what, text string) {
		t.Helper()
		if err := join(text); err == nil {
			t.Fatalf("%s: a node was enrolled", what)
		}
	}
	made := func() identity.Code {
		t.Helper()
		c, until, err := r.d.NewCode(admin, " Gate-KR-01 ", "x", "")
		if err != nil || !until.Equal(r.now().Add(CodeFor)) {
			t.Fatal(err)
		}
		return c
	}
	for name, c := range map[string]string{"not in the list": "gate-us-01", "nonsense": "a b", "empty": "", "a path": "../x", "too long": strings.Repeat("a", 64)} {
		if _, _, err := r.d.NewCode(admin, c, "x", ""); !errors.Is(err, ErrInvalid) {
			t.Errorf("a code for %s: %v", name, err)
		}
	}

	var never identity.Code
	never.CAs = [32]byte{1}
	closed("nobody made a code", never.String())
	first := made()
	second := made()
	closed("a code that was replaced", first.String())
	wrong := second
	wrong.Secret[0] ^= 1
	closed("a wrong secret", wrong.String())
	other := second
	other.CAs[0] ^= 1
	if err := join(other.String()); err == nil || !strings.Contains(err.Error(), "not from this key node") {
		t.Fatalf("a code that names another CA: %v", err)
	}
	if err := join(second.String()); err != nil {
		t.Fatal(err)
	}
	closed("a code that was used", second.String())
	r.audited(`"action":"node.enroll","outcome":"denied","detail":{"reason":"wrong code"}`)
	late := made()
	r.tick(CodeFor + time.Second)
	closed("an hour later", late.String())

	// The configuration changed since the code was made.
	c := made()
	r.mu.Lock()
	r.listed["gate-kr-01"] = false
	r.mu.Unlock()
	if err := join(c.String()); err == nil || !strings.Contains(err.Error(), "no longer a caller") {
		t.Fatalf("a node that is not in the list: %v", err)
	}
	r.mu.Lock()
	r.listed["gate-kr-01"] = true
	r.mu.Unlock()

	// Sealed, there is no key to sign with.
	r.core.Seal(admin)
	_, _, err := r.d.NewCode(admin, "gate-kr-01", "x", "")
	want(t, err, kms.ErrSealed)

	if strings.Contains(r.audit(), second.String()) || strings.Contains(fmt.Sprintf("%#v", second), "Secret") {
		t.Fatal("a code is in a log")
	}
}

// Two that come with the same code at once: one gets in.
func TestOneCodeOneNode(t *testing.T) {
	r := ready(t)
	c, _, err := r.d.NewCode(admin, "gate-kr-01", "x", "")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var got [8]error
	for i := range got {
		_, csr := csrFor(t)
		wg.Go(func() { _, got[i] = r.d.enroll(kms.Actor{Name: "(new node)"}, c.Secret[:], csr) })
	}
	wg.Wait()
	in := 0
	for _, err := range got {
		if err == nil {
			in++
		} else if !errors.Is(err, ErrCode) {
			t.Error(err)
		}
	}
	if in != 1 {
		t.Fatalf("%d nodes were enrolled with one code", in)
	}
}

func csrFor(t testing.TB) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	k := newKey(t)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "portal-kr-01"}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return k, csr
}

// Trying codes does not fill the log, and is on record.
func TestWrongCodesAreCounted(t *testing.T) {
	r := ready(t)
	_, csr := csrFor(t)
	r.d.NewCode(admin, "gate-kr-01", "x", "")
	for i := 0; i < 100; i++ {
		_, err := r.d.enroll(kms.Actor{Name: "(new node)", Source: "10.0.0.9:1"}, []byte("0123456789abcdef"), csr)
		want(t, err, ErrCode)
	}
	if n := strings.Count(r.audit(), "wrong code\""); n != wrongCodes {
		t.Fatalf("%d records", n)
	}
	r.audited("further wrong codes are not recorded")
}

// What a node sends to be certified: only the key counts, and it has to be
// a good one.
func TestRequests(t *testing.T) {
	r := ready(t)
	enroll := func(csr []byte) (identity.Issued, error) {
		t.Helper()
		c, _, err := r.d.NewCode(admin, "gate-kr-01", "x", "")
		if err != nil {
			t.Fatal(err)
		}
		return r.d.enroll(kms.Actor{Name: "(new node)"}, c.Secret[:], csr)
	}
	_, good := csrFor(t)
	bent := slices.Clone(good)
	bent[len(bent)-1] ^= 1
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	other, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, p384)
	_, edk, _ := ed25519.GenerateKey(rand.Reader)
	ed, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, edk)
	for name, csr := range map[string][]byte{"nothing": nil, "noise": []byte("noise"), "a bent signature": bent, "another curve": other, "another kind of key": ed} {
		if _, err := enroll(csr); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	is, err := enroll(good)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(is.Cert)
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject.CommonName != "gate-kr-01" || c.IsCA || !c.BasicConstraintsValid || c.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(c.DNSNames)+len(c.IPAddresses) != 0 || c.NotAfter.Sub(r.now()) != CertFor {
		t.Fatalf("the certificate: %v %v %v %v", c.Subject, c.KeyUsage, c.ExtKeyUsage, c.NotAfter)
	}
}

// The certificate of a node is in other hands. Whoever uses it second gives
// it away.
func TestACopiedCertificate(t *testing.T) {
	r := ready(t)
	r.serve()
	p := r.enroll("gate-kr-01")
	p.good()
	raw, err := os.ReadFile(p.path)
	if err != nil {
		t.Fatal(err)
	}
	stolen := filepath.Join(t.TempDir(), "node.pem")
	if err := os.WriteFile(stolen, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	thief := r.peer(stolen)
	r.tick(RenewAfter + time.Minute)
	p.step()
	p.good()
	r.forget()
	r.tick(overlap + time.Second)
	thief.refused("a certificate that was replaced")
	n := r.notice(NoticeCopied)
	if n.Node != "gate-kr-01" || n.From == "" {
		t.Fatalf("notice: %+v", n)
	}
	r.audited(`"action":"node.copied"`)
	// Which of the two is the node nobody can tell.
	p.refused("the node, after its certificate was seen twice")
	r.tick(5 * time.Minute)
	p.step()
	p.refused("the node, by itself")
	o, _ := r.d.List()
	if o.Nodes[0].State != StateRevoked {
		t.Fatalf("%+v", o.Nodes[0])
	}

	// The other way round: the thief renews first, and the node is the one
	// that comes second.
	r.forget()
	p = r.enroll("gate-kr-01")
	p.good()
	raw, _ = os.ReadFile(p.path)
	os.WriteFile(stolen, raw, 0o600)
	thief = r.peer(stolen)
	r.tick(RenewAfter + time.Minute)
	thief.step()
	thief.good()
	r.tick(overlap + time.Second)
	p.refused("the node, after somebody renewed in its name")
	r.notice(NoticeCopied)
	thief.refused("the thief, after the node came")
}

// Whatever is lost on the way, the node has a certificate that is good.
func TestLostAnswers(t *testing.T) {
	r := ready(t)
	r.serve()
	p := r.enroll("gate-kr-01")
	p.good()
	r.tick(RenewAfter + time.Minute)
	lost := 0
	for i := 0; i < 7; i++ {
		p.id.Step(t.Context(), func(ctx context.Context, csr []byte) (identity.Issued, error) {
			if _, err := p.renew(ctx, csr); err != nil {
				return identity.Issued{}, err
			}
			lost++
			return identity.Issued{}, errors.New("the line is cut")
		}, t.Logf)
		p.good()
		r.tick(3 * time.Minute)
	}
	if lost != 7 {
		t.Fatalf("%d answers were lost", lost)
	}
	p.step()
	p.good()
	o, _ := r.d.List()
	if o.Nodes[0].State != StateGood {
		t.Fatalf("%+v", o.Nodes[0])
	}
	// None of those that were lost opens anything, in whosever hands it is.
	n, err := r.d.find("gate-kr-01")
	if err != nil || len(n.Fresh) != 0 || len(n.Past) != 8 {
		t.Fatalf("%d fresh, %d past: %v", len(n.Fresh), len(n.Past), err)
	}
	// Two requests in a row are one too many.
	r.tick(renewGap)
	w := Who{Name: "gate-kr-01", print: n.Cert.Print}
	_, csr := csrFor(t)
	if _, err := r.d.Renew(admin, w, csr); err != nil {
		t.Fatal(err)
	}
	_, err = r.d.Renew(admin, w, csr)
	want(t, err, ErrTooSoon)
}

// A request that was under way while the node changed certificates.
func TestOverlap(t *testing.T) {
	r := ready(t)
	r.serve()
	p := r.enroll("gate-kr-01")
	p.good()
	old, err := tls.LoadX509KeyPair(p.path, p.path)
	if err != nil {
		t.Fatal(err)
	}
	r.tick(RenewAfter + time.Minute)
	p.step()
	p.good()
	r.tick(overlap / 2)
	w, err := r.d.Check(kms.Actor{}, old.Leaf)
	if err != nil {
		t.Fatalf("within the minute: %v", err)
	}
	_, csr := csrFor(t)
	_, err = r.d.Renew(admin, w, csr)
	want(t, err, ErrRefused)
	r.quietly(NoticeCopied)
}

func (r *rig) quietly(what string) {
	r.t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range r.notices {
		if n.What == what {
			r.t.Fatalf("people were told of %+v", n)
		}
	}
}

func TestRevoke(t *testing.T) {
	r := ready(t)
	r.serve()
	p, q := r.enroll("gate-kr-01"), r.enroll("portal-kr-01")
	p.good()
	q.good()
	for name, c := range map[string]struct {
		node, reason string
		want         error
	}{
		"no reason":      {"gate-kr-01", " ", ErrInvalid},
		"a long one":     {"gate-kr-01", strings.Repeat("x", 601), ErrInvalid},
		"no such node":   {"gate-kr-02", "x", ErrNotFound},
		"no node at all": {"", "x", ErrNotFound},
	} {
		if err := r.d.Revoke(admin, c.node, c.reason, ""); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A code for it is void as well.
	c, _, err := r.d.NewCode(admin, "gate-kr-01", "x", "")
	if err != nil {
		t.Fatal(err)
	}
	r.forget()
	if err := r.d.Revoke(admin, "gate-kr-01", "서버 반납", "park.sec@corp.example"); err != nil {
		t.Fatal(err)
	}
	if n := r.notice(NoticeRevoked); n.Reason != "서버 반납" || n.By != "park.sec@corp.example" {
		t.Fatalf("notice: %+v", n)
	}
	p.refused("revoked")
	q.good()
	_, csr := csrFor(t)
	_, err = r.d.enroll(kms.Actor{}, c.Secret[:], csr)
	want(t, err, ErrCode)
	want(t, r.d.Revoke(admin, "gate-kr-01", "again", ""), ErrInvalid)
	r.audited(`"action":"node.revoke","target":"gate-kr-01"`, `"action":"node.refused","target":"gate-kr-01"`)
	r.enroll("gate-kr-01").good()
	p.refused("the certificate of before")
}

// A certificate made with a stolen CA key is signed as it should be, and
// opens nothing.
func TestACertificateThatIsNotOnRecord(t *testing.T) {
	r := ready(t)
	r.serve()
	p := r.enroll("gate-kr-01")
	p.good()
	r.forget()
	ca, err := r.d.authority()
	if err != nil {
		t.Fatal(err)
	}
	key := newKey(t)
	for i, name := range []string{"gate-kr-01", "gate-kr-02", "x y", ""} {
		leaf, err := r.d.issue(admin, ca, name, &key.PublicKey, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.d.signed(leaf); err != nil {
			t.Fatal(err)
		}
		for j := 0; j < 3; j++ {
			_, err := r.d.Check(kms.Actor{Source: "10.0.0.9:1"}, leaf)
			want(t, err, ErrRefused)
		}
		if n := r.notice(NoticeUnknown); n.Node != name || n.From != "10.0.0.9:1" {
			t.Fatalf("%d: notice %+v", i, n)
		}
	}
	p.good() // which says nothing against the node
	if n := strings.Count(r.audit(), `"action":"node.refused"`); n != 4 {
		t.Fatalf("%d records of 12 tries", n)
	}
	// Not signed by the node CA, or not for a caller: TLS ends it. One that
	// has ended gets as far as Check, which has nothing on record of it.
	mine := newRoot(t, "mine", r.now())
	server, err := r.d.issue(admin, ca, "gate-kr-01", &key.PublicKey, true)
	if err != nil {
		t.Fatal(err)
	}
	foreign := sign(t, &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "gate-kr-01"}, NotBefore: r.now().Add(-time.Hour), NotAfter: r.now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, mine.cert, &key.PublicKey, mine.key)
	late, _ := r.d.issue(admin, ca, "gate-kr-01", &key.PublicKey, false)
	r.tick(CertFor + time.Second)
	for what, c := range map[string]*x509.Certificate{"another CA's": foreign, "the key node's own": server, "that of the CA": ca.cert} {
		if err := r.d.signed(c); err == nil {
			t.Errorf("%s was taken", what)
		}
	}
	r.forget()
	_, err = r.d.Check(kms.Actor{}, late)
	want(t, err, ErrRefused)
	r.quiet()
}

// The key node was away longer than a certificate lasts.
func TestTheKeyNodeWasAway(t *testing.T) {
	r := ready(t)
	r.serve()
	p, q := r.enroll("gate-kr-01"), r.enroll("portal-kr-01")
	p.good()
	q.good()
	up := r.d.Tick(false)
	if !up {
		t.Fatal("not up")
	}
	r.tick(20 * time.Hour)
	p.step() // the gate node renews
	p.good()
	r.tick(5 * time.Hour) // the portal was off, and its certificate ended with the key node there
	up = r.d.Tick(up)
	r.core.Seal(admin)
	if up = r.d.Tick(up); up {
		t.Fatal("up though sealed")
	}
	r.tick(48 * time.Hour)
	p.refused("sealed")
	r.unseal()
	p.refused("before the key node looked around")
	if up = r.d.Tick(up); !up {
		t.Fatal("not up again")
	}
	p.refused("a certificate that ended, for anything but the next one")
	p.step()
	p.good()
	q.step()
	q.refused("a certificate that ended while the key node was there")
	r.audited(`"ended":"the one before ended while the key node was away"`)

	// It is for an hour.
	r.core.Seal(admin)
	r.d.Tick(true)
	r.tick(48 * time.Hour)
	r.unseal()
	r.d.Tick(false)
	r.tick(backFor + time.Minute)
	p.step()
	p.refused("two hours after the key node came back")
	// And a node that was shut out has no part in it.
	p = r.enroll("gate-kr-01")
	p.good()
	r.d.Tick(true)
	r.core.Seal(admin)
	r.tick(48 * time.Hour)
	r.unseal()
	r.d.Tick(false)
	if err := r.d.Revoke(admin, "gate-kr-01", "x", ""); err != nil {
		t.Fatal(err)
	}
	p.step()
	p.refused("revoked, and ended meanwhile")
}

func TestWarnings(t *testing.T) {
	r := ready(t)
	r.serve()
	p := r.enroll("gate-kr-01")
	p.good()
	r.forget()
	r.d.Tick(true)
	r.quiet()
	r.tick(CertFor - warnNode + time.Minute)
	r.d.Tick(true)
	if n := r.notice(NoticeEnding); n.Node != "gate-kr-01" {
		t.Fatalf("%+v", n)
	}
	r.d.Tick(true)
	r.quiet() // once is enough
	p.step()
	p.good()
	r.tick(CertFor - warnNode + time.Minute)
	r.d.Tick(true)
	r.notice(NoticeEnding)

	r.tick(340 * 24 * time.Hour)
	r.d.Tick(true)
	if n := r.notice(NoticeCAEnding); n.Until.Before(r.now()) {
		t.Fatalf("%+v", n)
	}
	r.d.Tick(true)
	r.quiet()
	if r.install(true); r.d.Tick(true) != true {
		t.Fatal("not up with the new node CA")
	}
	r.notice(NoticeCA)
	r.quiet()
}

// After a restore the store knows the certificates of then.
func TestAfterRestore(t *testing.T) {
	r := ready(t)
	r.serve()
	p := r.enroll("gate-kr-01")
	p.good()
	r.d.Tick(true)
	r.d.NewCode(admin, "portal-kr-01", "x", "")
	n, err := AfterRestore(r.store, r.now())
	if n != 2 || err != nil {
		t.Fatalf("%d nodes: %v", n, err)
	}
	p.refused("after a restore")
	o, err := r.d.List()
	if err != nil || o.CA == nil {
		t.Fatalf("%+v %v", o, err)
	}
	for _, i := range o.Nodes {
		if i.State != StateRevoked || !i.Code.IsZero() || !strings.Contains(i.Reason, "restored") {
			t.Fatalf("%+v", i)
		}
	}
	r.enroll("gate-kr-01").good()
}

// Without its record nothing happens.
func TestNoRecordNoCertificate(t *testing.T) {
	r := ready(t)
	r.serve()
	p := r.enroll("gate-kr-01")
	r.log.Close()
	p.refused("a first use that is not on record")
	if _, _, err := r.d.NewCode(admin, "gate-kr-01", "x", ""); !errors.Is(err, ErrAudit) {
		t.Fatalf("a code: %v", err)
	}
	if err := r.d.Revoke(admin, "gate-kr-01", "x", ""); !errors.Is(err, ErrAudit) {
		t.Fatalf("a revocation: %v", err)
	}
	if _, _, err := r.d.Request(admin, true); err == nil {
		t.Fatal("a new CA key")
	}
}

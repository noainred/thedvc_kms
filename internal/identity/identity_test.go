package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ca is a CA of a test: a root, or a node CA under one.
type ca struct {
	t    testing.TB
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

var serial int64

func made(t testing.TB, tmpl *x509.Certificate, by *ca, pub *ecdsa.PublicKey, self *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	serial++
	tmpl.SerialNumber, tmpl.BasicConstraintsValid = big.NewInt(serial), true
	issuer, key := tmpl, self
	if by != nil {
		issuer, key = by.cert, by.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newCA(t testing.TB, name string, above *ca, from time.Time) *ca {
	t.Helper()
	k := newKey(t)
	return &ca{t, k, made(t, &x509.Certificate{Subject: pkix.Name{CommonName: name}, NotBefore: from, NotAfter: from.AddDate(2, 0, 0), IsCA: true, KeyUsage: x509.KeyUsageCertSign}, above, &k.PublicKey, k)}
}

func (c *ca) node(name string, pub *ecdsa.PublicKey, from time.Time) *x509.Certificate {
	return made(c.t, &x509.Certificate{Subject: pkix.Name{CommonName: name}, NotBefore: from, NotAfter: from.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, c, pub, nil)
}

func (c *ca) server(pub *ecdsa.PublicKey, from time.Time) *x509.Certificate {
	return made(c.t, &x509.Certificate{Subject: pkix.Name{CommonName: "kms"}, NotBefore: from, NotAfter: from.Add(24 * time.Hour), DNSNames: []string{"kms.corp.example"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, c, pub, nil)
}

func issued(cert *x509.Certificate, node, root *ca) Issued {
	return Issued{Name: cert.Subject.CommonName, Cert: cert.Raw, CA: node.cert.Raw, Anchor: root.cert.Raw}
}

func TestCodes(t *testing.T) {
	var c Code
	rand.Read(c.Secret[:])
	rand.Read(c.CAs[:])
	s := c.String()
	for _, in := range []string{s, strings.ToLower(s), " " + s[:20] + " " + s[20:50] + "\n" + s[50:] + "\r\n"} {
		if got, err := ParseCode(in); err != nil || got != c {
			t.Errorf("%q: %v", in, err)
		}
	}
	bent := []string{"", " ", s[1:], s[:len(s)-1], s + "A", s + s, "00000000", strings.Repeat("A", len(s))}
	for i := range s {
		b := []byte(s)
		if b[i]++; b[i] > 'Z' || b[i] > '7' && b[i] < 'A' {
			b[i] = 'A'
		}
		if string(b) != s {
			bent = append(bent, string(b))
		}
	}
	for _, in := range bent {
		if got, err := ParseCode(in); err == nil && got != c {
			t.Errorf("%q was taken", in)
		}
	}
	// One kind of code is not the other.
	if _, err := ParsePairCode(s); err == nil {
		t.Error("an enrolment code is taken for that of a recovery server")
	}
	p := PairCode{c.Secret, c.CAs}
	if got, err := ParsePairCode(p.String()); err != nil || got != p {
		t.Errorf("the code of a recovery server: %v", err)
	}
	if _, err := ParseCode(p.String()); err == nil {
		t.Error("the code of a recovery server is taken for an enrolment code")
	}
	j := JoinCode{c.Secret, c.CAs}
	if got, err := ParseJoinCode(j.String()); err != nil || got != j {
		t.Errorf("the code for a key node: %v", err)
	}
	for _, other := range []string{p.String(), s} {
		if _, err := ParseJoinCode(other); err == nil {
			t.Error("a code for something else is taken for one that lets a key node in")
		}
	}
	if _, err := ParsePairCode(j.String()); err == nil {
		t.Error("a code that lets a key node in is taken for that of a recovery server")
	}
	if s := fmt.Sprintf("%#v", j); strings.Contains(s, "Secret") || len(s) > 40 {
		t.Errorf("printed as %s", s)
	}
	if s := fmt.Sprintf("%#v", p); strings.Contains(s, "Secret") || len(s) > 40 {
		t.Errorf("printed as %s", s)
	}
	if s := fmt.Sprintf("%#v", c); strings.Contains(s, "Secret") || len(s) > 40 {
		t.Errorf("printed as %s", s)
	}
}

func FuzzParseCode(f *testing.F) {
	f.Add(Code{}.String())
	f.Add("AEAQ")
	f.Fuzz(func(t *testing.T, s string) {
		c, err := ParseCode(s)
		if err != nil {
			return
		}
		if again, err := ParseCode(c.String()); err != nil || again != c {
			t.Fatalf("%q is read as a code that is not read again: %v", s, err)
		}
	})
}

func FuzzParseState(f *testing.F) {
	now := time.Now()
	root := newCA(f, "root", nil, now)
	node := newCA(f, "node", root, now)
	k := newKey(f)
	s, err := newState(k, issued(node.node("gate", &k.PublicKey, now), node, root))
	if err != nil {
		f.Fatal(err)
	}
	raw, err := s.pem()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	f.Add(raw[:len(raw)/2])
	f.Fuzz(func(t *testing.T, raw []byte) {
		s, err := parseState(append([]byte(nil), raw...))
		if err == nil && (s.key == nil || s.cert == nil || s.ca == nil || s.anchor == nil) {
			t.Fatal("half a state was taken")
		}
	})
}

// The file is refused when somebody else could have read it, or when what
// is in it does not belong together.
func TestTheFile(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	root, other := newCA(t, "root", nil, now), newCA(t, "root", nil, now)
	node := newCA(t, "node", root, now)
	k, k2 := newKey(t), newKey(t)
	cert := node.node("gate", &k.PublicKey, now)
	s, err := newState(k, issued(cert, node, root))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "node.pem")
	if err := s.save(path); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}
	id, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if name, until := id.Name(); name != "gate" || !until.Equal(cert.NotAfter) {
		t.Fatalf("%s %s", name, until)
	}
	os.Chmod(path, 0o640)
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "read by others") {
		t.Fatalf("a file others can read: %v", err)
	}
	os.Chmod(path, 0o600)
	raw, _ := os.ReadFile(path)
	for name, bad := range map[string][]byte{"empty": nil, "cut off": raw[:len(raw)-200], "two keys": append(raw[:len(raw):len(raw)], raw...), "noise": []byte("noise")} {
		os.WriteFile(path, bad, 0o600)
		if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "enroll this node again") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, is := range map[string]Issued{
		"somebody else's certificate": issued(node.node("gate", &k2.PublicKey, now), node, root),
		"another root":                issued(cert, node, other),
		"no CA":                       {Cert: cert.Raw, Anchor: root.cert.Raw},
		"noise":                       {Cert: []byte("x"), CA: node.cert.Raw, Anchor: root.cert.Raw},
	} {
		if _, err := newState(k, is); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if id, err := Open(filepath.Join(t.TempDir(), "none")); err != nil {
		t.Fatal(err)
	} else if name, _ := id.Name(); name != "" {
		t.Fatal("a node with no file has a name")
	} else if err := id.verify(tls.ConnectionState{}, "kms"); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("a node that is not enrolled goes by %v", err)
	}
}

// Which key node a node talks to.
func TestVerify(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	root, other := newCA(t, "root", nil, now.AddDate(-1, 0, 0)), newCA(t, "root", nil, now.AddDate(-1, 0, 0))
	older, node, newer := newCA(t, "node", root, now.AddDate(0, -2, 0)), newCA(t, "node", root, now.AddDate(0, -1, 0)), newCA(t, "node", root, now.Add(-time.Hour))
	k := newKey(t)
	s, err := newState(k, issued(node.node("gate", &k.PublicKey, now), node, root))
	if err != nil {
		t.Fatal(err)
	}
	id := &Identity{now: func() time.Time { return now }}
	id.cur.Store(s)
	shows := func(certs ...*x509.Certificate) tls.ConnectionState {
		return tls.ConnectionState{PeerCertificates: certs}
	}
	good := node.server(&k.PublicKey, now)
	for _, host := range []string{"kms.corp.example", "127.0.0.1"} {
		if err := id.verify(shows(good, node.cert), host); err != nil {
			t.Fatal(err)
		}
	}
	foreign := newCA(t, "node", other, now.Add(-time.Hour))
	for name, c := range map[string]struct {
		cs   tls.ConnectionState
		host string
	}{
		"nothing":               {shows(), "kms.corp.example"},
		"no name to go by":      {shows(good, node.cert), ""},
		"another name":          {shows(good, node.cert), "kms.evil.example"},
		"another address":       {shows(good, node.cert), "127.0.0.2"},
		"no CA with it":         {shows(good), "kms.corp.example"},
		"another root":          {shows(foreign.server(&k.PublicKey, now), foreign.cert, other.cert), "kms.corp.example"},
		"a node's certificate":  {shows(node.node("kms.corp.example", &k.PublicKey, now), node.cert), "kms.corp.example"},
		"one that ended":        {shows(node.server(&k.PublicKey, now.Add(-25*time.Hour)), node.cert), "kms.corp.example"},
		"one of before":         {shows(older.server(&k.PublicKey, now), older.cert), "kms.corp.example"},
		"straight from the top": {shows(root.server(&k.PublicKey, now)), "kms.corp.example"},
	} {
		if err := id.verify(c.cs, c.host); err == nil {
			t.Errorf("%s was taken for the key node", name)
		}
	}
	if id.newer.Load() {
		t.Fatal("a newer node CA was seen where there was none")
	}
	if err := id.verify(shows(newer.server(&k.PublicKey, now), newer.cert), "kms.corp.example"); err != nil || !id.newer.Load() {
		t.Fatalf("a newer node CA: %v", err)
	}
}

// What comes back for a renewal is looked at like anything else.
func TestStep(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	at := now
	root := newCA(t, "root", nil, now.AddDate(-1, 0, 0))
	older, node, newer := newCA(t, "node", root, now.AddDate(0, -2, 0)), newCA(t, "node", root, now.AddDate(0, -1, 0)), newCA(t, "node", root, now.Add(-time.Hour))
	path := filepath.Join(t.TempDir(), "node.pem")
	id, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	id.SetClock(func() time.Time { return at })
	var said []string
	logf := func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) }
	changed := 0
	id.OnChange(func() { changed++ })
	asked := 0
	answer := func(pub *ecdsa.PublicKey) (Issued, error) { return issued(node.node("gate", pub, at), node, root), nil }
	step := func() {
		id.Step(t.Context(), func(_ context.Context, csr []byte) (Issued, error) {
			asked++
			req, err := x509.ParseCertificateRequest(csr)
			if err != nil || req.CheckSignature() != nil {
				t.Fatalf("the request: %v", err)
			}
			return answer(req.PublicKey.(*ecdsa.PublicKey))
		}, logf)
	}
	for i := 0; i < 3; i++ {
		step()
	}
	if len(said) != 1 || !strings.Contains(said[0], "not enrolled") || asked != 0 {
		t.Fatalf("%q", said)
	}
	// Enrolled while the service runs.
	k := newKey(t)
	s, _ := newState(k, issued(node.node("gate", &k.PublicKey, now), node, root))
	if err := s.save(path); err != nil {
		t.Fatal(err)
	}
	step()
	if name, _ := id.Name(); name != "gate" || changed != 1 || asked != 0 {
		t.Fatalf("%q, changed %d times, asked %d times", name, changed, asked)
	}
	before, _ := os.ReadFile(path)
	at = at.Add(8*time.Hour + time.Minute)
	good := answer
	for name, bad := range map[string]func(pub *ecdsa.PublicKey) (Issued, error){
		"no answer":         func(*ecdsa.PublicKey) (Issued, error) { return Issued{}, errors.New("no answer") },
		"nothing":           func(*ecdsa.PublicKey) (Issued, error) { return Issued{}, nil },
		"another node's":    func(p *ecdsa.PublicKey) (Issued, error) { return issued(node.node("portal", p, at), node, root), nil },
		"for another key":   func(*ecdsa.PublicKey) (Issued, error) { return good(&newKey(t).PublicKey) },
		"an older CA's":     func(p *ecdsa.PublicKey) (Issued, error) { return issued(older.node("gate", p, at), older, root), nil },
		"another CA beside": func(p *ecdsa.PublicKey) (Issued, error) { return issued(node.node("gate", p, at), newer, root), nil },
		"another root's": func(p *ecdsa.PublicKey) (Issued, error) {
			r := newCA(t, "root", nil, now.AddDate(-1, 0, 0))
			n := newCA(t, "node", r, now)
			return issued(n.node("gate", p, at), n, r), nil
		},
	} {
		answer = bad
		n := asked
		step()
		step() // not again right away
		if asked != n+1 {
			t.Errorf("%s: asked %d times", name, asked-n)
		}
		if is, _ := os.ReadFile(path); string(is) != string(before) || changed != 1 {
			t.Errorf("%s was taken", name)
		}
		at = at.Add(again)
	}
	answer = good
	step()
	if is, _ := os.ReadFile(path); string(is) == string(before) || changed != 2 {
		t.Fatalf("not renewed: %q", said)
	}
	// The disk is full or the directory gone: the one there is stays in use.
	at = at.Add(8*time.Hour + time.Minute)
	os.Rename(filepath.Dir(path), filepath.Dir(path)+".away")
	step()
	if changed != 2 || !strings.Contains(said[len(said)-1], "no such file") {
		t.Fatalf("a certificate that could not be kept is in use: %q", said[len(said)-1])
	}
	os.Rename(filepath.Dir(path)+".away", filepath.Dir(path))
	// A file somebody broke: go on with what is in memory.
	os.WriteFile(path, []byte("noise"), 0o600)
	at = at.Add(again)
	step()
	if name, _ := id.Name(); name != "gate" {
		t.Fatal("the identity is gone with the file")
	}
}

// A clock that is hours ahead finds every new certificate old. The node
// does not ask for the next one again and again for it.
func TestAClockThatIsAhead(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	at := now.Add(9 * time.Hour)
	root := newCA(t, "root", nil, now.AddDate(-1, 0, 0))
	node, newer := newCA(t, "node", root, now.AddDate(0, -1, 0)), newCA(t, "node", root, now)
	path := filepath.Join(t.TempDir(), "node.pem")
	k := newKey(t)
	s, _ := newState(k, issued(node.node("gate", &k.PublicKey, now), node, root))
	if err := s.save(path); err != nil {
		t.Fatal(err)
	}
	id, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	id.SetClock(func() time.Time { return at })
	asked := 0
	step := func() {
		id.Step(t.Context(), func(_ context.Context, csr []byte) (Issued, error) {
			asked++
			req, _ := x509.ParseCertificateRequest(csr)
			return issued(node.node("gate", req.PublicKey.(*ecdsa.PublicKey), at.Add(-9*time.Hour)), node, root), nil
		}, t.Logf)
	}
	for range 24 * 60 {
		step()
		at = at.Add(time.Minute)
	}
	if asked < 3 || asked > 13 {
		t.Fatalf("asked %d times in a day", asked)
	}
	// A new node CA is not waited with.
	step()
	was := asked
	at = at.Add(time.Minute)
	step()
	if asked != was {
		t.Fatal("this test does not wait")
	}
	id.newer.Store(true)
	node = newer
	step()
	if asked != was+1 {
		t.Fatal("a new node CA had to wait")
	}
}

// What a save that was killed halfway leaves behind holds a private key.
func TestLeftovers(t *testing.T) {
	dir := t.TempDir()
	old, young := filepath.Join(dir, ".node-1"), filepath.Join(dir, ".node-2")
	for _, f := range []string{old, young} {
		if err := os.WriteFile(f, []byte("key"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-time.Hour)
	os.Chtimes(old, past, past)
	if _, err := Open(filepath.Join(dir, "node.pem")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {
		t.Error("it is still there")
	}
	if _, err := os.Stat(young); err != nil {
		t.Errorf("one that may be under way: %v", err)
	}
}

// An enrolment and a renewal at the same time: one after the other.
func TestOneWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.pem")
	release, err := lock(path)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan error)
	go func() {
		r, err := lock(path)
		if err == nil {
			r()
		}
		got <- err
	}()
	select {
	case <-got:
		t.Fatal("two at once")
	case <-time.After(200 * time.Millisecond):
	}
	release()
	if err := <-got; err != nil {
		t.Fatal(err)
	}
}

// What a new node believes, and that it does not waste its code.
func TestEnrolment(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	root := newCA(t, "root", nil, now.AddDate(-1, 0, 0))
	node := newCA(t, "node", root, now.AddDate(0, -1, 0))
	k := newKey(t)
	srv := node.server(&k.PublicKey, now)
	var c Code
	rand.Read(c.Secret[:])
	c.CAs = PrintCAs(node.cert.Raw, root.cert.Raw)

	type side struct {
		certs  []*x509.Certificate
		proto  string
		answer func(EnrolRequest) any
	}
	seen := 0
	try := func(s side, code Code, path string) error {
		t.Helper()
		cert := tls.Certificate{PrivateKey: k}
		for _, c := range s.certs {
			cert.Certificate = append(cert.Certificate, c.Raw)
		}
		conf := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
		if s.proto != "" {
			conf.NextProtos = []string{s.proto}
		}
		ln, err := tls.Listen("tcp", "127.0.0.1:0", conf)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		// Another key node, which does not lead.
		none, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		closed := none.Addr().String()
		none.Close()
		done := make(chan bool)
		go func() {
			defer close(done)
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			var in EnrolRequest
			if json.NewDecoder(conn).Decode(&in) == nil {
				seen++
				json.NewEncoder(conn).Encode(s.answer(in))
			}
		}()
		_, _, err = Enrolment{Addresses: []string{closed, ln.Addr().String()}, Code: code.String(), Path: path}.Do(t.Context())
		ln.Close()
		<-done
		return err
	}
	good := func(in EnrolRequest) any {
		req, err := x509.ParseCertificateRequest(in.CSR)
		if err != nil || string(in.Secret) != string(c.Secret[:]) {
			return EnrolAnswer{Error: "no"}
		}
		return EnrolAnswer{Issued: issued(node.node("gate", req.PublicKey.(*ecdsa.PublicKey), now), node, root)}
	}
	chain := []*x509.Certificate{srv, node.cert, root.cert}
	path := filepath.Join(t.TempDir(), "node.pem")

	evil := newCA(t, "root", nil, now.AddDate(-1, 0, 0))
	evilNode := newCA(t, "node", evil, now)
	older := newCA(t, "node", root, now.AddDate(0, -2, 0))
	for name, s := range map[string]side{
		"another CA":                  {[]*x509.Certificate{evilNode.server(&k.PublicKey, now), evilNode.cert, evil.cert}, EnrolProto, good},
		"the right CA beside it":      {[]*x509.Certificate{evilNode.server(&k.PublicKey, now), evilNode.cert, evil.cert, root.cert}, EnrolProto, good},
		"a node CA that was replaced": {[]*x509.Certificate{older.server(&k.PublicKey, now), older.cert, root.cert}, EnrolProto, good},
		"and the new one beside it":   {[]*x509.Certificate{older.server(&k.PublicKey, now), older.cert, root.cert, node.cert}, EnrolProto, good},
		"no root shown":               {[]*x509.Certificate{srv, node.cert}, EnrolProto, good},
		"a node of the same company":  {[]*x509.Certificate{node.node("gate-2", &k.PublicKey, now), node.cert, root.cert}, EnrolProto, good},
		"another protocol":            {chain, "", good},
	} {
		if err := try(s, c, path); err == nil {
			t.Errorf("%s was taken for the key node", name)
		}
	}
	if seen != 0 {
		t.Fatal("the code was given to somebody who is not the key node")
	}
	for name, answer := range map[string]func(EnrolRequest) any{
		"a refusal":     func(EnrolRequest) any { return EnrolAnswer{Error: "the enrolment code is not good"} },
		"nothing":       func(EnrolRequest) any { return EnrolAnswer{} },
		"noise":         func(EnrolRequest) any { return "x" },
		"other root":    func(in EnrolRequest) any { a := good(in).(EnrolAnswer); a.Anchor = evil.cert.Raw; return a },
		"other node CA": func(in EnrolRequest) any { a := good(in).(EnrolAnswer); a.CA = older.cert.Raw; return a },
		"not signed by the node CA": func(in EnrolRequest) any {
			req, _ := x509.ParseCertificateRequest(in.CSR)
			return EnrolAnswer{Issued: issued(older.node("gate", req.PublicKey.(*ecdsa.PublicKey), now), node, root)}
		},
		"other key": func(EnrolRequest) any {
			return EnrolAnswer{Issued: issued(node.node("gate", &newKey(t).PublicKey, now), node, root)}
		},
	} {
		if err := try(side{chain, EnrolProto, answer}, c, path); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("something was written")
	}
	// A place that cannot be written to is found out before the code is
	// used up.
	seen = 0
	if err := try(side{chain, EnrolProto, good}, c, filepath.Join(t.TempDir(), "none", "node.pem")); err == nil || seen != 0 {
		t.Fatalf("asked with no place to put the answer: %v", err)
	}
	if err := try(side{chain, EnrolProto, good}, c, path); err != nil {
		t.Fatal(err)
	}
	if id, err := Open(path); err != nil {
		t.Fatal(err)
	} else if name, _ := id.Name(); name != "gate" {
		t.Fatalf("enrolled as %q", name)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".node-*")); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
	for _, addr := range []string{"", "kms", ":8200", "kms:"} {
		if _, _, err := (Enrolment{Addresses: []string{addr}, Code: c.String(), Path: path}).Do(t.Context()); err == nil {
			t.Errorf("address %q was taken", addr)
		}
	}
}

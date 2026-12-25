// Package mailtest is a mail server for tests: just enough SMTP to take
// a mail over TLS and keep it. Nothing outside tests uses it.
package mailtest

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"mime"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Server is the mail server. Set the fields before Start.
type Server struct {
	Implicit  bool   // TLS from the first byte
	StartTLS  bool   // offers STARTTLS
	Login     string // the AUTH PLAIN answer it accepts, "\x00user\x00password"
	NeedLogin bool   // refuses mail from a client that has not logged in

	ln   net.Listener
	cert tls.Certificate

	mu       sync.Mutex
	failData int
	refuse   map[string]string // by recipient, the answer to RCPT TO
	mails    []string
	clear    []string
}

// Start runs the server until the test ends. Its certificate is for
// "localhost", signed by a CA made for this server alone. It returns the
// address to send to and the file holding that CA.
func Start(t testing.TB, s *Server) (addr, caFile string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mail-ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caTmpl, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caFile = filepath.Join(t.TempDir(), "mail-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	s.cert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	if s.ln, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.ln.Close() })
	go s.serve()
	_, port, _ := net.SplitHostPort(s.ln.Addr().String())
	return "localhost:" + port, caFile
}

// FailNext makes the server answer the next n mails with a temporary
// error.
func (s *Server) FailNext(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failData = n
}

// Refuse makes the server answer mails to an address with reply, such as
// "550 no such user".
func (s *Server) Refuse(to, reply string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refuse == nil {
		s.refuse = map[string]string{}
	}
	s.refuse[strings.ToUpper("RCPT TO:<"+to+">")] = reply
}

// Mails returns the mails that arrived, as they came over the wire.
func (s *Server) Mails() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.mails...)
}

// Clear returns the commands that arrived without encryption, apart from
// the greeting and the request to encrypt.
func (s *Server) Clear() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.clear...)
}

func (s *Server) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.talk(conn)
	}
}

func (s *Server) talk(conn net.Conn) {
	defer func() { conn.Close() }()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	secure, authed := false, false
	if s.Implicit {
		tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{s.cert}})
		if tc.Handshake() != nil {
			return
		}
		conn, secure = tc, true
	}
	r := bufio.NewReader(conn)
	say := func(line string) { conn.Write([]byte(line + "\r\n")) }
	say("220 mail.corp.example ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		cmd := strings.ToUpper(line)
		if !secure && !strings.HasPrefix(cmd, "EHLO") && cmd != "STARTTLS" && cmd != "QUIT" {
			s.mu.Lock()
			s.clear = append(s.clear, line)
			s.mu.Unlock()
		}
		switch {
		case strings.HasPrefix(cmd, "EHLO"):
			say("250-mail.corp.example")
			if s.StartTLS && !secure {
				say("250-STARTTLS")
			}
			say("250 AUTH PLAIN")
		case cmd == "STARTTLS":
			say("220 go ahead")
			tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{s.cert}})
			if tc.Handshake() != nil {
				return
			}
			conn, secure = tc, true
			r = bufio.NewReader(conn)
		case strings.HasPrefix(cmd, "AUTH PLAIN "):
			raw, _ := base64.StdEncoding.DecodeString(line[len("AUTH PLAIN "):])
			if s.Login != "" && string(raw) == s.Login {
				authed = true
				say("235 welcome")
			} else {
				say("535 no")
			}
		case strings.HasPrefix(cmd, "MAIL FROM"), strings.HasPrefix(cmd, "RCPT TO"):
			if s.NeedLogin && !authed {
				say("530 log in first")
				continue
			}
			s.mu.Lock()
			no := s.refuse[cmd]
			s.mu.Unlock()
			if no != "" {
				say(no)
				continue
			}
			say("250 ok")
		case cmd == "DATA":
			say("354 send it")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			s.mu.Lock()
			if s.failData > 0 {
				s.failData--
				s.mu.Unlock()
				say("451 try again later")
				continue
			}
			s.mails = append(s.mails, b.String())
			s.mu.Unlock()
			say("250 queued")
		case cmd == "QUIT":
			say("221 bye")
			return
		default:
			say("502 what")
		}
	}
}

// Read takes a mail apart: its headers, with the subject decoded, and
// its text.
func Read(raw string) (head map[string]string, body string, err error) {
	parts := strings.SplitN(raw, "\r\n\r\n", 2)
	if len(parts) != 2 {
		return nil, "", errors.New("mailtest: no blank line after the headers")
	}
	head = map[string]string{}
	for _, l := range strings.Split(parts[0], "\r\n") {
		k, v, _ := strings.Cut(l, ": ")
		head[k] = v
	}
	if head["Subject"], err = new(mime.WordDecoder).DecodeHeader(head["Subject"]); err != nil {
		return nil, "", err
	}
	dec, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(parts[1], "\r\n", ""))
	if err != nil {
		return nil, "", errors.New("mailtest: the text is not base64")
	}
	return head, string(dec), nil
}

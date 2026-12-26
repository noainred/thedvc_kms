// Package mailer sends the account mails from the key node to the
// company's mail server.
//
// The key node sends them itself because some carry a code: a code that
// went through another node could be read there. A mail waits in memory
// only, is never written to disk, and its text never reaches a log. What
// is recorded is who was sent which kind of mail and when.
//
// The connection to the mail server is always encrypted and the server's
// certificate is always checked. A server that offers neither is not
// used.
package mailer

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/audit"
)

// How the connection is encrypted.
const (
	TLSStart    = "starttls" // connect, then upgrade (port 587 or 25)
	TLSImplicit = "tls"      // encrypted from the first byte (port 465)
)

const (
	// Tries is how often a mail is tried before it is given up.
	Tries     = 3
	queueSize = 256 // mails waiting in one lane
	dialTime  = 10 * time.Second
	sendTime  = 15 * time.Second
	lastTime  = 3 * time.Second // for the one on its way, once this ends
)

// Config is what New needs.
type Config struct {
	Server string // host:port of the mail server
	TLS    string // TLSStart (the default) or TLSImplicit
	CAFile string // PEM file of the CA that signed the server's certificate; empty means the system's
	From   string // sender address
	// Contact is who to tell when a mail was not expected: the security
	// team's address or phone number. It is printed in the mails.
	Contact string
	// Username and Password are for a server that wants a login. The
	// password is asked for at each connection, so that it is held in
	// memory no longer than it is used. Empty Username means no login.
	Username string
	Password func() (string, error)
	Audit    *audit.Log
	// Wait is the pause before the second and the third try. Nil means
	// 10 seconds, then a minute.
	Wait func(try int) time.Duration
	Now  func() time.Time
	Logf func(format string, args ...any)
	// Report is told what became of each mail: account.MailRetrying after
	// a try that failed with another to follow, account.MailSent, or
	// account.MailFailed. Nil means nobody is told.
	Report func(msg account.Mail, state string, tries int)
}

// Mailer sends mails. They go out in three lanes that do not wait for
// each other, one mail at a time in each.
type Mailer struct {
	cfg   Config
	host  string
	roots *x509.CertPool
	lanes [lanes]*lane
}

// The lanes. Anybody on the network can apply for an account in any name
// and so have mails sent that cannot be delivered or that nobody waits
// for. They must not keep a login code, which lives five minutes, or an
// approval from going out.
const (
	laneLogin     = iota // codes of people who gave the right password
	laneApplicant        // whatever an application begun by anybody causes
	laneOthers
	lanes
)

func laneOf(kind string) int {
	switch kind {
	case account.MailLoginCode:
		return laneLogin
	case account.MailSignupCode, account.MailExists:
		return laneApplicant
	}
	return laneOthers
}

// New checks the configuration. It does not connect.
func New(cfg Config) (*Mailer, error) {
	host, port, err := net.SplitHostPort(cfg.Server)
	if err != nil || host == "" || port == "" {
		return nil, fmt.Errorf("mail: server %q is not host:port", cfg.Server)
	}
	if cfg.TLS == "" {
		cfg.TLS = TLSStart
	}
	if cfg.TLS != TLSStart && cfg.TLS != TLSImplicit {
		return nil, fmt.Errorf("mail: tls is %q or %q; mail is never sent unencrypted", TLSStart, TLSImplicit)
	}
	if a, err := mail.ParseAddress(cfg.From); err != nil || a.Address != cfg.From {
		return nil, fmt.Errorf("mail: from %q is not a plain mail address", cfg.From)
	}
	if strings.TrimSpace(cfg.Contact) == "" || strings.ContainsAny(cfg.Contact, "\r\n") {
		return nil, errors.New("mail: a contact for the security team is required; the mails name it")
	}
	if cfg.Audit == nil {
		return nil, errors.New("mail: an audit log is required")
	}
	if (cfg.Username == "") != (cfg.Password == nil) {
		return nil, errors.New("mail: a user name and a password go together")
	}
	m := &Mailer{cfg: cfg, host: host}
	for i := range m.lanes {
		m.lanes[i] = &lane{wake: make(chan struct{}, 1)}
	}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("mail: %w", err)
		}
		m.roots = x509.NewCertPool()
		if !m.roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("mail: %s holds no certificate", cfg.CAFile)
		}
	}
	if m.cfg.Wait == nil {
		m.cfg.Wait = func(try int) time.Duration {
			if try == 1 {
				return 10 * time.Second
			}
			return time.Minute
		}
	}
	if m.cfg.Now == nil {
		m.cfg.Now = time.Now
	}
	if m.cfg.Logf == nil {
		m.cfg.Logf = func(string, ...any) {}
	}
	if m.cfg.Report == nil {
		m.cfg.Report = func(account.Mail, string, int) {}
	}
	return m, nil
}

// Send takes a mail for delivery and returns at once. If too many are
// waiting already the mail is dropped and that is recorded: a code that
// did not arrive is asked for again.
func (m *Mailer) Send(msg account.Mail) {
	if m.lanes[laneOf(msg.Kind)].put(job{msg: msg}) {
		return
	}
	m.record("mail.dropped", msg, audit.OutcomeError, "too many mails are waiting")
	m.cfg.Logf("mail: dropped a %s mail: too many are waiting", msg.Kind)
	// Told from another goroutine: whoever calls Send may hold what the
	// report needs.
	go m.cfg.Report(msg, account.MailFailed, 0)
}

// Run delivers the waiting mails until ctx is done. Mails still waiting
// then are not sent.
func (m *Mailer) Run(ctx context.Context) {
	var all sync.WaitGroup
	for _, l := range m.lanes {
		all.Go(func() {
			for {
				j, ok := l.take(ctx)
				if !ok {
					return
				}
				m.try(ctx, l, j)
			}
		})
	}
	all.Wait()
}

// try sends one mail, or puts it back to be tried again later: a mail that
// waits for its next try keeps no other from going out. The record that it
// is about to be sent is written first: without it nothing is sent.
func (m *Mailer) try(ctx context.Context, l *lane, j job) {
	msg := j.msg
	if j.tries == 0 {
		if err := m.record("mail.send", msg, audit.OutcomeOK, ""); err != nil {
			m.cfg.Logf("mail: a %s mail was not sent: the audit log cannot be written: %v", msg.Kind, err)
			m.cfg.Report(msg, account.MailFailed, 0)
			return
		}
	}
	err := m.sendOnce(ctx, msg)
	j.tries++
	if err == nil {
		m.cfg.Report(msg, account.MailSent, j.tries)
		return
	}
	if ctx.Err() != nil {
		return // stopping, which is not the mail's fault
	}
	m.cfg.Logf("mail: %s mail, try %d of %d: %v", msg.Kind, j.tries, Tries, err)
	if j.tries < Tries && !final(err) {
		m.cfg.Report(msg, account.MailRetrying, j.tries)
		j.due = time.Now().Add(m.cfg.Wait(j.tries))
		l.back(j)
		return
	}
	m.record("mail.failed", msg, audit.OutcomeError, err.Error())
	m.cfg.Report(msg, account.MailFailed, j.tries)
}

// errFinal marks what another try would not change.
var errFinal = errors.New("trying again is of no use")

// final reports whether the mail can never be sent: this program cannot
// write it, or the mail server refused it for good. RFC 5321, 4.2.1: after
// a reply of 5yz the client should not repeat the same request.
func final(err error) bool {
	var reply *textproto.Error
	return errors.Is(err, errFinal) || errors.As(err, &reply) && reply.Code >= 500 && reply.Code < 600
}

func (m *Mailer) record(action string, msg account.Mail, outcome, reason string) error {
	detail := map[string]string{"kind": msg.Kind}
	if msg.Request != "" {
		detail["request"] = msg.Request
	}
	if reason != "" {
		detail["reason"] = reason
	}
	_, err := m.cfg.Audit.Append(audit.Event{Actor: "system", Source: "mailer", Action: action, Target: msg.To, Outcome: outcome, Detail: detail})
	return err
}

// Check connects to the mail server, proves the encryption and the
// login, and leaves without sending anything.
func (m *Mailer) Check(ctx context.Context) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	c, err := m.connect(ctx)
	if err != nil {
		return err
	}
	return c.Quit()
}

// SendNow sends one mail and waits for the mail server's answer. It is
// for the mail test at installation.
func (m *Mailer) SendNow(ctx context.Context, msg account.Mail) error {
	if err := m.record("mail.send", msg, audit.OutcomeOK, ""); err != nil {
		return fmt.Errorf("mail: the audit log cannot be written; nothing was sent: %w", err)
	}
	if err := m.sendOnce(ctx, msg); err != nil {
		m.record("mail.failed", msg, audit.OutcomeError, err.Error())
		return err
	}
	return nil
}

func (m *Mailer) tlsConfig() *tls.Config {
	return &tls.Config{ServerName: m.host, RootCAs: m.roots, MinVersion: tls.VersionTLS12}
}

// connect opens an encrypted, verified and, if configured, logged-in
// connection. ctx has to end when the connection is not used any more.
func (m *Mailer) connect(ctx context.Context) (*smtp.Client, error) {
	d := net.Dialer{Timeout: dialTime}
	conn, err := d.DialContext(ctx, "tcp", m.cfg.Server)
	if err != nil {
		return nil, fmt.Errorf("mail: connecting to %s: %w", m.cfg.Server, err)
	}
	conn.SetDeadline(time.Now().Add(sendTime))
	// Whoever stops waits for the mail that is on its way, but not for a
	// mail server that has stopped answering.
	context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now().Add(lastTime)) })
	fail := func(err error) (*smtp.Client, error) {
		conn.Close()
		return nil, err
	}
	if m.cfg.TLS == TLSImplicit {
		tc := tls.Client(conn, m.tlsConfig())
		if err := tc.HandshakeContext(ctx); err != nil {
			return fail(fmt.Errorf("mail: TLS with %s: %w", m.cfg.Server, err))
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, m.host)
	if err != nil {
		return fail(fmt.Errorf("mail: %s did not greet: %w", m.cfg.Server, err))
	}
	if name, err := os.Hostname(); err == nil && name != "" {
		if err := c.Hello(name); err != nil {
			return fail(fmt.Errorf("mail: %w", err))
		}
	}
	if m.cfg.TLS == TLSStart {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fail(fmt.Errorf("mail: %s does not offer STARTTLS; nothing is sent unencrypted", m.cfg.Server))
		}
		if err := c.StartTLS(m.tlsConfig()); err != nil {
			return fail(fmt.Errorf("mail: TLS with %s: %w", m.cfg.Server, err))
		}
	}
	if m.cfg.Username != "" {
		pw, err := m.cfg.Password()
		if err != nil {
			return fail(fmt.Errorf("mail: the mail server's password is not available: %w", err))
		}
		// PlainAuth refuses to speak on a connection that is not TLS.
		if err := c.Auth(smtp.PlainAuth("", m.cfg.Username, pw, m.host)); err != nil {
			return fail(fmt.Errorf("mail: login at %s: %w", m.cfg.Server, err))
		}
	}
	return c, nil
}

func (m *Mailer) sendOnce(ctx context.Context, msg account.Mail) error {
	if a, err := mail.ParseAddress(msg.To); err != nil || a.Address != msg.To || strings.ContainsAny(msg.To, "\r\n") {
		return fmt.Errorf("mail: %q is not an address a mail can go to; %w", msg.To, errFinal)
	}
	subject, body, err := compose(msg, m.cfg.Contact, m.cfg.Now().Location())
	if err != nil {
		return fmt.Errorf("%w; %w", err, errFinal)
	}
	raw, err := m.message(msg.To, subject, body)
	if err != nil {
		return err
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	c, err := m.connect(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Mail(m.cfg.From); err != nil {
		return fmt.Errorf("mail: %w", err)
	}
	if err := c.Rcpt(msg.To); err != nil {
		return fmt.Errorf("mail: %w", err)
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("mail: %w", err)
	}
	if _, err := w.Write(raw); err != nil {
		return fmt.Errorf("mail: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("mail: %w", err)
	}
	return c.Quit()
}

// message builds the mail as it goes over the wire. The text is base64,
// so nothing in it can be read as a header or end the message early.
func (m *Mailer) message(to, subject, body string) ([]byte, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	domain := m.cfg.From[strings.LastIndex(m.cfg.From, "@")+1:]
	var b strings.Builder
	head := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	head("From", m.cfg.From)
	head("To", to)
	head("Subject", mime.BEncoding.Encode("UTF-8", subject))
	head("Date", m.cfg.Now().Format(time.RFC1123Z))
	head("Message-ID", "<"+hex.EncodeToString(id)+"@"+domain+">")
	head("MIME-Version", "1.0")
	head("Content-Type", "text/plain; charset=UTF-8")
	head("Content-Transfer-Encoding", "base64")
	head("Auto-Submitted", "auto-generated")
	b.WriteString("\r\n")
	enc := base64.StdEncoding.EncodeToString([]byte(body))
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	b.WriteString(enc + "\r\n")
	return []byte(b.String()), nil
}

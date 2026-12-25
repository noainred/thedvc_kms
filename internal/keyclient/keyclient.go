// Package keyclient is how a portal or a gate node asks the key node
// about accounts. It speaks the key API over TLS 1.3 with a client
// certificate, checking the key node's certificate against the node CA. It
// keeps nothing of what passes through it.
package keyclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"github.com/noainred/thedvc_kms/internal/identity"
)

// Config says where the key node is and who this node is.
type Config struct {
	// Address is the key API, as host:port. The host must be a name or
	// address in the key node's certificate.
	Address string
	// Addresses are used in place of Address where several key nodes work
	// as one. Only the one that leads can be reached; see doors.
	Addresses []string
	// CAFile holds the CA that signed the key node's certificate.
	CAFile string
	// CertFile and KeyFile are this node's own certificate, the one the
	// key node's list of callers names.
	CertFile, KeyFile string
	// Identity is used in place of the three files: the file with the
	// certificate the key node issued to this node. It may not be there
	// yet. Upkeep has to run then.
	Identity string
	// Timeout bounds one request. Zero means ten seconds.
	Timeout time.Duration
}

// Client asks the key node.
type Client struct {
	base  string
	http  *http.Client
	turns turns
	id    *identity.Identity // nil when it goes by the company's certificates
}

// turns holds one place for each request at the key node.
type turns struct{ login, renew, other chan struct{} }

func newTurns() turns {
	return turns{login: make(chan struct{}, logins), renew: make(chan struct{}, 1), other: make(chan struct{}, atOnce-logins)}
}

func (t turns) of(path string) chan struct{} {
	switch path {
	case pathLogin:
		return t.login
	case pathRenew:
		// However busy the pages are, this node does not lose its
		// certificate over it.
		return t.renew
	}
	return t.other
}

// How many requests one page server has at the key node at a time, and
// how long one more waits for its turn. Without a bound, anyone who can
// load a page could open connections to the key node without end; with
// one, the pages of this server get slower and the key node goes on
// serving the others. Assumed values.
//
// Logins have turns of their own. Anyone can begin one, and each costs
// the key node a tenth of a second of work: however many are sent, the
// pages of those who are logged in already do not wait behind them.
const (
	atOnce   = 32
	logins   = atOnce / 2
	waitTurn = 3 * time.Second

	pathLogin = "/v1/accounts/login/start"
	pathRenew = "/v1/node/renew"
)

// maxAnswer bounds what is read of an answer.
const maxAnswer = 1 << 20

// New checks the configuration and loads the certificates. It does not
// connect: a key node that is down now may be up at the first request.
func New(cfg Config) (*Client, error) {
	addresses := cfg.Addresses
	if cfg.Address != "" || len(addresses) == 0 {
		if len(addresses) != 0 {
			return nil, errors.New("keyclient: there is one address of the key API, or there are several; not both")
		}
		addresses = []string{cfg.Address}
	}
	var err error
	var id *identity.Identity
	var tlsFor func(host string) *tls.Config
	if cfg.Identity != "" {
		if cfg.CAFile+cfg.CertFile+cfg.KeyFile != "" {
			return nil, errors.New("keyclient: a node goes by one certificate, the key node's or the company's")
		}
		if id, err = identity.Open(cfg.Identity); err != nil {
			return nil, fmt.Errorf("keyclient: this node's certificate: %w", err)
		}
		tlsFor = id.TLS
	} else if tlsFor, err = fromFiles(cfg); err != nil {
		return nil, err
	}
	to := &doors{}
	for _, a := range addresses {
		host, port, err := net.SplitHostPort(a)
		if err != nil || host == "" || port == "" {
			return nil, fmt.Errorf("keyclient: the key API address must be host:port, not %q", a)
		}
		t := tlsFor(host)
		t.NextProtos = []string{"h2", "http/1.1"}
		to.list = append(to.list, door{net.JoinHostPort(host, port), t})
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	tr := &http.Transport{
		// No proxy: the key API is reached directly or not at all.
		Proxy:                 nil,
		DialTLSContext:        to.dial,
		ResponseHeaderTimeout: timeout,
		MaxConnsPerHost:       atOnce,
		MaxIdleConnsPerHost:   atOnce / 2,
		IdleConnTimeout:       60 * time.Second,
		ForceAttemptHTTP2:     true,
		// A key node whose server is gone says nothing at all. Without a
		// question now and then, requests would go on into that connection
		// while another key node leads.
		HTTP2: &http.HTTP2Config{SendPingTimeout: 3 * time.Second, PingTimeout: 2 * time.Second},
	}
	conns := &conns{}
	conns.now.Store(tr)
	if id != nil {
		id.OnChange(conns.renew)
	}
	return &Client{
		id:    id,
		turns: newTurns(),
		base:  "https://" + to.list[0].addr,
		http: &http.Client{
			Transport: conns,
			Timeout:   timeout,
			// The key API does not redirect; an answer that does is not it.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func fromFiles(cfg Config) (func(host string) *tls.Config, error) {
	pem, err := os.ReadFile(cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("keyclient: reading the node CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("keyclient: no certificate found in %s", cfg.CAFile)
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("keyclient: loading this node's certificate: %w", err)
	}
	return func(host string) *tls.Config {
		return &tls.Config{ServerName: host, MinVersion: tls.VersionTLS13, RootCAs: pool, Certificates: []tls.Certificate{cert}}
	}, nil
}

// conns are the connections to the key node. When this node changes its
// certificate, no request goes out on a connection made with the one of
// before, however busy the client is: the key node would take it for a
// copy in other hands.
type conns struct {
	now atomic.Pointer[http.Transport]
}

func (c *conns) RoundTrip(r *http.Request) (*http.Response, error) { return c.now.Load().RoundTrip(r) }

// renew leaves the connections of before to IdleConnTimeout. Closing them
// here would take some of them from under a request: the library calls a
// connection idle a moment before it hands over the answer that came on it.
func (c *conns) renew() { c.now.Store(c.now.Load().Clone()) }

// Upkeep looks after this node's certificate until ctx is done: it takes
// up a new file when the node is enrolled, and asks for the next
// certificate in time. With the company's certificates there is nothing to
// do, and it returns at once.
func (c *Client) Upkeep(ctx context.Context, logf func(string, ...any)) {
	if c.id == nil {
		return
	}
	c.id.Run(ctx, c.renew, logf)
}

// Name returns the name this node was enrolled under and when its
// certificate ends, or nothing if it is not enrolled or goes by the
// company's certificates.
func (c *Client) Name() (string, time.Time) {
	if c.id == nil {
		return "", time.Time{}
	}
	return c.id.Name()
}

func (c *Client) renew(ctx context.Context, csr []byte) (identity.Issued, error) {
	var out identity.Issued
	err := c.post(ctx, pathRenew, map[string][]byte{"csr": csr}, &out)
	return out, err
}

// Error is the key node's refusal.
type Error struct {
	// Status is the HTTP status of the answer.
	Status int
	// Reason names what was wrong with what a person typed, when the
	// key node says: "email", "email.domain", "phone", "ip", "role",
	// "password", "name.required" and the like.
	Reason string
	// Message is the key node's own sentence, for a log. It holds no
	// secret, and it is not for a person's screen.
	Message string
}

func (e *Error) Error() string {
	return fmt.Sprintf("keyclient: the key node answered %d: %s", e.Status, e.Message)
}

// ErrUnreachable is returned when no answer came from the key node.
var ErrUnreachable = errors.New("keyclient: the key node did not answer")

// errBusy is a request that did not get its turn. To whoever is waiting
// for a page it is the same as no answer.
var errBusy = fmt.Errorf("%w: too many requests are waiting for it already", ErrUnreachable)

// errNotEnrolled is this node before it has a certificate. There is no
// use in knocking at the key node without one.
var errNotEnrolled = fmt.Errorf("%w: this node is not enrolled yet", ErrUnreachable)

// SessionLike reports whether a value has the form of a session's token.
// A browser can send anything; what cannot be one is not worth asking
// the key node about.
func SessionLike(token string) bool {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	return err == nil && len(raw) == 32
}

// What kind of refusal it was, for a caller that shows it to a person.
func refused(err error, status int) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == status
}

// Mismatch reports that a code, password or OTP did not match, or that
// what it belonged to is gone. The key node does not say which.
// A refusal for another cause, such as a right this node was not given,
// is not a mismatch.
func Mismatch(err error) bool {
	return refused(err, http.StatusForbidden) && Reason(err) == "mismatch"
}

// NoSession reports that the session a request was made with is not
// good: the person has to log in again.
func NoSession(err error) bool { return refused(err, http.StatusUnauthorized) }

// Denied reports a refusal by rule: the person may not do this.
func Denied(err error) bool {
	return refused(err, http.StatusForbidden) && Reason(err) != "mismatch"
}

// NotFound reports that what was named is not there.
func NotFound(err error) bool { return refused(err, http.StatusNotFound) }

// Conflict reports that what was named is not in a state for the act:
// an application somebody else decided a moment ago.
func Conflict(err error) bool { return refused(err, http.StatusConflict) }

// Invalid reports that what was sent cannot be taken as it is.
func Invalid(err error) bool { return refused(err, http.StatusBadRequest) }

// TooMany reports that the key node wants the caller to wait.
func TooMany(err error) bool { return refused(err, http.StatusTooManyRequests) }

// Unavailable reports that the key node cannot serve now: it is sealed,
// has no accounts set up, or did not answer.
func Unavailable(err error) bool {
	return errors.Is(err, ErrUnreachable) || refused(err, http.StatusServiceUnavailable)
}

// Reason returns the name the key node gave to what was wrong, or "".
func Reason(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ""
}

func (c *Client) post(ctx context.Context, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return c.do(req, out)
}

func (c *Client) do(req *http.Request, out any) error {
	if c.id != nil {
		if name, _ := c.id.Name(); name == "" {
			return errNotEnrolled
		}
	}
	turns, wait := c.turns.of(req.URL.Path), time.NewTimer(waitTurn)
	defer wait.Stop()
	select {
	case turns <- struct{}{}:
		defer func() { <-turns }()
	case <-wait.C:
		return errBusy
	case <-req.Context().Done():
		return fmt.Errorf("%w: %v", ErrUnreachable, req.Context().Err())
	}
	res, err := c.http.Do(req)
	if err != nil {
		// The error of a failed request can quote the address; it never
		// holds the body.
		return fmt.Errorf("%w: %v", ErrUnreachable, err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if err != nil {
		return fmt.Errorf("%w: reading the answer: %v", ErrUnreachable, err)
	}
	if len(raw) > maxAnswer {
		return fmt.Errorf("%w: the answer is too long", ErrUnreachable)
	}
	if res.StatusCode != http.StatusOK {
		e := &Error{Status: res.StatusCode}
		var fault struct {
			Error  string `json:"error"`
			Reason string `json:"reason"`
		}
		if json.Unmarshal(raw, &fault) == nil {
			e.Message, e.Reason = fault.Error, fault.Reason
		}
		return e
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%w: the answer could not be read: %v", ErrUnreachable, err)
	}
	return nil
}

// Application is what a person fills in to ask for an account.
type Application struct {
	Name   string `json:"name"`
	Email  string `json:"email"`
	Dept   string `json:"dept"`
	Phone  string `json:"phone"`
	IP     string `json:"ip"`
	Role   string `json:"role"`
	Reason string `json:"reason"`
}

// Signup hands in an application. The key node mails a code to the
// address; the handle names the application for the steps that follow.
// source, here and below, is the address the person connects from.
func (c *Client) Signup(ctx context.Context, app Application, source string) (handle string, err error) {
	var out struct {
		Handle string `json:"handle"`
	}
	if err := c.post(ctx, "/v1/accounts/signup", struct {
		Application
		Source string `json:"source"`
	}{app, source}, &out); err != nil {
		return "", err
	}
	if out.Handle == "" {
		return "", fmt.Errorf("%w: no handle in the answer", ErrUnreachable)
	}
	return out.Handle, nil
}

// SignupResend asks for the mail code once more.
func (c *Client) SignupResend(ctx context.Context, handle, source string) error {
	return c.post(ctx, "/v1/accounts/signup/resend", map[string]string{"handle": handle, "source": source}, nil)
}

// Contact is one person who can approve.
type Contact struct {
	Name  string   `json:"name"`
	Email string   `json:"email"`
	Phone string   `json:"phone"`
	Roles []string `json:"roles"`
}

// Receipt is what the applicant is shown once the address is verified.
type Receipt struct {
	ID        string    `json:"id"`
	IP        string    `json:"ip"`
	Expires   time.Time `json:"expires"`
	Need      int       `json:"need"`
	Approvers []Contact `json:"approvers"`
}

// SignupVerify hands in the mail code. With the right code the
// application is filed and waits for its approvals.
func (c *Client) SignupVerify(ctx context.Context, handle, code, source string) (Receipt, error) {
	var out Receipt
	err := c.post(ctx, "/v1/accounts/signup/verify", map[string]string{"handle": handle, "code": code, "source": source}, &out)
	return out, err
}

// Activation is what the person needs to set up the authenticator app.
type Activation struct {
	Email string `json:"email"`
	// OTPURI holds the new OTP seed. It goes to the person's screen as
	// a QR code and nowhere else: not to a log, not to a file.
	OTPURI string `json:"otp_uri"`
}

// ActivationStart hands in the activation code of the approval mail.
// Each call makes a new seed; only the last one can finish.
func (c *Client) ActivationStart(ctx context.Context, code, source string) (Activation, error) {
	var out Activation
	if err := c.post(ctx, "/v1/accounts/activation/start", map[string]string{"code": code, "source": source}, &out); err != nil {
		return Activation{}, err
	}
	if out.OTPURI == "" {
		return Activation{}, fmt.Errorf("%w: no OTP address in the answer", ErrUnreachable)
	}
	return out, nil
}

// ActivationFinish sets the password and the OTP. It returns the
// recovery codes, which exist in the clear only in this answer.
func (c *Client) ActivationFinish(ctx context.Context, code, password, otp, source string) ([]string, error) {
	var out struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	in := map[string]string{"code": code, "password": password, "otp": otp, "source": source}
	if err := c.post(ctx, "/v1/accounts/activation/finish", in, &out); err != nil {
		return nil, err
	}
	return out.RecoveryCodes, nil
}

// Package account is the directory of the people who use the product:
// who applied, who approved them, what they may do, and how they prove
// who they are.
//
// It lives in the key node. The portal and the gate nodes pass on what a
// person typed and get back yes or no; password hashes, OTP seeds and the
// codes sent by mail never leave this package. All of them are stored
// encrypted under a key of the key node, so the directory works only
// while the key node is unsealed, and a copy of the store file holds
// nothing a guess could be checked against.
//
// The flow is the one on the mockup's "계정 신청 전체 흐름" board:
// application, mail code, receipt, two approvals, activation with a
// password and an OTP, login with OTP and a mail code together.
//
// Not reviewed by an independent party yet.
package account

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// Roles. An account can hold several, within the rules of CheckRoles.
const (
	RoleUser     = "user"      // 장비 사용자
	RoleOperator = "operator"  // 운영자
	RoleSecurity = "security"  // 보안 관리자
	RoleKeyAdmin = "key-admin" // 키 관리자
	RoleAuditor  = "auditor"   // 감사자
)

// Account states.
const (
	StateActivating = "activating" // approved; no password and OTP yet
	StateActivated  = "activated"  // password and OTP set; has not logged in
	StateActive     = "active"     // has logged in
	StateLocked     = "locked"     // locked by a security administrator
)

// Request states.
const (
	reqUnverified = "unverified" // the mail code has not been entered
	reqDecoy      = "decoy"      // looks like unverified, can never be verified
	ReqPending    = "pending"
	ReqApproved   = "approved"
	ReqRejected   = "rejected"
	ReqExpired    = "expired"
)

// The numbers of the flow. All of them are assumed values, the same ones
// the mockup shows.
const (
	NeedApprovals    = 2
	MinApprovers     = 3 // so that two others remain when an approver asks
	MailCodeTTL      = 10 * time.Minute
	LoginCodeTTL     = 5 * time.Minute
	CodeTries        = 5
	CodeSends        = 3 // codes sent for one application or one login
	UnverifiedTTL    = 24 * time.Hour
	RequestTTL       = 7 * 24 * time.Hour
	ActivationTTL    = 24 * time.Hour
	ActivationWindow = 30 * 24 * time.Hour
	SignupsPerDay    = 3  // for one mail address, from one PC
	SignupsToOne     = 12 // for one mail address, from all of them
	LoginFailures    = 5
	LockFor          = 15 * time.Minute
	RecoveryCodes    = 6
)

var (
	// ErrInvalid wraps what is wrong with a request, in words that can be
	// shown to the person who made it.
	ErrInvalid = errors.New("account: invalid request")
	// ErrCode is every failure of a code, a password or an OTP. It never
	// says which one was wrong, or whether the account exists.
	ErrCode = errors.New("account: that did not match")
	// ErrDenied is a refusal by rule: not an approver, not that role.
	ErrDenied = errors.New("account: not allowed")
	// ErrNotFound is for the administrative calls, which name things
	// outright.
	ErrNotFound = errors.New("account: not found")
	ErrState    = errors.New("account: not in a state for that")
	ErrTooMany  = errors.New("account: too many requests")
	ErrAudit    = errors.New("account: audit log unavailable")
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// A fault is an invalid request with a short fixed name for what was
// wrong with it. The message is for whoever reads a log; the name is for
// a screen, which says it in its own words.
type fault struct{ reason, msg string }

func (f *fault) Error() string { return ErrInvalid.Error() + ": " + f.msg }
func (f *fault) Unwrap() error { return ErrInvalid }

func invalidAs(reason, format string, args ...any) error {
	return &fault{reason: reason, msg: fmt.Sprintf(format, args...)}
}

// Reason names what was wrong with what a person typed: "email",
// "email.domain", "phone", "ip", "role", "password", "mismatch" for a
// code, password or OTP that did not match, "session" for a login that
// is no longer good, or a field with
// what was wrong with it, as "name.required", "reason.long",
// "department.characters". It is empty when the error has no such name.
// The names are part of the key API: a screen turns them into its text.
func Reason(err error) string {
	var f *fault
	switch {
	case errors.As(err, &f):
		return f.reason
	case errors.Is(err, ErrWeakPassword):
		return "password"
	case errors.Is(err, ErrCode):
		return "mismatch"
	case errors.Is(err, ErrNoSession):
		return "session"
	}
	return ""
}

// Keys is the part of the key node the directory needs.
type Keys interface {
	Encrypt(a kms.Actor, name string, plaintext []byte, ctx map[string]string) (string, error)
	Decrypt(a kms.Actor, name, ciphertext string, ctx map[string]string) ([]byte, error)
	// Quorum fails unless the shares are enough of the key node's key
	// shares. What for is part of the record.
	Quorum(a kms.Actor, purpose string, shares [][]byte) error
	RootKey() (kms.RootKey, error)
	BeginRekey(a kms.Actor, r kms.Rekey) (kms.Handover, error)
	HandedOver(id string) (holders, by []string, err error)
	FinishHandover(a kms.Actor, id, what string) error
	DropHandover(a kms.Actor, id string) error
	StopHandover(a kms.Actor, reason string) (bool, error)
	Status() kms.Status
}

// Mailer takes the mails the directory wants sent. Send must not block
// and must not fail the caller: delivery and its retries are the
// mailer's. A mail can carry a code; a mailer never writes one down.
type Mailer interface {
	Send(Mail)
}

// Config is what New needs.
type Config struct {
	Store *storage.Store
	Audit *audit.Log
	Keys  Keys
	Mail  Mailer
	// Domains are the company's mail domains. An application from any
	// other address is refused. Required.
	Domains []string
	// ManagementNets are the networks an application's IP is expected to
	// be in. One outside is still accepted, with a warning for the
	// approvers.
	ManagementNets []netip.Prefix
	Issuer         string           // name shown in the authenticator app
	Now            func() time.Time // nil means time.Now
	Rand           io.Reader        // nil means crypto/rand
}

// Directory is the account directory. Its methods are safe for concurrent
// use; changes are made one at a time.
type Directory struct {
	mu      sync.Mutex
	store   *storage.Store
	log     *audit.Log
	keys    Keys
	mail    Mailer
	domains map[string]bool
	nets    []netip.Prefix
	issuer  string
	now     func() time.Time
	rand    io.Reader
	kdf     kdf
	nodes   map[string]*fwNode // the gate nodes' firewalls, as they were last heard from
	begun   map[string]int     // logins taken in and not judged yet, by sourceKey
	strays  map[string]*stray  // sessions that came to the wrong door, by key
	hashing map[string]gate    // passwords being worked through, by door
}

// New opens the directory on the key node's store.
func New(cfg Config) (*Directory, error) {
	if cfg.Store == nil || cfg.Audit == nil || cfg.Keys == nil || cfg.Mail == nil {
		return nil, errors.New("account: a store, an audit log, keys and a mailer are required")
	}
	d := &Directory{
		store: cfg.Store, log: cfg.Audit, keys: cfg.Keys, mail: cfg.Mail,
		domains: map[string]bool{}, nets: cfg.ManagementNets, issuer: cfg.Issuer,
		now: cfg.Now, rand: cfg.Rand, kdf: argon, nodes: map[string]*fwNode{}, begun: map[string]int{}, strays: map[string]*stray{},
		hashing: map[string]gate{DoorPortal: make(gate, loginsAtOnce), DoorConsole: make(gate, loginsAtOnce)},
	}
	for _, dom := range cfg.Domains {
		dom = strings.ToLower(strings.TrimSpace(dom))
		if !domainRE.MatchString(dom) {
			return nil, fmt.Errorf("account: %q is not a mail domain", dom)
		}
		d.domains[dom] = true
	}
	if len(d.domains) == 0 {
		return nil, errors.New("account: at least one company mail domain is required")
	}
	if d.issuer == "" {
		d.issuer = "the DVC Gate KMS"
	}
	if d.now == nil {
		d.now = time.Now
	}
	if d.rand == nil {
		d.rand = rand.Reader
	}
	return d, nil
}

// CheckRoles applies the rules on the mockup's users screen: an auditor
// holds no other role, and a key administrator is not also an operator.
func CheckRoles(roles []string) error {
	if len(roles) == 0 {
		return invalid("at least one role is required")
	}
	seen := map[string]bool{}
	for _, r := range roles {
		switch r {
		case RoleUser, RoleOperator, RoleSecurity, RoleKeyAdmin, RoleAuditor:
		default:
			return invalidAs("role", "%q is not a role", r)
		}
		if seen[r] {
			return invalid("role %q is given twice", r)
		}
		seen[r] = true
	}
	if seen[RoleAuditor] && len(roles) > 1 {
		return invalid("an auditor cannot hold another role")
	}
	if seen[RoleKeyAdmin] && seen[RoleOperator] {
		return invalid("a key administrator cannot also be an operator")
	}
	return nil
}

// Account is a stored account. The fields that prove identity are
// ciphertexts.
type account struct {
	Email      string    `json:"email"`
	Name       string    `json:"name"`
	Dept       string    `json:"dept,omitempty"`
	Phone      string    `json:"phone"`
	IP         string    `json:"ip"`
	Roles      []string  `json:"roles"`
	Approver   bool      `json:"approver,omitempty"`
	State      string    `json:"state"`
	Before     string    `json:"before,omitempty"` // state to return to when unlocked
	LockReason string    `json:"lock_reason,omitempty"`
	Request    string    `json:"request"` // R-number, or bySetup
	ApprovedBy []string  `json:"approved_by,omitempty"`
	ResetBy    []string  `json:"reset_by,omitempty"` // who is told when an MFA reset is finished: those who approved it
	Created    time.Time `json:"created"`
	Activated  time.Time `json:"activated,omitempty"`
	LastLogin  time.Time `json:"last_login,omitempty"`

	Password     string    `json:"password,omitempty"`
	OTP          string    `json:"otp,omitempty"`
	OTPStep      int64     `json:"otp_step,omitempty"` // last step accepted
	PendingOTP   string    `json:"pending_otp,omitempty"`
	Recovery     string    `json:"recovery,omitempty"` // the codes left, as one ciphertext
	RecoveryLeft int       `json:"recovery_left,omitempty"`
	ActivationID string    `json:"activation_id,omitempty"`
	Failures     int       `json:"failures,omitempty"`
	LockedUntil  time.Time `json:"locked_until,omitempty"`
	Seats        []seat    `json:"seats,omitempty"` // addresses it logged in from lately

	PasswordSet  time.Time   `json:"password_set,omitempty"`  // when the password in use was chosen
	OTPSet       time.Time   `json:"otp_set,omitempty"`       // when the OTP in use was registered
	RecoverySet  time.Time   `json:"recovery_set,omitempty"`  // when the recovery codes were issued
	PendingUntil time.Time   `json:"pending_until,omitempty"` // a new OTP being registered from the settings page
	PendingBy    string      `json:"pending_by,omitempty"`    // the session that is registering it
	PendingTries int         `json:"pending_tries,omitempty"`
	Recent       []AuthEvent `json:"recent,omitempty"`
}

// AuthEvent is one time an account proved, or failed to prove, who it
// is. Its owner is shown the last ones, so that a try that was not
// theirs is noticed by the one person who can tell.
type AuthEvent struct {
	At    time.Time `json:"at"`
	What  string    `json:"what"`            // the action of the audit record: account.login, account.request.approve, …
	About string    `json:"about,omitempty"` // what an OTP was asked for again for: the number of a request, or an account
	How   string    `json:"how"`             // password, otp, otp+mail, otp+recovery, password+otp
	From  string    `json:"from,omitempty"`  // the address it came from
	OK    bool      `json:"ok"`
}

// How many an account keeps. The audit log keeps them all.
const recentEvents = 10

func (a *account) note(e AuthEvent) {
	a.Recent = append(a.Recent, e)
	if n := len(a.Recent); n > recentEvents {
		a.Recent = append([]AuthEvent{}, a.Recent[n-recentEvents:]...)
	}
}

// AccountInfo is what the screens see of an account.
type AccountInfo struct {
	Email       string
	Name        string
	Dept        string
	Phone       string
	IP          string
	Roles       []string
	Approver    bool
	State       string
	LockReason  string
	Recovery    int  // recovery codes left
	MFA         bool // an OTP is set up
	Created     time.Time
	LastLogin   time.Time
	LockedUntil time.Time
	Shut        []Shut   // addresses it takes no password from for a while
	Opens       []string // the closed doors it has business at: DoorDevices, DoorConsole
	Share       int      // number of the key share its owner keeps, 0 for none, ShareUnknown
}

// ShareUnknown is the Share of every account while nobody has said who
// keeps the key shares.
const ShareUnknown = -1

func (a *account) info() AccountInfo {
	return AccountInfo{
		Email: a.Email, Name: a.Name, Dept: a.Dept, Phone: a.Phone, IP: a.IP,
		Roles: append([]string{}, a.Roles...), Approver: a.Approver, State: a.State,
		LockReason: a.LockReason, Recovery: a.RecoveryLeft, MFA: a.OTP != "", Created: a.Created,
		LastLogin: a.LastLogin, LockedUntil: a.LockedUntil, Opens: a.opens(),
	}
}

// usable reports whether the account can log in and act.
func (a *account) usable() bool { return a.State == StateActivated || a.State == StateActive }

// Contact is an approver as an applicant is shown one: the user asked for
// name, mail address and phone number on the receipt.
type Contact struct {
	Name  string
	Email string
	Phone string
	Roles []string
}

// Approval is one approver's yes.
type Approval struct {
	By string    `json:"by"`
	At time.Time `json:"at"`
}

type request struct {
	ID     string `json:"id,omitempty"` // R-number, once received
	Email  string `json:"email"`
	Name   string `json:"name"`
	Dept   string `json:"dept"`
	Phone  string `json:"phone"`
	IP     string `json:"ip"`
	Role   string `json:"role"`
	Reason string `json:"reason"`
	State  string `json:"state"`

	Code        string    `json:"code,omitempty"`
	CodeExpires time.Time `json:"code_expires,omitempty"`
	CodeTries   int       `json:"code_tries,omitempty"`
	CodeSends   int       `json:"code_sends,omitempty"`

	Created      time.Time  `json:"created"`
	Received     time.Time  `json:"received,omitempty"`
	Expires      time.Time  `json:"expires,omitempty"`
	Closed       time.Time  `json:"closed,omitempty"`
	Approvals    []Approval `json:"approvals,omitempty"`
	RejectedBy   string     `json:"rejected_by,omitempty"`
	RejectReason string     `json:"reject_reason,omitempty"`
}

// RequestInfo is an application as the approval screen shows it.
type RequestInfo struct {
	ID           string
	Email        string
	Name         string
	Dept         string
	Phone        string
	IP           string
	Role         string
	Reason       string
	State        string
	Received     time.Time
	Expires      time.Time
	Closed       time.Time
	Approvals    []Approval
	RejectedBy   string
	RejectReason string
	// Warnings are for the approvers to weigh: the IP is used by another
	// account, or lies outside the management networks.
	Warnings []string
	Mails    []Delivery // how its mails fared
}

// Receipt is what an applicant sees once the application is received.
type Receipt struct {
	ID        string
	IP        string
	Expires   time.Time
	Need      int
	Approvers []Contact
}

// Doors a login comes in by.
const (
	DoorPortal = "portal" // the account pages: from any address
	// The management console: only from the account's own IP, and only
	// for an account with a role there or the approval right. The door
	// to the devices comes with device access; it is not built.
	DoorConsole = "console"
)

// Identity is who logged in.
type Identity struct {
	Door       string
	Email      string
	Name       string
	Roles      []string
	Approver   bool
	IP         string
	FirstLogin bool
	Session    string    // the token of the session, at a login only
	Until      time.Time // when the session ends if it is not used again
}

type activation struct {
	Email   string    `json:"email"`
	Secret  string    `json:"secret"` // ciphertext
	Expires time.Time `json:"expires"`
	Tries   int       `json:"tries,omitempty"`
}

type ticket struct {
	Email       string    `json:"email,omitempty"` // empty: nothing can come of this login
	Door        string    `json:"door"`
	Code        string    `json:"code"`
	CodeExpires time.Time `json:"code_expires"`
	Sends       int       `json:"sends,omitempty"`
	Source      string    `json:"source,omitempty"`
}

// Keys of the aux bucket.
const (
	auxSetup      = "setup"
	auxCounter    = "counter/request"
	auxRate       = "rate/"
	auxActivation = "activation/"
	auxTicket     = "ticket/"
)

// bySetup stands where the number of an application would, in the account
// of a first administrator.
const bySetup = "setup"

var (
	domainRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	localRE  = regexp.MustCompile(`^[a-z0-9_+-]+(\.[a-z0-9_+-]+)*$`)
	linkRE   = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://|\bwww\.|\bmailto:`)
	phoneRE  = regexp.MustCompile(`^\+?[0-9][0-9 -]{5,30}$`)
)

// normEmail lower-cases an address and checks its form. It does not check
// the domain.
func normEmail(s string) (email, domain string, err error) {
	s = strings.ToLower(strings.TrimSpace(s))
	local, dom, ok := strings.Cut(s, "@")
	if !ok || len(s) > 254 || len(local) > 64 || !localRE.MatchString(local) || !domainRE.MatchString(dom) {
		return "", "", invalidAs("email", "that is not a mail address")
	}
	return s, dom, nil
}

// CompanyAddress checks that s is a mail address in one of the company's
// domains and returns it as the directory writes addresses.
func (d *Directory) CompanyAddress(s string) (string, error) {
	email, domain, err := normEmail(s)
	if err != nil {
		return "", err
	}
	if !d.domains[domain] {
		return "", invalidAs("email.domain", "use your company mail address")
	}
	return email, nil
}

// text checks a line a person typed: not empty unless allowed, no more
// than max letters, nothing that does not show, and no web address.
//
// Most of these lines are read by somebody else, in a mail of this
// product or on the page where they decide. A character that turns the
// writing direction or breaks the line makes such a text say something it
// does not, and a link in one would come with this product's name on it.
func text(field, s string, max int, required bool) (string, error) {
	s = strings.TrimSpace(s)
	name := strings.TrimPrefix(field, "the ")
	if s == "" && required {
		return "", invalidAs(name+".required", "%s is required", field)
	}
	if utf8.RuneCountInString(s) > max {
		return "", invalidAs(name+".long", "%s is too long", field)
	}
	if !utf8.ValidString(s) {
		return "", invalidAs(name+".characters", "%s has characters that cannot be used", field)
	}
	for _, r := range s {
		if unicode.In(r, unicode.C, unicode.Zl, unicode.Zp) {
			return "", invalidAs(name+".characters", "%s has characters that cannot be used", field)
		}
	}
	if linkRE.MatchString(s) {
		return "", invalidAs(name+".link", "%s has a web address in it", field)
	}
	return s, nil
}

func checkIP(s string) (string, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
		return "", invalidAs("ip", "the IP must be one fixed address")
	}
	return ip.Unmap().String(), nil
}

func (d *Directory) random(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(d.rand, b); err != nil {
		return nil, fmt.Errorf("account: no randomness: %w", err)
	}
	return b, nil
}

// digits returns a code of n decimal digits, each value equally likely.
func (d *Directory) digits(n int) (string, error) {
	out := make([]byte, 0, n)
	for len(out) < n {
		b, err := d.random(1)
		if err != nil {
			return "", err
		}
		if b[0] < 250 { // 250 is a multiple of ten: no digit is favoured
			out = append(out, '0'+b[0]%10)
		}
	}
	return string(out), nil
}

// Letters of the codes people type from a mail: no 0 and O, no 1 and I.
const codeLetters = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// letters returns n code letters, five bits each.
func (d *Directory) letters(n int) (string, error) {
	b, err := d.random(n)
	if err != nil {
		return "", err
	}
	for i := range b {
		b[i] = codeLetters[b[i]&31]
	}
	return string(b), nil
}

func group(s string) string {
	var parts []string
	for len(s) > 5 {
		parts, s = append(parts, s[:5]), s[5:]
	}
	return strings.Join(append(parts, s), "-")
}

// tidyCode takes a code as typed: any case, with or without the dashes.
func tidyCode(s string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(s)))
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func keyOf(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:16])
}

// seal encrypts a value under the key node's key for account secrets,
// bound to what it is and whose it is: a ciphertext moved to another
// field or another account does not open.
func (d *Directory) seal(a kms.Actor, use, owner string, value []byte) (string, error) {
	return d.keys.Encrypt(a, kms.OTPSeedKey, value, map[string]string{"use": use, "owner": owner})
}

func (d *Directory) open(a kms.Actor, use, owner, cipher string) ([]byte, error) {
	return d.keys.Decrypt(a, kms.OTPSeedKey, cipher, map[string]string{"use": use, "owner": owner})
}

// outcome is how a change ended, for the audit log and for the caller.
// result is what the caller gets back while the change is still kept: a
// wrong code is counted and recorded, and reported as ErrCode.
type outcome struct {
	action string
	target string
	detail map[string]string
	result error
	denied bool // refused, though the caller is told nothing of it
	mails  []Mail
}

// change runs fn in one store transaction and writes its outcome to the
// audit log before the transaction is committed. If the record cannot be
// written, nothing is changed.
func (d *Directory) change(a kms.Actor, fn func(tx *storage.Tx) (outcome, error)) error {
	var out outcome
	recorded := false
	err := d.store.Update(func(tx *storage.Tx) error {
		var err error
		if out, err = fn(tx); err != nil {
			return err
		}
		// A mail of a request is noted as on its way in the transaction
		// that decides it is sent: if the key node stops before the mail
		// is out, the note is what remains of it.
		if err := queue(tx, out.mails, d.now().UTC()); err != nil {
			return err
		}
		if a.From != "" && out.detail["from"] == "" {
			if out.detail == nil {
				out.detail = map[string]string{}
			}
			out.detail["from"] = a.From
		}
		ev := audit.Event{Actor: a.Name, Source: a.Source, Action: out.action, Target: out.target, Outcome: audit.OutcomeOK, Detail: out.detail}
		if out.result != nil || out.denied {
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
			// The record says it happened and the store says it did not.
			d.log.Append(audit.Event{Actor: a.Name, Source: a.Source, Action: storage.Undone(out.action, err), Target: out.target,
				Outcome: audit.OutcomeError, Detail: map[string]string{"error": err.Error()}})
		}
		return err
	}
	for _, m := range out.mails {
		d.mail.Send(m)
	}
	return out.result
}

func get[T any](tx *storage.Tx, bucket, key string) (*T, error) {
	raw := tx.Get(bucket, key)
	if raw == nil {
		return nil, ErrNotFound
	}
	v := new(T)
	if err := json.Unmarshal(raw, v); err != nil {
		return nil, fmt.Errorf("account: stored %s/%s is unreadable: %w", bucket, key, err)
	}
	return v, nil
}

func put(tx *storage.Tx, bucket, key string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return tx.Put(bucket, key, raw)
}

// each calls fn for the records of a bucket whose key has the prefix.
// The records are read first, so fn may change the bucket.
func each[T any](tx *storage.Tx, bucket, prefix string, fn func(key string, v *T) error) error {
	type rec struct {
		key string
		v   *T
	}
	var recs []rec
	err := tx.ForEach(bucket, func(key string, raw []byte) error {
		if !strings.HasPrefix(key, prefix) {
			return nil
		}
		v := new(T)
		if err := json.Unmarshal(raw, v); err != nil {
			return fmt.Errorf("account: stored %s/%s is unreadable: %w", bucket, key, err)
		}
		recs = append(recs, rec{key, v})
		return nil
	})
	if err != nil {
		return err
	}
	for _, r := range recs {
		if err := fn(r.key, r.v); err != nil {
			return err
		}
	}
	return nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// approvers lists the accounts that hold the approval right and can use
// it, in a fixed order.
func approvers(tx *storage.Tx) ([]*account, error) {
	var out []*account
	err := each(tx, storage.BucketAccounts, "", func(_ string, a *account) error {
		if a.Approver && a.usable() {
			out = append(out, a)
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Email < out[j].Email })
	return out, err
}

func contacts(as []*account) []Contact {
	out := make([]Contact, 0, len(as))
	for _, a := range as {
		out = append(out, Contact{Name: a.Name, Email: a.Email, Phone: a.Phone, Roles: append([]string{}, a.Roles...)})
	}
	return out
}

// Approvers returns everyone who holds the approval right and can use it.
func (d *Directory) Approvers() ([]Contact, error) {
	var out []Contact
	err := d.store.View(func(tx *storage.Tx) error {
		as, err := approvers(tx)
		out = contacts(as)
		return err
	})
	return out, err
}

// Accounts lists every account, by mail address.
func (d *Directory) Accounts() ([]AccountInfo, error) {
	var out []AccountInfo
	root, err := d.keys.RootKey()
	if err != nil {
		return nil, err
	}
	err = d.store.View(func(tx *storage.Tx) error {
		shut, err := shuts(tx, d.now().UTC())
		if err != nil {
			return err
		}
		return each(tx, storage.BucketAccounts, "", func(_ string, a *account) error {
			info := a.info()
			info.Shut = shut[a.Email]
			info.Share = ShareUnknown
			if len(root.Holders) > 0 {
				info.Share = 1 + slices.Index(root.Holders, a.Email)
			}
			out = append(out, info)
			return nil
		})
	})
	return out, err
}

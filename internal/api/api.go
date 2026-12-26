// Package api is the key node's HTTP interface.
//
// There are two ways in, with the same routes:
//
//   - The network listener (the "key API"). It only speaks TLS 1.3 with a
//     client certificate. The certificate's common name selects a client
//     entry in the configuration, and a client may only do what its entry
//     allows. A certificate without an entry may do nothing.
//   - The local admin socket, a Unix socket on the key node itself. Whoever
//     can open it (file permissions decide) may do everything. It is for
//     the operator at the server's own console.
package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/backup"
	"github.com/noainred/thedvc_kms/internal/cluster"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/listen"
	"github.com/noainred/thedvc_kms/internal/nodes"
	"github.com/noainred/thedvc_kms/internal/recovery"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// Permissions a client entry can list.
const (
	PermStatus     = "sys.status"   // read the seal state
	PermUnseal     = "sys.unseal"   // enter key shares
	PermSeal       = "sys.seal"     // seal the key node
	PermKeysRead   = "keys.read"    // list keys and read public keys
	PermKeysManage = "keys.manage"  // create and rotate keys, change versions, re-wrap the vault
	PermEncrypt    = "keys.encrypt" // encrypt and re-wrap with the keys listed in "keys"
	PermDecrypt    = "keys.decrypt" // decrypt with the keys listed in "keys"
	PermSign       = "keys.sign"    // sign and verify with the keys listed in "keys"
	PermVaultRead  = "vault.read"   // read device account secrets
	PermVaultWrite = "vault.write"  // store and delete device account secrets
	PermVaultList  = "vault.list"   // list the vault without values

	PermAccountsApply  = "accounts.apply"  // pass on applications, their mail codes and activations
	PermAccountsLogin  = "accounts.login"  // pass on logins and get back who logged in
	PermAccountsRead   = "accounts.read"   // read the lists of accounts, applications and changes, for somebody logged in who may
	PermAccountsSelf   = "accounts.self"   // pass on what a person asks about their own account, and requests to change an account
	PermAccountsDecide = "accounts.decide" // pass on approvals and rejections, each with the approver's OTP
	PermAccountsManage = "accounts.manage" // pass on account locks, new activation codes and mails sent again
	PermAccountsIPs    = "accounts.ips"    // a node's firewall: be told the addresses to let in

	// permLocal is held by the local admin socket only. It cannot be
	// listed for a client.
	permLocal = "(local)"
	// permNode is held by every caller whose certificate this key node
	// issued. It cannot be listed either.
	permNode = "(node)"
)

var knownPerms = map[string]bool{
	PermStatus: true, PermUnseal: true, PermSeal: true,
	PermKeysRead: true, PermKeysManage: true, PermEncrypt: true, PermDecrypt: true, PermSign: true,
	PermVaultRead: true, PermVaultWrite: true, PermVaultList: true,
	PermAccountsApply: true, PermAccountsLogin: true, PermAccountsRead: true, PermAccountsSelf: true,
	PermAccountsDecide: true, PermAccountsManage: true, PermAccountsIPs: true,
}

// Client is one caller of the key API: the common name of its certificate
// and what it may do.
type Client struct {
	Name  string   `json:"name"`
	Allow []string `json:"allow"`
	// Keys limits keys.encrypt, keys.decrypt and keys.sign to these key
	// names. A name ending in "*" covers every key that starts with what
	// comes before it ("vault-cred-*"); "*" alone means every key. Empty
	// means none. No pattern covers the key of the account secrets: the
	// key node alone uses that one.
	Keys []string `json:"keys,omitempty"`
	// Door says which logins this client passes on: "portal" for the
	// account pages, "console" for device access and the management
	// console, where an account logs in only from its own IP. Required
	// with accounts.login. It is set here and not in the request, so that
	// a node cannot pick the laxer door for itself.
	Door string `json:"door,omitempty"`
}

func (c *Client) allows(perm, key string) bool {
	ok := false
	for _, p := range c.Allow {
		if p == perm {
			ok = true
		}
	}
	if !ok {
		return false
	}
	if key == "" {
		return true
	}
	if kms.Internal(key) {
		return false
	}
	for _, k := range c.Keys {
		if k == key {
			return true
		}
		if prefix, ok := strings.CutSuffix(k, "*"); ok && strings.HasPrefix(key, prefix) {
			return true
		}
	}
	return false
}

// Hardening says which process protections are in force. It is shown in
// the status so that monitoring can alert when one is missing.
type Hardening struct {
	MemoryLocked bool `json:"memory_locked"`
	CoreDumpsOff bool `json:"core_dumps_off"`
}

// Server serves the key node's HTTP interface.
type Server struct {
	core     *kms.Core
	accounts *account.Directory
	// mailTest sends a test mail; mailTested is set once one arrived at
	// the mail server since this process started.
	mailTest   func(ctx context.Context, to string) error
	mailTested atomic.Bool
	mailLogin  MailLogin
	backups    Backups
	recovery   Recovery
	cluster    Cluster
	nodes      *nodes.Directory // nil when the company's CA certifies the callers
	clients    map[string]*Client
	firewalls  []string // the clients that are a node's firewall, in the order listed
	hardening  Hardening
	version    string
	logf       func(format string, args ...any)
}

// SetVersion sets the program version the status answer reports. The
// installer reads it to know which release is really running. Call it
// before serving.
func (s *Server) SetVersion(v string) { s.version = v }

// SetAccounts gives the server the account directory. Without one the
// account routes answer that accounts are not set up. Call it before
// serving.
func (s *Server) SetAccounts(d *account.Directory) { s.accounts = d }

// SetMailTest gives the server the way to send a test mail. The first
// administrators get their activation codes by mail and cannot be
// registered twice, so they are registered only after a test mail was
// taken by the mail server. Call it before serving.
func (s *Server) SetMailTest(fn func(ctx context.Context, to string) error) { s.mailTest = fn }

// MailLogin keeps the key node's password at the mail server.
type MailLogin interface {
	Set(a kms.Actor, password string) error
	Clear(a kms.Actor) error
	IsSet() (bool, time.Time, error)
}

// SetMailLogin gives the server the place the mail server password is
// kept, for a mail server that wants a login. Call it before serving.
func (s *Server) SetMailLogin(l MailLogin) { s.mailLogin = l }

// New builds a server. It refuses a client list with unknown permissions
// or repeated names, so that a typing mistake cannot widen or silently
// drop access.
func New(core *kms.Core, clients []Client, h Hardening) (*Server, error) {
	s := &Server{core: core, clients: map[string]*Client{}, hardening: h, logf: log.Printf}
	for i := range clients {
		c := clients[i]
		if c.Name == "" {
			return nil, errors.New("api: a client has no name")
		}
		if _, dup := s.clients[c.Name]; dup {
			return nil, fmt.Errorf("api: client %q is listed twice", c.Name)
		}
		for _, p := range c.Allow {
			if !knownPerms[p] {
				return nil, fmt.Errorf("api: client %q has unknown permission %q", c.Name, p)
			}
		}
		for _, k := range c.Keys {
			if k == "" || strings.Contains(strings.TrimSuffix(k, "*"), "*") {
				return nil, fmt.Errorf("api: client %q has key pattern %q; a pattern is a key name, optionally ending in one \"*\"", c.Name, k)
			}
			if kms.Internal(k) {
				return nil, fmt.Errorf("api: client %q lists the key %q; only the key node itself uses it. For logins give the client accounts.login instead", c.Name, k)
			}
		}
		login := c.allows(PermAccountsLogin, "")
		switch {
		case c.Door != "" && c.Door != account.DoorPortal && c.Door != account.DoorConsole:
			return nil, fmt.Errorf("api: client %q has door %q; it is %q or %q", c.Name, c.Door, account.DoorPortal, account.DoorConsole)
		case login && c.Door == "":
			return nil, fmt.Errorf("api: client %q has %s and no door", c.Name, PermAccountsLogin)
		case !login && c.Door != "":
			return nil, fmt.Errorf("api: client %q has a door and not %s", c.Name, PermAccountsLogin)
		}
		for _, p := range []string{PermAccountsRead, PermAccountsSelf, PermAccountsDecide, PermAccountsManage} {
			if !login && c.allows(p, "") {
				return nil, fmt.Errorf("api: client %q has %s and not %s; those requests are made for somebody it logged in", c.Name, p, PermAccountsLogin)
			}
		}
		// A node's firewall runs apart from its pages. What it is given
		// here is the addresses and nothing about people.
		if c.allows(PermAccountsIPs, "") {
			for _, p := range c.Allow {
				if p != PermAccountsIPs && p != PermStatus {
					return nil, fmt.Errorf("api: client %q has %s and %s; a node's firewall has a certificate of its own, with nothing else", c.Name, PermAccountsIPs, p)
				}
			}
			s.firewalls = append(s.firewalls, c.Name)
		}
		s.clients[c.Name] = &c
	}
	return s, nil
}

// TLSConfig builds the key API's TLS configuration: TLS 1.3 only, and every
// connection must present a certificate signed by the client CA.
func TLSConfig(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("api: loading the server certificate: %w", err)
	}
	pem, err := os.ReadFile(clientCAFile)
	if err != nil {
		return nil, fmt.Errorf("api: reading the client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("api: no certificate found in %s", clientCAFile)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}, nil
}

// caller is who is making a request.
type caller struct {
	actor  kms.Actor
	client *Client // nil for the local admin socket
	local  bool
	node   nodes.Who // set when the key node issued the caller's certificate
}

func (c caller) allows(perm, key string) bool {
	if c.local {
		// The local admin runs the key node. It does not log in for
		// people, and it does not use the key of the account secrets
		// either.
		switch perm {
		case PermAccountsApply, PermAccountsLogin, PermAccountsRead, PermAccountsSelf, PermAccountsDecide, PermAccountsManage, PermAccountsIPs:
			return false
		case PermEncrypt, PermDecrypt:
			return !kms.Internal(key)
		case permNode:
			return false
		}
		return true
	}
	if perm == permNode {
		return c.client != nil && c.node.Name != ""
	}
	return perm != permLocal && c.client != nil && c.client.allows(perm, key)
}

// NetworkHandler serves the key API. It must sit behind TLSConfig, or
// behind the TLS settings of the directory of the nodes if there is one.
func (s *Server) NetworkHandler() http.Handler {
	identify := s.certified
	if s.nodes != nil {
		identify = s.known
	}
	return s.routes(func(r *http.Request) (caller, error) {
		c, err := identify(r)
		if err == nil && !c.node.RenewOnly {
			// Connections of nobody known are the first to go when there is
			// no more room.
			listen.Vouch(r.Context())
		}
		return c, err
	})
}

// certified says who a request is from by a certificate of the company's
// CA, which TLS has checked.
func (s *Server) certified(r *http.Request) (caller, error) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return caller{}, errNoCertificate
	}
	name := r.TLS.VerifiedChains[0][0].Subject.CommonName
	c := caller{actor: kms.Actor{Name: name, Source: r.RemoteAddr}}
	if name == "" {
		c.actor.Name = "(certificate without a name)"
		return c, nil
	}
	c.client = s.clients[name]
	return c, nil
}

// LocalHandler serves the local admin socket.
func (s *Server) LocalHandler() http.Handler {
	return s.routes(func(*http.Request) (caller, error) {
		return caller{actor: kms.Actor{Name: "local-admin", Source: "admin socket"}, local: true}, nil
	})
}

var errNoCertificate = errors.New("api: no verified client certificate")

const maxBody = 1 << 20

type handler func(c caller, r *http.Request) (any, error)

func (s *Server) routes(identify func(*http.Request) (caller, error)) http.Handler {
	mux := http.NewServeMux()
	// add registers one route. keyScoped routes check the permission
	// against the key named in the path.
	add := func(pattern, perm string, keyScoped bool, h handler) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			c, err := identify(r)
			if errors.Is(err, errNoCertificate) {
				writeError(w, http.StatusUnauthorized, "a client certificate is required")
				return
			}
			if err == nil && c.node.RenewOnly && perm != permNode {
				err = nodes.ErrRefused
			}
			if err != nil {
				s.fault(w, r, err)
				return
			}
			key := ""
			if keyScoped {
				key = r.PathValue("name")
			}
			if !c.allows(perm, key) {
				if err := s.core.Denied(c.actor, "api.denied", r.Method+" "+r.URL.EscapedPath(), perm); err != nil {
					s.logf("api: could not record a denied request: %v", err)
				}
				writeError(w, http.StatusForbidden, "not allowed")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
			out, err := h(c, r)
			if err != nil {
				s.fault(w, r, err)
				return
			}
			writeJSON(w, http.StatusOK, out)
		})
	}

	s.accountRoutes(add)
	s.backupRoutes(add)
	s.shareRoutes(add)
	s.nodeRoutes(add)
	s.recoveryRoutes(add)
	s.clusterRoutes(add)

	add("GET /v1/sys/status", PermStatus, false, func(caller, *http.Request) (any, error) {
		return statusOut{s.core.Status(), s.hardening, s.version}, nil
	})
	add("POST /v1/sys/init", permLocal, false, func(c caller, r *http.Request) (any, error) {
		var in struct {
			Shares    int `json:"shares"`
			Threshold int `json:"threshold"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		parts, err := s.core.Init(c.actor, in.Shares, in.Threshold)
		if err != nil {
			return nil, err
		}
		out := struct {
			Shares []string `json:"shares"`
		}{}
		for _, p := range parts {
			out.Shares = append(out.Shares, hex.EncodeToString(p))
			for i := range p {
				p[i] = 0
			}
		}
		return out, nil
	})
	add("POST /v1/sys/unseal", PermUnseal, false, func(c caller, r *http.Request) (any, error) {
		var in struct {
			Share string `json:"share"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		share, err := decodeShare(in.Share)
		if err != nil {
			return nil, err
		}
		st, err := s.core.Unseal(c.actor, share)
		clear(share)
		if err != nil {
			return nil, err
		}
		return statusOut{st, s.hardening, s.version}, nil
	})
	add("POST /v1/sys/unseal/reset", PermUnseal, false, func(c caller, r *http.Request) (any, error) {
		st, err := s.core.ResetUnseal(c.actor)
		if err != nil {
			return nil, err
		}
		return statusOut{st, s.hardening, s.version}, nil
	})
	add("POST /v1/sys/seal", PermSeal, false, func(c caller, r *http.Request) (any, error) {
		if err := s.core.Seal(c.actor); err != nil {
			return nil, err
		}
		return statusOut{s.core.Status(), s.hardening, s.version}, nil
	})

	add("GET /v1/keys", PermKeysRead, false, func(caller, *http.Request) (any, error) {
		keys, err := s.core.ListKeys()
		if err != nil {
			return nil, err
		}
		return struct {
			Keys []kms.KeyInfo `json:"keys"`
		}{keys}, nil
	})
	add("POST /v1/keys", PermKeysManage, false, func(c caller, r *http.Request) (any, error) {
		var in struct {
			Name string `json:"name"`
			Type string `json:"type"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return s.core.CreateKey(c.actor, in.Name, in.Type)
	})
	add("GET /v1/keys/{name}", PermKeysRead, false, func(c caller, r *http.Request) (any, error) {
		return s.core.Key(r.PathValue("name"))
	})
	add("GET /v1/keys/{name}/public", PermKeysRead, false, func(c caller, r *http.Request) (any, error) {
		pubs, err := s.core.PublicKeys(r.PathValue("name"))
		if err != nil {
			return nil, err
		}
		return PublicKeys{Versions: pubs}, nil
	})
	add("POST /v1/keys/{name}/rotate", PermKeysManage, false, func(c caller, r *http.Request) (any, error) {
		return s.core.RotateKey(c.actor, r.PathValue("name"))
	})
	add("POST /v1/keys/{name}/versions/{version}/{op}", PermKeysManage, false, func(c caller, r *http.Request) (any, error) {
		version, err := strconv.Atoi(r.PathValue("version"))
		if err != nil {
			return nil, fmt.Errorf("%w: the version is not a number", kms.ErrInvalid)
		}
		if r.PathValue("op") != "retire" {
			return nil, fmt.Errorf("%w: unknown operation", kms.ErrNotFound)
		}
		return s.core.RetireVersion(c.actor, r.PathValue("name"), version)
	})
	for op, fn := range map[string]func(kms.Actor, string) (kms.KeyInfo, error){
		"disable":           s.core.DisableKey,
		"enable":            s.core.EnableKey,
		"schedule-deletion": s.core.ScheduleKeyDeletion,
		"cancel-deletion":   s.core.CancelKeyDeletion,
	} {
		add("POST /v1/keys/{name}/"+op, PermKeysManage, false, func(c caller, r *http.Request) (any, error) {
			return fn(c.actor, r.PathValue("name"))
		})
	}

	type cryptoIn struct {
		Plaintext  []byte            `json:"plaintext"`
		Ciphertext string            `json:"ciphertext"`
		Message    []byte            `json:"message"`
		Signature  string            `json:"signature"`
		Context    map[string]string `json:"context"`
	}
	add("POST /v1/keys/{name}/encrypt", PermEncrypt, true, func(c caller, r *http.Request) (any, error) {
		var in cryptoIn
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		ct, err := s.core.Encrypt(c.actor, r.PathValue("name"), in.Plaintext, in.Context)
		if err != nil {
			return nil, err
		}
		return struct {
			Ciphertext string `json:"ciphertext"`
		}{ct}, nil
	})
	add("POST /v1/keys/{name}/decrypt", PermDecrypt, true, func(c caller, r *http.Request) (any, error) {
		var in cryptoIn
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		pt, err := s.core.Decrypt(c.actor, r.PathValue("name"), in.Ciphertext, in.Context)
		if err != nil {
			return nil, err
		}
		return struct {
			Plaintext []byte `json:"plaintext"`
		}{pt}, nil
	})
	add("POST /v1/keys/{name}/rewrap", PermEncrypt, true, func(c caller, r *http.Request) (any, error) {
		var in cryptoIn
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		ct, err := s.core.Rewrap(c.actor, r.PathValue("name"), in.Ciphertext, in.Context)
		if err != nil {
			return nil, err
		}
		return struct {
			Ciphertext string `json:"ciphertext"`
		}{ct}, nil
	})
	add("POST /v1/keys/{name}/sign", PermSign, true, func(c caller, r *http.Request) (any, error) {
		var in cryptoIn
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		sig, err := s.core.Sign(c.actor, r.PathValue("name"), in.Message)
		if err != nil {
			return nil, err
		}
		return struct {
			Signature string `json:"signature"`
		}{sig}, nil
	})
	add("POST /v1/keys/{name}/verify", PermSign, true, func(c caller, r *http.Request) (any, error) {
		var in cryptoIn
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		ok, err := s.core.Verify(r.PathValue("name"), in.Message, in.Signature)
		if err != nil {
			return nil, err
		}
		return struct {
			Valid bool `json:"valid"`
		}{ok}, nil
	})

	add("GET /v1/vault", PermVaultList, false, func(caller, *http.Request) (any, error) {
		list, err := s.core.ListSecrets()
		if err != nil {
			return nil, err
		}
		return struct {
			Secrets []kms.SecretInfo `json:"secrets"`
		}{list}, nil
	})
	add("POST /v1/vault/rewrap", PermKeysManage, false, func(c caller, r *http.Request) (any, error) {
		return s.core.RewrapSecrets(c.actor)
	})
	add("PUT /v1/vault/{device}/{account}", PermVaultWrite, false, func(c caller, r *http.Request) (any, error) {
		var in struct {
			Kind  string `json:"kind"`
			Value []byte `json:"value"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return s.core.PutSecret(c.actor, r.PathValue("device"), r.PathValue("account"), in.Kind, in.Value)
	})
	add("GET /v1/vault/{device}/{account}", PermVaultRead, false, func(c caller, r *http.Request) (any, error) {
		version := 0
		if v := r.URL.Query().Get("version"); v != "" {
			var err error
			if version, err = strconv.Atoi(v); err != nil || version < 1 {
				return nil, fmt.Errorf("%w: the version is not a positive number", kms.ErrInvalid)
			}
		}
		value, info, err := s.core.GetSecret(c.actor, r.PathValue("device"), r.PathValue("account"), version, r.URL.Query().Get("reason"))
		if err != nil {
			return nil, err
		}
		return struct {
			Value []byte         `json:"value"`
			Info  kms.SecretInfo `json:"info"`
		}{value, info}, nil
	})
	add("DELETE /v1/vault/{device}/{account}", PermVaultWrite, false, func(c caller, r *http.Request) (any, error) {
		if err := s.core.DeleteSecret(c.actor, r.PathValue("device"), r.PathValue("account")); err != nil {
			return nil, err
		}
		return struct{}{}, nil
	})
	return mux
}

// fault answers with what went wrong.
func (s *Server) fault(w http.ResponseWriter, r *http.Request, err error) {
	status, msg := classify(err)
	if status == http.StatusInternalServerError {
		s.logf("api: %s %s: %v", r.Method, r.URL.EscapedPath(), err)
	}
	reason := account.Reason(err)
	if errors.Is(err, nodes.ErrRefused) {
		reason = ReasonNode
	}
	writeFault(w, status, msg, reason)
}

type statusOut struct {
	kms.Status
	Hardening
	Version string `json:"version"`
}

// PublicKeys is the answer of GET /v1/keys/{name}/public, and the file
// format the offline audit check reads.
type PublicKeys struct {
	Versions map[int][]byte `json:"versions"`
}

// decode reads a JSON body. An empty body leaves v as it is. Unknown
// fields are an error, so a misspelt field is not silently ignored.
func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return fmt.Errorf("%w: the request is larger than %d bytes", kms.ErrInvalid, maxBody)
		}
		return fmt.Errorf("%w: the request is not the expected JSON", kms.ErrInvalid)
	}
	if dec.More() {
		return fmt.Errorf("%w: the request holds more than one JSON value", kms.ErrInvalid)
	}
	return nil
}

// classify turns an error into an HTTP status and a message that is safe
// to show the caller.
func classify(err error) (int, string) {
	switch {
	case errors.Is(err, kms.ErrSealUnrecorded):
		return http.StatusInternalServerError, trim(err)
	case errors.Is(err, kms.ErrAudit), errors.Is(err, account.ErrAudit):
		return http.StatusInternalServerError, "the audit log cannot be written; nothing was done"
	case errors.Is(err, storage.ErrUnsettled):
		return http.StatusInternalServerError, "this key node lost the lead in the middle of the change; whether it was kept shows at the key node that leads now"
	case errors.Is(err, cluster.ErrNotLeader):
		return http.StatusServiceUnavailable, "another key node leads now; nothing was done here"
	case errors.Is(err, cluster.ErrInvalid):
		return http.StatusBadRequest, trim(err)
	case errors.Is(err, storage.ErrInDoubt):
		return http.StatusInternalServerError, "the disk did not confirm the change; whether it was kept shows when the key node has started again"
	case errors.Is(err, kms.ErrSealed):
		return http.StatusServiceUnavailable, "the key node is sealed"
	case errors.Is(err, kms.ErrNotInitialized):
		return http.StatusServiceUnavailable, "the key node is not initialized"
	case errors.Is(err, kms.ErrAlreadyInitialized):
		return http.StatusConflict, "the key node is already initialized"
	case errors.Is(err, kms.ErrUnsealFailed):
		return http.StatusBadRequest, "the shares do not rebuild the root key; enter them again from the start"
	case errors.Is(err, kms.ErrHandover):
		return http.StatusConflict, trim(err)
	case errors.Is(err, kms.ErrDecrypt):
		return http.StatusBadRequest, trim(err)
	case errors.Is(err, kms.ErrInvalid):
		return http.StatusBadRequest, trim(err)
	case errors.Is(err, kms.ErrNotFound):
		return http.StatusNotFound, trim(err)
	case errors.Is(err, kms.ErrExists), errors.Is(err, kms.ErrInUse), errors.Is(err, kms.ErrKeyState):
		return http.StatusConflict, trim(err)
	}
	if errors.Is(err, recovery.ErrUnconfirmed) {
		// Where that server is, and what is wrong with it, "kmsd recovery
		// status" says.
		return http.StatusServiceUnavailable, recovery.ErrUnconfirmed.Error()
	}
	if errors.Is(err, backup.ErrBusy) {
		return http.StatusConflict, "a backup is being made already"
	}
	if status, msg := classifyAccount(err); status != 0 {
		return status, msg
	}
	if status, msg := classifyNodes(err); status != 0 {
		return status, msg
	}
	return http.StatusInternalServerError, "internal error"
}

func trim(err error) string { return strings.TrimPrefix(err.Error(), "kms: ") }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) { writeFault(w, status, msg, "") }

// writeFault is writeError with the name of what was wrong with what a
// person typed, for the screen that shows it to them.
func writeFault(w http.ResponseWriter, status int, msg, reason string) {
	writeJSON(w, status, struct {
		Error  string `json:"error"`
		Reason string `json:"reason,omitempty"`
	}{msg, reason})
}

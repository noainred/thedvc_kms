package api

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/nodes"
)

// ReasonNode is in the answer to a node whose certificate is not good any
// more. It is told apart from a sealed key node by it: the node has to be
// enrolled again, or renew its certificate first.
const ReasonNode = "node"

// SetNodes makes the key node the CA of its callers: who calls is then
// asked of the directory of the nodes at every request. Without it the
// callers show certificates of the company's own, checked by TLSConfig.
// Call it before serving.
func (s *Server) SetNodes(d *nodes.Directory) { s.nodes = d }

var errNoNodes = fmt.Errorf("%w: this key node goes by certificates of the company's own (tls.cert, tls.key and tls.client_ca in its configuration); with \"names\" in \"tls\" instead it issues them itself", kms.ErrInvalid)

// approval is one approver's word, given at the key node.
type approval struct {
	Email string `json:"email"`
	OTP   string `json:"otp"`
}

// NodeList is the answer to GET /v1/nodes.
type NodeList struct {
	// On is false when the company's own CA certifies the nodes.
	On bool `json:"on"`
	nodes.Overview
	// Approver says that it takes an approver's OTP to enroll a node and to
	// install a certificate of the node CA. Until the first administrators
	// have registered theirs there is nobody to ask.
	Approver bool `json:"approver"`
}

// NodeCode is the answer to POST /v1/nodes/{name}/code.
type NodeCode struct {
	Code  string    `json:"code,omitempty"`
	Until time.Time `json:"until,omitzero"`
}

// NodeCARequest is the answer to POST /v1/nodes/ca/request.
type NodeCARequest struct {
	Request string `json:"request"`
	Print   string `json:"print"` // SHA-256 of the public key in it
}

// needsApprover says whether there is an approver to ask.
func (s *Server) needsApprover() (bool, error) {
	if s.accounts == nil {
		return false, nil
	}
	return s.accounts.HasApprover()
}

// vouched checks the approver's word, if there is anybody to give one.
func (s *Server) vouched(a kms.Actor, by approval, action, target string) (string, error) {
	if s.accounts == nil {
		return "", nil
	}
	return s.accounts.Vouch(a, account.Approved{Email: by.Email, OTP: by.OTP}, action, target)
}

// nodeList is what there is to see of the nodes and their certificates.
func (s *Server) nodeList() (NodeList, error) {
	if s.nodes == nil {
		return NodeList{}, nil
	}
	all, err := s.nodes.List()
	if err != nil {
		return NodeList{}, err
	}
	need, err := s.needsApprover()
	return NodeList{true, all, need}, err
}

func (s *Server) nodeRoutes(add func(pattern, perm string, keyScoped bool, h handler)) {
	// The one thing a node asks for itself.
	add("POST /v1/node/renew", permNode, false, func(c caller, r *http.Request) (any, error) {
		var in struct {
			CSR []byte `json:"csr"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		is, err := s.nodes.Renew(c.actor, c.node, in.CSR)
		if err != nil {
			return nil, err
		}
		return is, nil
	})

	// Everything else is for the key node's own terminal: it decides who
	// the other nodes are.
	local := func(pattern string, h handler) {
		add(pattern, permLocal, false, func(c caller, r *http.Request) (any, error) {
			if s.nodes == nil {
				return nil, errNoNodes
			}
			return h(c, r)
		})
	}
	add("GET /v1/nodes", permLocal, false, func(caller, *http.Request) (any, error) { return s.nodeList() })
	local("POST /v1/nodes/ca/request", func(c caller, r *http.Request) (any, error) {
		var in struct {
			New bool `json:"new"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		req, print, err := s.nodes.Request(c.actor, in.New)
		if err != nil {
			return nil, err
		}
		return NodeCARequest{string(req), print}, nil
	})
	local("POST /v1/nodes/ca/install", func(c caller, r *http.Request) (any, error) {
		var in struct {
			Cert     string   `json:"cert"`
			Root     string   `json:"root"`
			NewRoot  bool     `json:"new_root"`
			Try      bool     `json:"try"` // only look whether it could be installed
			Approval approval `json:"approval"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		// An OTP is good once: it is not used up on something that fails
		// for another cause.
		next, err := s.nodes.Fits(c.actor, []byte(in.Cert), []byte(in.Root), in.NewRoot)
		if err != nil || in.Try {
			return next, err
		}
		by, err := s.vouched(c.actor, in.Approval, "node.ca.approve", next.Subject)
		if err != nil {
			return nil, err
		}
		return s.nodes.Install(c.actor, []byte(in.Cert), []byte(in.Root), in.NewRoot, by)
	})
	local("POST /v1/nodes/{name}/code", func(c caller, r *http.Request) (any, error) {
		var in struct {
			Reason   string   `json:"reason"`
			Try      bool     `json:"try"`
			Approval approval `json:"approval"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		name := r.PathValue("name")
		if err := s.nodes.CanEnroll(name); err != nil || in.Try {
			return NodeCode{}, err
		}
		reason, err := account.Reasoned(in.Reason)
		if err != nil {
			return nil, err
		}
		by, err := s.vouched(c.actor, in.Approval, "node.code.approve", name)
		if err != nil {
			return nil, err
		}
		code, until, err := s.nodes.NewCode(c.actor, name, reason, by)
		if err != nil {
			return nil, err
		}
		return NodeCode{code.String(), until}, nil
	})
	// Shutting a node out takes nobody's approval: it closes something, and
	// it may be urgent.
	local("POST /v1/nodes/{name}/revoke", func(c caller, r *http.Request) (any, error) {
		var in struct {
			Reason string `json:"reason"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		reason, err := account.Reasoned(in.Reason)
		if err != nil {
			return nil, err
		}
		return struct{}{}, s.nodes.Revoke(c.actor, r.PathValue("name"), reason, "")
	})
}

// known says which node a request on the network is from.
func (s *Server) known(r *http.Request) (caller, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return caller{}, errNoCertificate
	}
	a := kms.Actor{Source: r.RemoteAddr}
	who, err := s.nodes.Check(a, r.TLS.PeerCertificates[0])
	if err != nil {
		return caller{}, err
	}
	a.Name = who.Name
	return caller{actor: a, client: s.clients[who.Name], node: who}, nil
}

// classifyNodes is classify for what package nodes returns.
func classifyNodes(err error) (int, string) {
	switch {
	case errors.Is(err, nodes.ErrAudit):
		return http.StatusInternalServerError, "the audit log cannot be written; nothing was done"
	case errors.Is(err, nodes.ErrRefused):
		return http.StatusServiceUnavailable, "this node's certificate is not good any more; enroll the node again"
	case errors.Is(err, nodes.ErrTooSoon):
		return http.StatusTooManyRequests, "a certificate was issued to this node a moment ago"
	case errors.Is(err, nodes.ErrNoCA):
		return http.StatusConflict, "the node CA has no certificate that is good; see \"kmsd ca request\""
	}
	return 0, ""
}

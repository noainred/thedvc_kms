package api

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/cluster"
	"github.com/noainred/thedvc_kms/internal/identity"
	"github.com/noainred/thedvc_kms/internal/kms"
)

// ReasonFollower is in the answer of a key node while another one leads.
const ReasonFollower = "follower"

// Cluster is what a key node that can be one of several does about that.
type Cluster interface {
	// View says how the cluster is. in is false for a key node that is by
	// itself.
	View(ctx context.Context) (v cluster.View, in bool)
	Begin(ctx context.Context, a kms.Actor, reason, by string) error
	Invite(a kms.Actor, standby bool, reason, by string) (code string, until time.Time, err error)
	// Join with discard gives up what this key node holds. reason and by are
	// for that.
	Join(ctx context.Context, a kms.Actor, leader, code string, discard bool, reason, by string) error
	// Promote makes this key node go on alone because the others are gone.
	// numbers are those of the key shares that stand behind it.
	Promote(ctx context.Context, a kms.Actor, reason, numbers string) error
	// CanRemove says what speaks against it, before anybody approves it.
	CanRemove(name string) error
	Remove(a kms.Actor, name, reason, by string) error
	HandOver(a kms.Actor, to string) (string, error)
}

// SetCluster sets it. Call it before serving.
func (s *Server) SetCluster(c Cluster) { s.cluster = c }

// ClusterStatus is the answer to GET /v1/cluster.
type ClusterStatus struct {
	Configured bool         `json:"configured"` // this key node can be one of several
	In         bool         `json:"in"`         // and is
	View       cluster.View `json:"view"`
	// Approver says that it takes an approver's OTP to change it.
	Approver bool `json:"approver"`
}

// clusterRoutes are for the key node's own terminal only: they decide which
// other machines get everything the key node has.
func (s *Server) clusterRoutes(add func(pattern, perm string, keyScoped bool, h handler)) {
	type request struct {
		Reason   string   `json:"reason"`
		Approval approval `json:"approval"`
		Name     string   `json:"name"`
		Standby  bool     `json:"standby"`
		Leader   string   `json:"leader"`
		Code     string   `json:"code"`
		Discard  bool     `json:"discard"`
		Shares   []string `json:"shares"`
	}
	local := func(pattern string, h func(c caller, r *http.Request, in request) (any, error)) {
		add(pattern, permLocal, false, func(c caller, r *http.Request) (any, error) {
			if s.cluster == nil {
				return nil, fmt.Errorf("%w: this key node is by itself; for one of several, its configuration needs a \"cluster\" part", kms.ErrInvalid)
			}
			var in request
			if err := decode(r, &in); err != nil {
				return nil, err
			}
			return h(c, r, in)
		})
	}
	add("GET /v1/cluster", permLocal, false, func(_ caller, r *http.Request) (any, error) {
		if s.cluster == nil {
			return ClusterStatus{}, nil
		}
		st := ClusterStatus{Configured: true}
		st.View, st.In = s.cluster.View(r.Context())
		var err error
		st.Approver, err = s.needsApprover()
		return st, err
	})
	// decided is a change for which somebody gives a reason and, if there is
	// anybody to give one, an approver their OTP.
	decided := func(c caller, in request, target string) (reason, by string, err error) {
		if reason, err = account.Reasoned(in.Reason); err != nil {
			return "", "", err
		}
		if st := s.core.Status(); st.Sealed {
			return "", "", kms.ErrSealed // before an OTP is used up for nothing
		}
		by, err = s.vouched(c.actor, in.Approval, "cluster.approve", target)
		return reason, by, err
	}
	local("POST /v1/cluster/begin", func(c caller, r *http.Request, in request) (any, error) {
		if _, already := s.cluster.View(r.Context()); already {
			return nil, fmt.Errorf("%w: this key node is in a cluster already", kms.ErrInvalid)
		}
		reason, by, err := decided(c, in, "begin")
		if err != nil {
			return nil, err
		}
		return struct{}{}, s.cluster.Begin(r.Context(), c.actor, reason, by)
	})
	local("POST /v1/cluster/invite", func(c caller, r *http.Request, in request) (any, error) {
		if _, member := s.cluster.View(r.Context()); !member {
			return nil, fmt.Errorf("%w: this key node is not in a cluster; begin one first", kms.ErrInvalid)
		}
		reason, by, err := decided(c, in, "invite")
		if err != nil {
			return nil, err
		}
		code, until, err := s.cluster.Invite(c.actor, in.Standby, reason, by)
		if err != nil {
			return nil, err
		}
		return ClusterCode{code, until}, nil
	})
	local("POST /v1/cluster/join", func(c caller, r *http.Request, in request) (any, error) {
		if _, err := identity.ParseJoinCode(in.Code); err != nil {
			return nil, fmt.Errorf("%w: %v", kms.ErrInvalid, err)
		}
		if err := cluster.CheckAddress(in.Leader); err != nil {
			return nil, fmt.Errorf("%w: %v", kms.ErrInvalid, err)
		}
		var reason, by string
		if in.Discard {
			var err error
			if reason, err = account.Reasoned(in.Reason); err != nil {
				return nil, err
			}
			// One that works by itself gives up keys that are in use, and so
			// does the only one of a cluster. One that was taken out of a
			// cluster has nobody who could approve.
			v, member := s.cluster.View(r.Context())
			if member && v.Leader == v.Name && len(v.Members) > 1 {
				return nil, fmt.Errorf("%w: this key node leads others; hand the lead over first, and have this one taken out there", kms.ErrInvalid)
			}
			if (!member || v.Alone()) && s.core.Status().Initialized {
				if reason, by, err = decided(c, in, "discard"); err != nil {
					return nil, err
				}
			}
		}
		return struct{}{}, s.cluster.Join(r.Context(), c.actor, in.Leader, in.Code, in.Discard, reason, by)
	})
	// The one thing a key node does for which no leader is there to record
	// it. The holders of the key shares stand behind it, as they do when an
	// account has to be mended, and it is the first record of the new
	// cluster.
	local("POST /v1/cluster/promote", func(c caller, r *http.Request, in request) (any, error) {
		reason, err := account.Reasoned(in.Reason)
		if err != nil {
			return nil, err
		}
		shares, err := decodeShares(in.Shares)
		if err != nil {
			return nil, err
		}
		defer wipeAll(shares)
		numbers, err := s.core.Holds(shares)
		if err != nil {
			return nil, err
		}
		return struct{}{}, s.cluster.Promote(r.Context(), c.actor, reason, numbers)
	})
	local("POST /v1/cluster/remove", func(c caller, r *http.Request, in request) (any, error) {
		if err := cluster.CheckName(in.Name); err != nil {
			return nil, fmt.Errorf("%w: %v", kms.ErrInvalid, err)
		}
		if err := s.cluster.CanRemove(in.Name); err != nil {
			return nil, err
		}
		reason, by, err := decided(c, in, in.Name)
		if err != nil {
			return nil, err
		}
		return struct{}{}, s.cluster.Remove(c.actor, in.Name, reason, by)
	})
	local("POST /v1/cluster/hand-over", func(c caller, r *http.Request, in request) (any, error) {
		to, err := s.cluster.HandOver(c.actor, in.Name)
		return map[string]string{"name": to}, err
	})
}

// ClusterCode is the answer to POST /v1/cluster/invite.
type ClusterCode struct {
	Code  string    `json:"code"`
	Until time.Time `json:"until"`
}

// FollowerHandler serves the local admin socket of a key node while another
// one leads. Such a one can be opened and sealed, and says how things are.
// Everything else is for the leader to do. leader says who that is.
func (s *Server) FollowerHandler(leader func() string) http.Handler {
	all := s.LocalHandler()
	here := http.NewServeMux()
	for _, p := range []string{"GET /v1/sys/status", "POST /v1/sys/unseal", "POST /v1/sys/unseal/reset", "POST /v1/sys/seal", "GET /v1/cluster", "POST /v1/cluster/join", "POST /v1/cluster/promote"} {
		here.Handle(p, all)
	}
	here.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		text := "no key node of the cluster leads now, so this cannot be done"
		if to := leader(); to != "" {
			text = "this key node does not lead; do it at " + to
		}
		writeFault(w, http.StatusServiceUnavailable, text, ReasonFollower)
	})
	return here
}

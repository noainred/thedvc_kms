package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/recovery"
)

// Recovery is the key node's way to its recovery server.
type Recovery interface {
	Status() (recovery.Status, error)
	Set(ctx context.Context, a kms.Actor, address, code, reason, by string) (name string, err error)
	Off(a kms.Actor, reason, by string) error
}

// SetRecovery sets it. Call it before serving.
func (s *Server) SetRecovery(r Recovery) { s.recovery = r }

// RecoveryStatus is the answer to GET /v1/recovery.
type RecoveryStatus struct {
	recovery.Status
	// Approver says that it takes an approver's OTP to change it.
	Approver bool `json:"approver"`
}

// recoveryOut is what people see of it on the management console: no
// address, and what is wrong in one word.
type recoveryOut struct {
	On      bool       `json:"on"`
	Name    string     `json:"name"`
	Set     *time.Time `json:"set,omitempty"`
	Linked  bool       `json:"linked"`
	Trouble string     `json:"trouble,omitempty"`
	Since   *time.Time `json:"since,omitempty"`
	Began   *time.Time `json:"began,omitempty"`
	Sent    *time.Time `json:"sent,omitempty"`
	Waiting uint64     `json:"waiting"`
	Copy    *time.Time `json:"copy,omitempty"`
	Size    int64      `json:"size"`
	Free    int64      `json:"free"`
	Keys    bool       `json:"keys"` // keys can be made
}

func (s *Server) recoverySeen() (recoveryOut, error) {
	if s.recovery == nil {
		return recoveryOut{Keys: true}, nil
	}
	st, err := s.recovery.Status()
	if err != nil || !st.On {
		return recoveryOut{Keys: true}, err
	}
	return recoveryOut{On: true, Name: st.Name, Set: when(st.Set), Linked: st.Linked, Trouble: st.Trouble, Since: when(st.Since), Began: when(st.Began),
		Sent: when(st.Sent), Waiting: st.Waiting, Copy: when(st.Copy), Size: st.Size, Free: st.Free, Keys: st.Confirm == ""}, nil
}

// recoveryRoutes are for the key node's own terminal only: it decides where
// everything the key node has goes.
func (s *Server) recoveryRoutes(add func(pattern, perm string, keyScoped bool, h handler)) {
	local := func(pattern string, h handler) {
		add(pattern, permLocal, false, func(c caller, r *http.Request) (any, error) {
			if s.recovery == nil {
				return nil, fmt.Errorf("%w: this key node was started without it", kms.ErrInvalid)
			}
			return h(c, r)
		})
	}
	add("GET /v1/recovery", permLocal, false, func(caller, *http.Request) (any, error) {
		if s.recovery == nil {
			return RecoveryStatus{}, nil
		}
		st, err := s.recovery.Status()
		if err != nil {
			return nil, err
		}
		need, err := s.needsApprover()
		return RecoveryStatus{st, need}, err
	})
	local("POST /v1/recovery/set", func(c caller, r *http.Request) (any, error) {
		var in struct {
			Address  string   `json:"address"`
			Code     string   `json:"code"`
			Reason   string   `json:"reason"`
			Approval approval `json:"approval"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if err := recovery.CheckAddress(in.Address); err != nil {
			return nil, err
		}
		reason, err := account.Reasoned(in.Reason)
		if err != nil {
			return nil, err
		}
		if st := s.core.Status(); st.Sealed {
			return nil, kms.ErrSealed // before an OTP is used up for nothing
		}
		by, err := s.vouched(c.actor, in.Approval, "recovery.link.approve", in.Address)
		if err != nil {
			return nil, err
		}
		name, err := s.recovery.Set(r.Context(), c.actor, in.Address, in.Code, reason, by)
		if err != nil && !errors.Is(err, kms.ErrInvalid) && !errors.Is(err, kms.ErrAudit) {
			// What went wrong between the two is for whoever sits here.
			err = fmt.Errorf("%w: %v", kms.ErrInvalid, err)
		}
		return map[string]string{"name": name}, err
	})
	local("POST /v1/recovery/off", func(c caller, r *http.Request) (any, error) {
		var in struct {
			Reason   string   `json:"reason"`
			Approval approval `json:"approval"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		reason, err := account.Reasoned(in.Reason)
		if err != nil {
			return nil, err
		}
		st, err := s.recovery.Status()
		if err != nil {
			return nil, err
		}
		if !st.On {
			return nil, fmt.Errorf("%w: %v", kms.ErrInvalid, recovery.ErrOff)
		}
		by, err := s.vouched(c.actor, in.Approval, "recovery.link.approve", "off")
		if err != nil {
			return nil, err
		}
		return struct{}{}, s.recovery.Off(c.actor, reason, by)
	})
}

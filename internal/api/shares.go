package api

import (
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/kms"
)

// decodeShare reads a key share the way a person kept it: in groups, in
// capitals, over two lines.
func decodeShare(s string) ([]byte, error) {
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if err != nil {
		return nil, fmt.Errorf("%w: a key share is made of the digits 0 to 9 and the letters a to f", kms.ErrInvalid)
	}
	return b, nil
}

func decodeShares(in []string) ([][]byte, error) {
	var out [][]byte
	for _, s := range in {
		b, err := decodeShare(s)
		if err != nil {
			wipeAll(out)
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

func wipeAll(bs [][]byte) {
	for _, b := range bs {
		clear(b)
	}
}

// rekeyIn is an account.Rekey, with the shares and approvals it takes.
type rekeyIn struct {
	Holders   []string `json:"holders"`
	Threshold int      `json:"threshold"`
	Reason    string   `json:"reason"`
	Shares    []string `json:"shares,omitempty"`
	Approvals []struct {
		Email string `json:"email"`
		OTP   string `json:"otp"`
	} `json:"approvals,omitempty"`
}

func (in rekeyIn) what() account.Rekey {
	return account.Rekey{Holders: in.Holders, Threshold: in.Threshold, Reason: in.Reason}
}

// RekeyPlan is the answer to POST /v1/sys/rekey/plan.
type RekeyPlan struct {
	Need      int      `json:"need"`
	Approvals int      `json:"approvals"`
	Holders   []string `json:"holders"`
	Before    []string `json:"before,omitempty"`
	NoSpare   bool     `json:"no_spare,omitempty"`
}

// shareRoutes are for the key node's own terminal only: key shares are
// made, shown and taken there, and never cross the network. The one
// exception is entering them to unseal, which a client can be allowed.
func (s *Server) shareRoutes(add route) {
	done := struct {
		OK bool `json:"ok"`
	}{true}
	type handover struct {
		ID     string `json:"id"`
		Number int    `json:"number,omitempty"`
		Share  string `json:"share,omitempty"`
	}
	add("POST /v1/sys/init/begin", permLocal, false, func(c caller, r *http.Request) (any, error) {
		var in struct {
			Shares    int `json:"shares"`
			Threshold int `json:"threshold"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return s.core.BeginInit(c.actor, in.Shares, in.Threshold)
	})
	add("POST /v1/sys/init/finish", permLocal, false, func(c caller, r *http.Request) (any, error) {
		var in handover
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return done, s.core.FinishHandover(c.actor, in.ID, kms.HandoverInit)
	})
	add("POST /v1/sys/share/show", permLocal, false, func(c caller, r *http.Request) (any, error) {
		var in handover
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		b, err := s.core.Share(c.actor, in.ID, in.Number)
		if err != nil {
			return nil, err
		}
		defer clear(b)
		return struct {
			Share string `json:"share"`
		}{hex.EncodeToString(b)}, nil
	})
	add("POST /v1/sys/share/confirm", permLocal, false, func(c caller, r *http.Request) (any, error) {
		var in handover
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		b, err := decodeShare(in.Share)
		if err != nil {
			return nil, err
		}
		defer clear(b)
		left, err := s.core.ConfirmShare(c.actor, in.ID, in.Number, b)
		if err != nil {
			return nil, err
		}
		return struct {
			Left int `json:"left"`
		}{left}, nil
	})
	add("POST /v1/sys/share/drop", permLocal, false, func(c caller, r *http.Request) (any, error) {
		var in handover
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if s.accounts == nil {
			return done, s.core.DropHandover(c.actor, in.ID)
		}
		return done, s.accounts.DropRekey(c.actor, in.ID)
	})
	// For whoever was mailed that the root key is being changed and wants
	// it to end.
	add("POST /v1/sys/rekey/stop", permLocal, false, func(c caller, r *http.Request) (any, error) {
		var in struct {
			Reason string `json:"reason"`
		}
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if s.accounts == nil {
			return nil, errNoAccounts
		}
		was, err := s.accounts.StopRekey(c.actor, in.Reason)
		if err != nil {
			return nil, err
		}
		return struct {
			Stopped bool `json:"stopped"`
		}{was}, nil
	})
	add("GET /v1/sys/root-key", permLocal, false, func(caller, *http.Request) (any, error) {
		return s.core.RootKey()
	})

	// Another root key, with new shares. Without accounts there is nobody
	// whose approval could be checked.
	add("POST /v1/sys/rekey/plan", permLocal, false, func(c caller, r *http.Request) (any, error) {
		var in rekeyIn
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if s.accounts == nil {
			return nil, errNoAccounts
		}
		if len(in.Shares) != 0 || len(in.Approvals) != 0 {
			return nil, fmt.Errorf("%w: a plan takes no key shares and no OTPs", kms.ErrInvalid)
		}
		p, err := s.accounts.PlanRekey(in.what())
		if err != nil {
			return nil, err
		}
		return RekeyPlan(p), nil
	})
	add("POST /v1/sys/rekey/begin", permLocal, false, func(c caller, r *http.Request) (any, error) {
		var in rekeyIn
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if s.accounts == nil {
			return nil, errNoAccounts
		}
		shares, err := decodeShares(in.Shares)
		if err != nil {
			return nil, err
		}
		defer wipeAll(shares)
		var by []account.Approved
		for _, a := range in.Approvals {
			by = append(by, account.Approved{Email: a.Email, OTP: a.OTP})
		}
		return s.accounts.BeginRekey(c.actor, in.what(), shares, by)
	})
	add("POST /v1/sys/rekey/finish", permLocal, false, func(c caller, r *http.Request) (any, error) {
		var in handover
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		if s.accounts == nil {
			return nil, errNoAccounts
		}
		return done, s.accounts.FinishRekey(c.actor, in.ID)
	})
}

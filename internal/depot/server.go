package depot

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/noainred/thedvc_kms/internal/listen"
	"github.com/noainred/thedvc_kms/internal/stream"
)

// Assumed values.
const (
	maxAsked   = 64 << 10             // a request that is not frames or a copy
	maxFrames  = stream.MaxFrame + 16 // one frame of any size, or a few
	conns      = 32
	connsPer   = 8
	atOnce     = 4 // requests that are read at one time
	sweepEvery = time.Hour
	silentFor  = 5 * time.Minute
)

var regionRE = regexp.MustCompile(`^[a-z0-9]{1,16}$`)

// Server takes what the key node sends.
type Server struct {
	d    *Depot
	door *door
	own  Own
	name string
	logf func(string, ...any)
	busy chan struct{}
	mute time.Duration // of the key node, before that is said

	mu    sync.Mutex
	said  string // the last refusal in the log, and when
	since time.Time
}

// NewServer returns one for an open directory.
func NewServer(d *Depot, own Own, name string) (*Server, error) {
	peer, err := ReadPeer(d.cfg.Dir)
	if err != nil {
		return nil, err
	}
	return &Server{d: d, door: &door{dir: d.cfg.Dir, now: d.cfg.Now, peer: peer}, own: own, name: name, logf: d.cfg.Logf, busy: make(chan struct{}, atOnce), mute: silentFor}, nil
}

// Peer returns the key node this server was paired with, or nil.
func (s *Server) Peer() *Peer { return s.door.current() }

// Depot returns what it keeps.
func (s *Server) Depot() *Depot { return s.d }

// Serve serves until ctx is done.
func (s *Server) Serve(ctx context.Context, raw net.Listener) error {
	door := &listen.Door{Total: conns, PerAddr: connsPer, Logf: s.logf}
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      3 * time.Minute,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    8 << 10,
		ConnContext:       listen.Context,
		ErrorLog:          listen.Quiet(s.logf),
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(tls.NewListener(door.Wrap(raw), stream.TLS(s.own.Cert, s.door.known))) }()
	sweep := time.NewTicker(sweepEvery)
	defer sweep.Stop()
	look := time.NewTicker(s.mute / 5)
	defer look.Stop()
	silent, began := false, time.Now()
	for {
		select {
		case <-sweep.C:
			if err := s.d.Sweep(); err != nil {
				s.logf("clearing away what is old: %v", err)
			}
		case <-look.C:
			// The key node says something every minute. If it does not, the
			// key node may be the one that cannot tell anybody.
			if s.Peer() == nil {
				continue
			}
			since := s.d.Heard()
			if since.IsZero() {
				since = began
			}
			if gone := time.Since(since) > s.mute; gone != silent {
				if silent = gone; gone {
					s.logf("warning: nothing has come from the key node for %s", s.mute)
				} else {
					s.logf("the key node is there again")
				}
			}
		case err := <-errc:
			return err
		case <-ctx.Done():
			end, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			if srv.Shutdown(end) != nil {
				srv.Close()
			}
			return nil
		}
	}
}

// Handler is what the server answers. There is nothing in it that gives
// out or removes what is kept.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+stream.PathPair, func(w http.ResponseWriter, r *http.Request) {
		var in stream.PairRequest
		if err := decode(w, r, &in); err != nil {
			s.refuse(w, r, err)
			return
		}
		if !regionRE.MatchString(in.Name) {
			s.refuse(w, r, ErrBad)
			return
		}
		pin := stream.Pin(r.TLS.PeerCertificates[0])
		if err := s.door.pair(pin, in.Secret, in.Name, r.RemoteAddr); err != nil {
			s.refuse(w, r, err)
			return
		}
		s.logf("paired with the key node in region %q at %s, whose key is %s", in.Name, r.RemoteAddr, stream.PinText(pin))
		answer(w, http.StatusOK, stream.PairAnswer{Name: s.name})
	})
	// All the rest is for the key node alone.
	handle := func(pattern string, fn func(w http.ResponseWriter, r *http.Request) (any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			if !s.door.isPeer(stream.Pin(r.TLS.PeerCertificates[0])) {
				s.refuse(w, r, stream.ErrPeer)
				return
			}
			// Its connections do not make room for those of strangers.
			listen.Vouch(r.Context())
			select {
			case s.busy <- struct{}{}:
				defer func() { <-s.busy }()
			case <-r.Context().Done():
				return
			}
			out, err := fn(w, r)
			if err != nil {
				s.refuse(w, r, err)
				return
			}
			answer(w, http.StatusOK, out)
		})
	}
	handle("GET "+stream.PathState, func(http.ResponseWriter, *http.Request) (any, error) {
		return s.d.State(true), nil
	})
	handle("POST "+stream.PathStreams, func(w http.ResponseWriter, r *http.Request) (any, error) {
		var in stream.Begin
		if err := decode(w, r, &in); err != nil {
			return nil, err
		}
		return state(s.d.Begin(in))
	})
	handle("POST "+stream.PathFrames, func(w http.ResponseWriter, r *http.Request) (any, error) {
		return state(s.d.Add(r.URL.Query().Get("stream"), http.MaxBytesReader(w, r.Body, maxFrames)))
	})
	handle("POST "+stream.PathCopies, func(_ http.ResponseWriter, r *http.Request) (any, error) {
		return s.d.BeginCopy(r.URL.Query().Get("stream"))
	})
	handle("PUT "+stream.PathCopies, func(w http.ResponseWriter, r *http.Request) (any, error) {
		q := r.URL.Query()
		at, err := strconv.ParseInt(q.Get("offset"), 10, 64)
		if err != nil {
			return nil, ErrBad
		}
		return struct{}{}, s.d.AddCopy(q.Get("stream"), q.Get("copy"), at, http.MaxBytesReader(w, r.Body, stream.Piece+1))
	})
	handle("POST "+stream.PathCopied, func(w http.ResponseWriter, r *http.Request) (any, error) {
		var in stream.Copy
		if err := decode(w, r, &in); err != nil {
			return nil, err
		}
		return state(s.d.EndCopy(r.URL.Query().Get("stream"), in))
	})
	return mux
}

// told is an error that comes with how far the depot is.
type told struct {
	error
	state stream.State
}

func (t told) Unwrap() error { return t.error }

func state(st stream.State, err error) (any, error) {
	if err != nil {
		return nil, told{err, st}
	}
	return st, nil
}

func decode(w http.ResponseWriter, r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAsked))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return ErrBad
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrBad
	}
	return nil
}

func answer(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (s *Server) refuse(w http.ResponseWriter, r *http.Request, err error) {
	code, text := http.StatusInternalServerError, "the recovery server could not store this; its log says why"
	for want, c := range map[error]int{ErrStream: http.StatusConflict, ErrNext: http.StatusConflict, ErrCopy: http.StatusConflict,
		ErrBad: http.StatusBadRequest, ErrFull: http.StatusInsufficientStorage, errCode: http.StatusForbidden, stream.ErrPeer: http.StatusForbidden} {
		if errors.Is(err, want) {
			code, text = c, want.Error()
		}
	}
	// The key node tries again and again.
	line := r.URL.Path + ": " + err.Error()
	s.mu.Lock()
	again := line == s.said && time.Since(s.since) < time.Minute
	if !again {
		s.said, s.since = line, time.Now()
	}
	s.mu.Unlock()
	if !again {
		s.logf("refused, from %s: %s", r.RemoteAddr, line)
	}
	out := stream.Refusal{Error: text}
	var t told
	if errors.As(err, &t) {
		out.State = &t.state
	}
	answer(w, code, out)
}

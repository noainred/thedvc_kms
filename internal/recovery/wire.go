package recovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/stream"
)

// wire speaks to one recovery server.
type wire struct {
	base string
	http *http.Client
}

const maxAnswer = 64 << 10

// refused is an answer that is a no.
type refused struct {
	code  int
	text  string
	state *stream.State
}

func (r *refused) Error() string { return "the recovery server: " + r.text }

func newWire(address string, own link, known func([32]byte) error) (*wire, error) {
	cert, err := stream.Pair(own.Cert, own.key)
	if err != nil {
		return nil, err
	}
	t := &http.Transport{
		TLSClientConfig:       stream.TLS(cert, known),
		TLSHandshakeTimeout:   5 * time.Second,
		MaxConnsPerHost:       3,
		IdleConnTimeout:       90 * time.Second,
		DisableCompression:    true,
		ResponseHeaderTimeout: 2 * time.Minute,
	}
	// No proxy: whatever the environment says, this goes where it was told.
	return &wire{base: "https://" + address, http: &http.Client{Transport: t,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (w *wire) close() { w.http.CloseIdleConnections() }

func (w *wire) do(ctx context.Context, wait time.Duration, method, path string, q url.Values, body []byte, out any) error {
	ctx, stop := context.WithTimeout(ctx, wait)
	defer stop()
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, w.base+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	res, err := w.http.Do(req)
	if err != nil {
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err // the address is known
		}
		return fmt.Errorf("the recovery server cannot be reached: %w", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer))
	if err != nil {
		return fmt.Errorf("the recovery server did not finish its answer: %w", err)
	}
	if res.StatusCode != http.StatusOK {
		var no stream.Refusal
		if err := json.Unmarshal(raw, &no); err != nil || no.Error == "" {
			no.Error = res.Status
		}
		return &refused{res.StatusCode, plain(no.Error), no.State}
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("the recovery server gave an answer that cannot be read: %w", err)
	}
	return nil
}

// plain keeps what another server says from being more than a line of text
// in a log or on a terminal.
func plain(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return '?'
		}
		return r
	}, s)
	return s[:min(len(s), 200)]
}

const quick = 10 * time.Second

func (w *wire) pair(ctx context.Context, secret []byte, region string) (name string, err error) {
	body, err := json.Marshal(stream.PairRequest{Secret: secret, Name: region})
	if err != nil {
		return "", err
	}
	var a stream.PairAnswer
	err = w.do(ctx, quick, "POST", stream.PathPair, nil, body, &a)
	return plain(a.Name), err
}

func (w *wire) state(ctx context.Context) (s stream.State, err error) {
	err = w.do(ctx, quick, "GET", stream.PathState, nil, nil, &s)
	return s, err
}

func (w *wire) begin(ctx context.Context, b stream.Begin) (s stream.State, err error) {
	body, err := json.Marshal(b)
	if err != nil {
		return s, err
	}
	err = w.do(ctx, quick, "POST", stream.PathStreams, nil, body, &s)
	return s, err
}

func (w *wire) frames(ctx context.Context, wait time.Duration, id string, b []byte) (s stream.State, err error) {
	err = w.do(ctx, wait, "POST", stream.PathFrames, url.Values{"stream": {id}}, b, &s)
	return s, err
}

func (w *wire) beginCopy(ctx context.Context, id string) (string, error) {
	var b stream.CopyBegun
	if err := w.do(ctx, quick, "POST", stream.PathCopies, url.Values{"stream": {id}}, nil, &b); err != nil {
		return "", err
	}
	if !stream.ValidID(b.Copy) {
		return "", errors.New("the recovery server gave an answer that cannot be read")
	}
	return b.Copy, nil
}

func (w *wire) piece(ctx context.Context, id, copy string, at int64, b []byte) error {
	return w.do(ctx, time.Minute, "PUT", stream.PathCopies, url.Values{"stream": {id}, "copy": {copy}, "offset": {strconv.FormatInt(at, 10)}}, b, &struct{}{})
}

func (w *wire) endCopy(ctx context.Context, id string, c stream.Copy) (s stream.State, err error) {
	body, err := json.Marshal(c)
	if err != nil {
		return s, err
	}
	// The other side has to get all of it to its disk.
	err = w.do(ctx, 2*time.Minute, "POST", stream.PathCopied, url.Values{"stream": {id}}, body, &s)
	return s, err
}

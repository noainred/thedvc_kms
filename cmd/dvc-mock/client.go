package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

// apiError is an answer of the key node that is not 200.
type apiError struct {
	Status int
	Msg    string
}

func (e *apiError) Error() string { return fmt.Sprintf("%d %s", e.Status, e.Msg) }

// statusOf is the HTTP status of an error from caller.call, or 0 if the
// request never got an answer.
func statusOf(err error) int {
	var ae *apiError
	if errors.As(err, &ae) {
		return ae.Status
	}
	return 0
}

// caller is one way into the key node: the local admin socket, or the key
// API with one client certificate.
type caller struct {
	name string
	base string
	http *http.Client
}

// admin is the operator at the key node's own console.
func (e *env) admin() *caller {
	socket := e.adminSocket()
	return &caller{name: "local-admin", base: "http://kms", http: &http.Client{
		Timeout: 5 * time.Minute, // re-wrapping a whole vault is one request
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
		},
	}}
}

// as is a caller of the key API that presents the certificate of name. An
// empty name presents no certificate at all.
func (e *env) as(name string) (*caller, error) {
	pemCA, err := os.ReadFile(e.p("pki", "node-ca.pem"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemCA) {
		return nil, errors.New("pki/node-ca.pem 에 인증서가 없습니다")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool}
	if name != "" {
		cert, err := tls.LoadX509KeyPair(e.p("pki", name+".pem"), e.p("pki", name+".key"))
		if err != nil {
			return nil, fmt.Errorf("호출자 %q 의 인증서: %w", name, err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return &caller{name: name, base: "https://" + e.Meta.Listen, http: &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:     cfg,
			MaxIdleConnsPerHost: 16,
			ForceAttemptHTTP2:   false,
		},
	}}, nil
}

// call sends one request. A non-200 answer comes back as *apiError.
func (c *caller) call(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(raw, &e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return &apiError{Status: resp.StatusCode, Msg: e.Error}
	}
	if out == nil {
		return nil
	}
	if p, ok := out.(*[]byte); ok {
		*p = raw
		return nil
	}
	return json.Unmarshal(raw, out)
}

// The answers this tool reads. The key node's own types are used where a
// package exports them; these are the ones that live in package main or
// are anonymous there.

type nodeStatus struct {
	Initialized  bool   `json:"initialized"`
	Sealed       bool   `json:"sealed"`
	Shares       int    `json:"shares"`
	Threshold    int    `json:"threshold"`
	Progress     int    `json:"progress"`
	Region       string `json:"region"`
	MemoryLocked bool   `json:"memory_locked"`
	CoreDumpsOff bool   `json:"core_dumps_off"`
	Version      string `json:"version"`
}

func (e *env) status() (nodeStatus, error) {
	var st nodeStatus
	err := e.admin().call("GET", "/v1/sys/status", nil, &st)
	return st, err
}

// waitForNode waits until the key node answers on its admin socket.
func (e *env) waitForNode(timeout time.Duration) (nodeStatus, error) {
	deadline := time.Now().Add(timeout)
	for {
		st, err := e.status()
		if err == nil {
			return st, nil
		}
		if time.Now().After(deadline) {
			return st, fmt.Errorf("키 노드가 관리 소켓에서 답하지 않습니다 (로그: %s): %w", e.nodeLog(), err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

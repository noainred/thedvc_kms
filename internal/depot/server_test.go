package depot

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/stream"
)

// served is a recovery server that listens on this machine.
type served struct {
	t    *testing.T
	dir  string
	addr string
	own  Own
	srv  *Server
}

func serve(t *testing.T) *served {
	t.Helper()
	s := &served{t: t, dir: t.TempDir()}
	d, err := Open(Config{Dir: s.dir, Keep: DefaultKeep, MinFree: 1, Logf: t.Logf, Free: free})
	if err != nil {
		t.Fatal(err)
	}
	if s.own, err = LoadOwn(s.dir, "recovery-1"); err != nil {
		t.Fatal(err)
	}
	if s.srv, err = NewServer(d, s.own, "recovery-1"); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.addr = ln.Addr().String()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.srv.Serve(ctx, ln) }()
	t.Cleanup(func() { stop(); <-done; d.Close() })
	return s
}

// guest is somebody who connects, with a key of their own.
type guest struct {
	t    *testing.T
	s    *served
	http *http.Client
	cert tls.Certificate
}

func (s *served) guest() *guest {
	s.t.Helper()
	c, k, err := stream.NewCert("somebody")
	if err != nil {
		s.t.Fatal(err)
	}
	own, err := stream.Pair(c, k)
	if err != nil {
		s.t.Fatal(err)
	}
	return &guest{t: s.t, s: s, cert: own, http: &http.Client{Timeout: 10 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: stream.TLS(own, func(pin [32]byte) error {
			if pin != s.own.Pin {
				return stream.ErrPeer
			}
			return nil
		})}}}
}

// ask returns the status, or 0 if there was no answer at all.
func (g *guest) ask(method, path string, body []byte) (int, string) {
	g.t.Helper()
	req, err := http.NewRequest(method, "https://"+g.s.addr+path, bytes.NewReader(body))
	if err != nil {
		g.t.Fatal(err)
	}
	res, err := g.http.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(out)
}

func (g *guest) pair(secret []byte, name string) int {
	g.t.Helper()
	body, _ := json.Marshal(stream.PairRequest{Secret: secret, Name: name})
	code, _ := g.ask("POST", stream.PathPair, body)
	return code
}

func (s *served) code(now time.Time) []byte {
	s.t.Helper()
	c, _, err := NewPairing(s.dir, s.own, now)
	if err != nil {
		s.t.Fatal(err)
	}
	return c.Secret[:]
}

// everything the server answers to, but pairing.
var rest = [][2]string{{"GET", stream.PathState}, {"POST", stream.PathStreams}, {"POST", stream.PathFrames}, {"POST", stream.PathCopies}, {"PUT", stream.PathCopies}, {"POST", stream.PathCopied}}

func TestWhoComesIn(t *testing.T) {
	s := serve(t)
	node, thief := s.guest(), s.guest()
	for _, r := range append(rest, [2]string{"POST", stream.PathPair}) {
		if code, _ := thief.ask(r[0], r[1], nil); code != 0 {
			t.Fatalf("%v: a server without a peer or a code answers a stranger with %d", r, code)
		}
	}

	// While a code waits, whoever comes can do nothing but use it.
	secret := s.code(time.Now())
	for _, r := range rest {
		if code, _ := thief.ask(r[0], r[1], nil); code != http.StatusForbidden {
			t.Fatalf("%v: %d for a stranger while a code waits", r, code)
		}
	}
	for name, try := range map[string][]byte{"none": nil, "a guess": make([]byte, 16), "half of it": secret[:8]} {
		if code := thief.pair(try, "kr"); code != http.StatusForbidden {
			t.Fatalf("%s: %d", name, code)
		}
	}
	if code := node.pair(secret, "kr\n"); code != http.StatusBadRequest {
		t.Fatalf("a name that is none: %d", code)
	}
	if code := node.pair(secret, "kr"); code != http.StatusOK {
		t.Fatalf("the one with the code: %d", code)
	}
	if code := thief.pair(secret, "kr"); code != 0 {
		t.Fatalf("the code again: %d", code)
	}
	if code, _ := node.ask("GET", stream.PathState, nil); code != http.StatusOK {
		t.Fatalf("the key node: %d", code)
	}
	for _, r := range rest {
		if code, _ := thief.ask(r[0], r[1], nil); code != 0 {
			t.Fatalf("%v: %d for a stranger", r, code)
		}
	}

	// A code that has run out, and one that is not to be used up yet
	// because a clock was put back.
	for _, now := range []time.Time{time.Now().Add(-PairFor - time.Second), time.Now().Add(2 * PairFor)} {
		if code := thief.pair(s.code(now), "kr"); code != 0 {
			t.Fatalf("a code of %v: %d", now, code)
		}
	}

	// Another key node takes the place of the first.
	if code := thief.pair(s.code(time.Now()), "us"); code != http.StatusOK {
		t.Fatalf("a second key node: %d", code)
	}
	if code, _ := node.ask("GET", stream.PathState, nil); code != 0 {
		t.Fatalf("the first one, after that: %d", code)
	}
	if p := s.srv.Peer(); p == nil || p.Name != "us" {
		t.Fatalf("%+v", p)
	}
}

// Nothing that is kept can be read or removed over the network, whoever
// asks.
func TestNothingComesOut(t *testing.T) {
	s := serve(t)
	node := s.guest()
	if code := node.pair(s.code(time.Now()), "kr"); code != http.StatusOK {
		t.Fatal(code)
	}
	from := begin(t, s.srv.d, 1, 1)
	from.send(stream.Change, "one", "two")
	from.copy("the whole copy")
	id := from.o.ID
	paths := []string{"/", "/v1/", "/v1/streams/" + id, "/v1/copies?stream=" + id, "/v1/frames?stream=" + id, "/v1/copies/completed", "/streams/" + id + "/stream.json",
		"/v1/state/../../server.pem", "/server.pem", "/peer.json", "/pairing.json", stream.PathStreams, stream.PathPair}
	for _, method := range []string{"GET", "HEAD", "DELETE", "PATCH", "OPTIONS"} {
		for _, p := range paths {
			if code, out := node.ask(method, p, nil); code == http.StatusOK || strings.Contains(out, "one") || strings.Contains(out, "whole copy") {
				t.Errorf("%s %s: %d %q", method, p, code, out)
			}
		}
	}
	if _, out := node.ask("GET", stream.PathState, nil); strings.Contains(out, "one") || strings.Contains(out, s.dir) {
		t.Errorf("the state holds what it should not: %s", out)
	}
	texts, _ := filepath.Glob(filepath.Join(s.dir, "streams", id, "*"))
	if len(texts) == 0 || !slices.ContainsFunc(texts, func(p string) bool { return strings.HasSuffix(p, ".copy") }) {
		t.Fatalf("what is kept: %v", texts)
	}
}

func TestTooMuch(t *testing.T) {
	s := serve(t)
	node := s.guest()
	if code := node.pair(s.code(time.Now()), "kr"); code != http.StatusOK {
		t.Fatal(code)
	}
	id := begin(t, s.srv.d, 1, 1).o.ID
	for what, r := range map[string][3]string{
		"a request that is no JSON": {"POST", stream.PathStreams, "{"},
		"a field nobody knows":      {"POST", stream.PathStreams, `{"delete":"all"}`},
		"two at once":               {"POST", stream.PathStreams, `{}{}`},
		"a request without end":     {"POST", stream.PathStreams, `{"after":"` + strings.Repeat("a", maxAsked) + `"}`},
		"frames that are none":      {"POST", stream.PathFrames + "?stream=" + id, "hello"},
		"a frame without end":       {"POST", stream.PathFrames + "?stream=" + id, strings.Repeat("\xff", maxFrames+1)},
		"another stream":            {"POST", stream.PathFrames + "?stream=../../..", "hello"},
		"a copy nobody began":       {"PUT", stream.PathCopies + "?stream=" + id + "&copy=../../x&offset=0", "hello"},
		"no offset":                 {"PUT", stream.PathCopies + "?stream=" + id + "&copy=x&offset=a", "hello"},
		"a piece without end":       {"PUT", stream.PathCopies + "?stream=" + id + "&copy=x&offset=0", strings.Repeat("a", stream.Piece+1)},
	} {
		if code, out := node.ask(r[0], r[1], []byte(r[2])); code == http.StatusOK || code == http.StatusInternalServerError {
			t.Errorf("%s: %d %s", what, code, out)
		}
	}
	if st := s.srv.d.State(false); st.Stream != id {
		t.Errorf("the stream is %q, not %q", st.Stream, id)
	}
	if err := filepath.WalkDir(s.dir, func(path string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			fi, err := d.Info()
			if err != nil || fi.Mode().Perm()&0o077 != 0 {
				t.Errorf("%s can be read by others", path)
			}
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// A connection without TLS 1.3, or without a key, gets nothing.
func TestTLS(t *testing.T) {
	s := serve(t)
	s.code(time.Now())
	g := s.guest()
	for name, cfg := range map[string]*tls.Config{
		"TLS 1.2":         {InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12, Certificates: []tls.Certificate{g.cert}},
		"no key to go by": {InsecureSkipVerify: true},
	} {
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}
		if res, err := c.Get("https://" + s.addr + stream.PathState); err == nil {
			res.Body.Close()
			t.Errorf("%s: answered with %s", name, res.Status)
		}
	}
	// The other way round: the key node does not talk to another server.
	other := serve(t)
	wrong := &guest{t: t, s: &served{t: t, addr: other.addr}, http: g.http}
	if code, out := wrong.ask("GET", stream.PathState, nil); code != 0 || !strings.Contains(out, stream.ErrPeer.Error()) {
		t.Errorf("another server: %d %s", code, out)
	}
}

// A key node that says nothing may be the one that cannot tell anybody.
func TestSilence(t *testing.T) {
	dir := t.TempDir()
	var mu sync.Mutex
	var said []string
	d, err := Open(Config{Dir: dir, Keep: DefaultKeep, MinFree: 1, Free: free, Logf: func(f string, a ...any) {
		mu.Lock()
		said = append(said, fmt.Sprintf(f, a...))
		mu.Unlock()
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	own, err := LoadOwn(dir, "recovery-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(filepath.Join(dir, filePeer), Peer{Key: strings.Repeat("ab", 32), Name: "kr"}); err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(d, own, "recovery-1")
	if err != nil {
		t.Fatal(err)
	}
	srv.mute = 200 * time.Millisecond
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); srv.Serve(ctx, ln) }()
	defer func() { stop(); <-done }()
	wait := func(text string) {
		t.Helper()
		for range 200 {
			mu.Lock()
			all := strings.Join(said, "\n")
			mu.Unlock()
			if strings.Count(all, "nothing has come") > 1 {
				t.Fatalf("said more than once:\n%s", all)
			}
			if strings.Contains(all, text) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("not said: %s", text)
	}
	wait("nothing has come from the key node")
	time.Sleep(100 * time.Millisecond)
	d.State(true)
	wait("the key node is there again")
}

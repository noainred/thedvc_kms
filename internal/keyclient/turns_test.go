package keyclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// However many people ask, the key node gets so many requests at a time
// from one page server, and a request that waits too long is over.
func TestOnlySoManyAtATime(t *testing.T) {
	t.Parallel()
	var now, most atomic.Int32
	hold := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if n := now.Add(1); n > most.Load() {
			most.Store(n)
		}
		<-hold
		now.Add(-1)
		io.WriteString(w, "{}")
	}))
	defer srv.Close()
	c := &Client{base: srv.URL, http: srv.Client(), turns: newTurns()}
	const people = logins + 8
	answers := make(chan error, people)
	for range people {
		go func() { answers <- c.post(context.Background(), pathLogin, nil, nil) }()
	}
	// The eight too many are told so while the others still wait.
	for range people - logins {
		select {
		case err := <-answers:
			if !errors.Is(err, errBusy) || !Unavailable(err) {
				t.Fatalf("a request that had no turn: %v", err)
			}
		case <-time.After(waitTurn + 5*time.Second):
			t.Fatal("a request waits for its turn without end")
		}
	}
	// One whose browser went away does not wait at all.
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.post(gone, pathLogin, nil, nil); !Unavailable(err) || errors.Is(err, errBusy) {
		t.Errorf("a request nobody waits for: %v", err)
	}
	// All that while, somebody who is logged in gets a page.
	other := make(chan error, 1)
	go func() { other <- c.post(context.Background(), "/v1/accounts/session", nil, nil) }()
	for end := time.Now().Add(5 * time.Second); now.Load() != logins+1; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("a session waits behind the logins")
		}
	}
	close(hold)
	if err := <-other; err != nil {
		t.Errorf("a page while many log in: %v", err)
	}
	for range logins {
		if err := <-answers; err != nil {
			t.Errorf("a request that had its turn: %v", err)
		}
	}
	if most.Load() != logins+1 {
		t.Errorf("%d requests at a time, not %d", most.Load(), logins+1)
	}
	if err := c.post(context.Background(), "/", nil, nil); err != nil || len(c.turns.login)+len(c.turns.other) != 0 {
		t.Errorf("afterwards: %v, %d and %d turns taken", err, len(c.turns.login), len(c.turns.other))
	}
}

func TestWhatLooksLikeASession(t *testing.T) {
	good := "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	if !SessionLike(good) {
		t.Error("a token in the right form is not taken for one")
	}
	for _, s := range []string{"", "x", good[:42], good + "A", good + "=", good[:42] + "9", good[:42] + "\n", good[:42] + "/", "../" + good[3:]} {
		if SessionLike(s) {
			t.Errorf("%q is taken for a session's token", s)
		}
	}
}

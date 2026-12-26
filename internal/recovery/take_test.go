package recovery

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/storage"
	"github.com/noainred/thedvc_kms/internal/stream"
)

// liar is a recovery server that answers the same whatever it is sent.
func liar(t *testing.T, answer string, asked *int) *wire {
	t.Helper()
	pair := func() tls.Certificate {
		cert, key, err := stream.NewCert("x")
		if err != nil {
			t.Fatal(err)
		}
		c, err := stream.Pair(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { *asked++; w.Write([]byte(answer)) }))
	s.TLS = stream.TLS(pair(), func([32]byte) error { return nil })
	s.StartTLS()
	t.Cleanup(s.Close)
	return newWire(strings.TrimPrefix(s.URL, "https://"), pair(), func([32]byte) error { return nil })
}

// A change that has to be safe elsewhere is made only if it is.
func TestTakeRefuses(t *testing.T) {
	const id = "00112233445566778899aabbccddeeff"
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "kms.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	log, err := audit.Open(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	if err := store.Update(func(tx *storage.Tx) error { _, err := tx.KeepJournal(true); return err }); err != nil {
		t.Fatal(err)
	}
	// More than goes in one request waits.
	for _, k := range []string{"a", "b", "c"} {
		if err := store.Update(func(tx *storage.Tx) error { return tx.Put(storage.BucketAccounts, k, make([]byte, batch/2)) }); err != nil {
			t.Fatal(err)
		}
	}
	asked := 0
	for name, c := range map[string]struct {
		going  *going
		number uint64
		asked  int
	}{
		"nobody is there":                {nil, 4, 0},
		"a change before is open":        {&going{unsettled: true, change: stream.Head{Number: 3}}, 4, 0},
		"the stream is at its end":       {&going{broken: "x", change: stream.Head{Number: 3}}, 4, 0},
		"too much waits":                 {&going{}, 4, 0},
		"it is not the next":             {&going{change: stream.Head{Number: 3}}, 5, 0},
		"the answer is something else":   {&going{change: stream.Head{Number: 3}}, 4, 1},
		"a part of what waits, and that": {&going{change: stream.Head{Number: 2}}, 4, 1},
	} {
		asked = 0
		l := &Link{cfg: Config{Store: store, Audit: log, Now: time.Now, Logf: t.Logf}, line: make(chan struct{}, 1), woken: make(chan struct{}, 1), now: c.going}
		if g := c.going; g != nil {
			g.id = id
			if g.key, err = stream.NewKey(make([]byte, stream.KeySize), id); err != nil {
				t.Fatal(err)
			}
			g.w = liar(t, `{"stream":"`+id+`","change":{"number":4,"mark":"`+strings.Repeat("00", 32)+`"}}`, &asked)
			if g.tail, err = log.Tail(0); err != nil {
				t.Fatal(err)
			}
		}
		err := store.View(func(tx *storage.Tx) error { return l.Take(tx, storage.Entry{Number: c.number, Raw: []byte("{}")}) })
		if !errors.Is(err, ErrUnconfirmed) || asked != c.asked {
			t.Errorf("%s: %v, and it was asked %d times", name, err, asked)
		}
		if c.asked > 0 && l.now != nil {
			t.Errorf("%s: the stream goes on as if nothing were", name)
		}
	}
}

// What the end of a program has time for.
func TestGrace(t *testing.T) {
	ctx, end := context.WithCancel(context.Background())
	later, stop := grace(ctx)
	end()
	time.Sleep(20 * time.Millisecond)
	if later.Err() != nil {
		t.Error("it ends at once")
	}
	stop()
	if later.Err() == nil {
		t.Error("it does not end")
	}
}

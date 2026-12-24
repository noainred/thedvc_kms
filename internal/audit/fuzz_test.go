package audit

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"testing"
	"time"
)

// Verify reads a log file that may have been changed by whoever got at the
// disk. Whatever the bytes are, it reports or refuses, and never panics.
func FuzzVerify(f *testing.F) {
	// Fixed key and clock: every worker process sets this up again and has
	// to arrive at the same log.
	l, path := openLog(f)
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, ed25519.SeedSize))
	pub := priv.Public().(ed25519.PublicKey)
	l.SetSigner(func(d []byte) (int, []byte) { return 1, ed25519.Sign(priv, d) })
	l.SetClock(func() time.Time { return time.Date(2026, 12, 24, 3, 10, 0, 0, time.UTC) })
	for _, a := range []string{"sys.unseal", "keys.rotate", "vault.read"} {
		add(f, l, a)
	}
	if err := l.Close(); err != nil {
		f.Fatal(err)
	}
	good, err := os.ReadFile(path)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add(good[:len(good)/2])
	f.Add(bytes.Replace(good, []byte("keys.rotate"), []byte("keys.delete"), 1))
	f.Add([]byte("{}\n"))
	f.Add([]byte("\n\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		rep, err := Verify(bytes.NewReader(raw), nil)
		if err == nil && (rep.Signed > rep.Entries || rep.LastSignedSeq > rep.LastSeq) {
			t.Fatalf("report does not add up: %+v", rep)
		}
		// With the key, a log that passes holds only what was signed: an
		// entry whose signed content was changed cannot pass.
		if _, err := Verify(bytes.NewReader(raw), map[int]ed25519.PublicKey{1: pub}); err == nil {
			if bytes.Contains(raw, []byte("keys.delete")) {
				t.Fatal("a log with a rewritten entry passed its signatures")
			}
		}
	})
}

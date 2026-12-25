package signing

import (
	"bytes"
	"crypto/ed25519"
	"testing"
)

func FuzzParsePolicy(f *testing.F) {
	f.Add([]byte(`{"method":"password","required":1,"validity_days":90}`))
	f.Add([]byte(`{"method":"token","required":3,"validity_days":365}`))
	f.Add([]byte(`{"method":"password","required":2,"validity_days":90}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := ParsePolicy(raw)
		if err != nil {
			if p != nil {
				t.Fatal("a refused policy was returned")
			}
			return
		}
		// What is accepted is one of the combinations there are.
		ok := (p.Method == MethodPassword && p.Required == 1) || (p.Method == MethodToken && (p.Required == 2 || p.Required == 3))
		if !ok || p.ValidityDays < MinValidityDays || p.ValidityDays > MaxValidityDays {
			t.Fatalf("accepted %+v", p)
		}
	})
}

// A key file comes from a disk someone else may have written to. Whatever
// it holds, it opens to the key it was made with or not at all.
func FuzzOpenKey(f *testing.F) {
	// A fixed stream in place of randomness: every worker process sets
	// this up again and has to arrive at the same file. Tests only.
	file, pub, err := newKey(bytes.NewReader(bytes.Repeat([]byte{6}, 256)), goodPassword)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(file)
	f.Add(bytes.Replace(file, []byte(`"time": 3`), []byte(`"time": 1`), 1))
	f.Add(bytes.Replace(file, []byte(`argon2id`), []byte(`none`), 1))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		priv, err := OpenKey(raw, goodPassword)
		if err != nil {
			if priv != nil {
				t.Fatal("an error came with a key")
			}
			return
		}
		if !bytes.Equal(priv.Public().(ed25519.PublicKey), pub) {
			t.Fatal("a changed key file opened to another key")
		}
	})
}

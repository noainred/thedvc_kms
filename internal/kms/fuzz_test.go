package kms

import (
	"bytes"
	"testing"
)

// fixedEnvelope seals with a fixed data key and fixed nonces. A fuzz target
// is set up again in every worker process, and the ciphertext it compares
// against has to be the same one in all of them. Tests only: a nonce is
// never fixed outside of this file.
func fixedEnvelope(tb testing.TB, kek []byte, keyName string, version int, plain []byte, ctx map[string]string) *envelope {
	tb.Helper()
	dek := bytes.Repeat([]byte{5}, keySize)
	e := &envelope{version: version, wrapNonce: bytes.Repeat([]byte{1}, nonceSize), dataNonce: bytes.Repeat([]byte{2}, nonceSize)}
	kekGCM, err := newGCM(kek)
	if err != nil {
		tb.Fatal(err)
	}
	dekGCM, err := newGCM(dek)
	if err != nil {
		tb.Fatal(err)
	}
	e.wrapped = kekGCM.Seal(nil, e.wrapNonce, dek, wrapAAD(keyName, version, ctx))
	e.data = dekGCM.Seal(nil, e.dataNonce, plain, dataAAD(keyName, ctx))
	return e
}

// A ciphertext comes back from whoever stored it. Whatever the string is,
// it parses to something that writes back as the same string, or is
// refused.
func FuzzParseEnvelope(f *testing.F) {
	kek := bytes.Repeat([]byte{3}, keySize)
	e := fixedEnvelope(f, kek, "vault-cred-kr", 4, []byte("a device password"), map[string]string{"device": "san-array-01"})
	f.Add(e.String())
	f.Add(e.String() + "\n")
	f.Add(e.String()[:len(e.String())-1])
	f.Add(envelopePrefix)
	f.Add("dvck.v2.AAAA")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		got, err := parseEnvelope(s)
		if err != nil {
			if got != nil {
				t.Fatal("a refused ciphertext was returned")
			}
			return
		}
		if got.String() != s {
			t.Fatalf("%q parses, but writes back as %q", s, got.String())
		}
	})
}

// Only the ciphertext that was made decrypts: any other string is refused,
// under the right key, name and context too.
func FuzzOpenChangedEnvelope(f *testing.F) {
	kek := bytes.Repeat([]byte{3}, keySize)
	ctx := map[string]string{"device": "san-array-01", "account": "admin"}
	plain := []byte("a device password")
	e := fixedEnvelope(f, kek, "vault-cred-kr", 4, plain, ctx)
	good := e.String()
	f.Add(good)
	f.Add(good + "\n")
	f.Add(good[:len(good)-1] + "A")
	f.Add(good[:len(envelopePrefix)+3] + "\n" + good[len(envelopePrefix)+3:])
	f.Fuzz(func(t *testing.T, s string) {
		got, err := parseEnvelope(s)
		if err != nil {
			return
		}
		out, err := got.open(kek, "vault-cred-kr", ctx)
		if s == good {
			if err != nil || !bytes.Equal(out, plain) {
				t.Fatalf("the ciphertext that was made does not decrypt: %v", err)
			}
			return
		}
		if err == nil {
			t.Fatalf("a changed ciphertext decrypted: %q", s)
		}
	})
}

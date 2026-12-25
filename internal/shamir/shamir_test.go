package shamir

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestFieldArithmetic(t *testing.T) {
	// Worked examples from the AES specification (FIPS 197, section 4.2).
	if got := mul(0x57, 0x83); got != 0xC1 {
		t.Fatalf("mul(0x57, 0x83) = %#x, want 0xc1", got)
	}
	if got := mul(0x57, 0x13); got != 0xFE {
		t.Fatalf("mul(0x57, 0x13) = %#x, want 0xfe", got)
	}
	if inv(0) != 0 {
		t.Fatal("inv(0) should be 0")
	}
	for a := 1; a < 256; a++ {
		if got := mul(byte(a), inv(byte(a))); got != 1 {
			t.Fatalf("a * inv(a) = %#x for a = %#x", got, a)
		}
		if mul(byte(a), 1) != byte(a) || mul(byte(a), 0) != 0 {
			t.Fatalf("identity or zero law fails for %#x", a)
		}
	}
	for a := 0; a < 256; a += 7 {
		for b := 0; b < 256; b += 5 {
			if mul(byte(a), byte(b)) != mul(byte(b), byte(a)) {
				t.Fatalf("mul not commutative for %#x, %#x", a, b)
			}
			for c := 0; c < 256; c += 31 {
				l := mul(byte(a), byte(b)^byte(c))
				r := mul(byte(a), byte(b)) ^ mul(byte(a), byte(c))
				if l != r {
					t.Fatalf("mul not distributive for %#x, %#x, %#x", a, b, c)
				}
			}
		}
	}
}

func TestSplitCombineEveryThreeOfFive(t *testing.T) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	shares, err := Split(secret, 5, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(shares) != 5 {
		t.Fatalf("got %d shares", len(shares))
	}
	for i, s := range shares {
		if len(s) != len(secret)+1 || s[0] != byte(i+1) {
			t.Fatalf("share %d has the wrong shape", i)
		}
	}
	for a := 0; a < 5; a++ {
		for b := a + 1; b < 5; b++ {
			for c := b + 1; c < 5; c++ {
				// Order must not matter.
				got, err := Combine([][]byte{shares[c], shares[a], shares[b]})
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, secret) {
					t.Fatalf("shares %d,%d,%d did not rebuild the secret", a, b, c)
				}
			}
		}
	}
	// More than the threshold also works.
	got, err := Combine(shares)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("all five shares did not rebuild the secret: %v", err)
	}
}

func TestTooFewSharesDoNotRebuild(t *testing.T) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	shares, err := Split(secret, 5, 3)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Combine(shares[:2])
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(got, secret) {
		t.Fatal("two shares rebuilt a secret that needs three")
	}
}

func TestTwoSharesFixNoSecretByte(t *testing.T) {
	// With threshold 3, two shares must be consistent with every possible
	// secret byte: for each candidate there is a third share that fits.
	// This checks the property directly for one byte instead of trusting
	// the construction.
	shares, err := Split([]byte{0x42}, 3, 3)
	if err != nil {
		t.Fatal(err)
	}
	two := [][]byte{shares[0], shares[1]}
	seen := map[byte]bool{}
	for y := 0; y < 256; y++ {
		third := []byte{3, byte(y)}
		got, err := Combine(append(append([][]byte{}, two...), third))
		if err != nil {
			t.Fatal(err)
		}
		seen[got[0]] = true
	}
	if len(seen) != 256 {
		t.Fatalf("two shares rule out secret values: only %d of 256 remain possible", len(seen))
	}
}

func TestSplitRejectsBadParameters(t *testing.T) {
	secret := []byte("secret")
	cases := []struct {
		name             string
		secret           []byte
		parts, threshold int
	}{
		{"empty secret", nil, 5, 3},
		{"threshold 1", secret, 5, 1},
		{"fewer parts than threshold", secret, 2, 3},
		{"too many parts", secret, 256, 3},
	}
	for _, c := range cases {
		if _, err := Split(c.secret, c.parts, c.threshold); err == nil {
			t.Errorf("%s: no error", c.name)
		}
	}
}

func TestCombineRejectsBadShares(t *testing.T) {
	shares, err := Split([]byte("a secret value"), 5, 3)
	if err != nil {
		t.Fatal(err)
	}
	zero := append([]byte{}, shares[0]...)
	zero[0] = 0
	cases := map[string][][]byte{
		"one share":      {shares[0]},
		"duplicate":      {shares[0], shares[1], shares[0]},
		"length differs": {shares[0], shares[1][:5], shares[2]},
		"x of zero":      {zero, shares[1], shares[2]},
		"too short":      {{1}, {2}},
	}
	for name, in := range cases {
		if _, err := Combine(in); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestSharesDifferBetweenSplits(t *testing.T) {
	secret := bytes.Repeat([]byte{7}, 32)
	a, err := Split(secret, 5, 3)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Split(secret, 5, 3)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a[0], b[0]) {
		t.Fatal("two splits of the same secret gave the same share")
	}
	// A share from another split must not rebuild the secret.
	got, err := Combine([][]byte{a[0], a[1], b[2]})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(got, secret) {
		t.Fatal("a share from another split rebuilt the secret")
	}
}

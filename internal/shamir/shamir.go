// Package shamir splits a secret into shares so that any threshold of them
// rebuilds it, and fewer than the threshold reveal nothing about it
// (Shamir's secret sharing over GF(2^8), one polynomial per secret byte).
//
// A share is one byte longer than the secret: the first byte is the share's
// x coordinate (1..255), the rest are the polynomial values.
//
// Combine cannot tell wrong shares from right ones: with too few shares, or
// with a share from another split, it returns bytes that are not the secret.
// The caller has to check the result against something it can authenticate.
package shamir

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

// MaxShares is the largest number of shares one secret can be split into.
const MaxShares = 255

// Split splits secret into parts shares, any threshold of which rebuild it.
func Split(secret []byte, parts, threshold int) ([][]byte, error) {
	return split(rand.Reader, secret, parts, threshold)
}

func split(rng io.Reader, secret []byte, parts, threshold int) ([][]byte, error) {
	switch {
	case len(secret) == 0:
		return nil, errors.New("shamir: empty secret")
	case threshold < 2:
		return nil, errors.New("shamir: threshold must be at least 2")
	case parts < threshold:
		return nil, errors.New("shamir: fewer shares than the threshold")
	case parts > MaxShares:
		return nil, fmt.Errorf("shamir: at most %d shares", MaxShares)
	}
	shares := make([][]byte, parts)
	for i := range shares {
		shares[i] = make([]byte, len(secret)+1)
		shares[i][0] = byte(i + 1)
	}
	// coef[0] is the secret byte, the rest are fresh random coefficients.
	coef := make([]byte, threshold)
	defer wipe(coef)
	for idx, s := range secret {
		coef[0] = s
		if _, err := io.ReadFull(rng, coef[1:]); err != nil {
			return nil, fmt.Errorf("shamir: reading randomness: %w", err)
		}
		for i := range shares {
			shares[i][idx+1] = eval(coef, shares[i][0])
		}
	}
	return shares, nil
}

// Combine rebuilds a secret from shares. See the package comment: it does
// not detect too few or wrong shares.
func Combine(shares [][]byte) ([]byte, error) {
	if len(shares) < 2 {
		return nil, errors.New("shamir: at least 2 shares are needed")
	}
	n := len(shares[0])
	if n < 2 {
		return nil, errors.New("shamir: share too short")
	}
	var seen [256]bool
	for _, s := range shares {
		switch {
		case len(s) != n:
			return nil, errors.New("shamir: shares differ in length")
		case s[0] == 0:
			return nil, errors.New("shamir: invalid share")
		case seen[s[0]]:
			return nil, errors.New("shamir: the same share was given twice")
		}
		seen[s[0]] = true
	}
	// Lagrange basis values at x = 0. They depend only on the x coordinates.
	basis := make([]byte, len(shares))
	for i, si := range shares {
		num, den := byte(1), byte(1)
		for j, sj := range shares {
			if i == j {
				continue
			}
			num = mul(num, sj[0])
			den = mul(den, si[0]^sj[0])
		}
		basis[i] = mul(num, inv(den))
	}
	secret := make([]byte, n-1)
	for idx := range secret {
		var v byte
		for i, s := range shares {
			v ^= mul(s[idx+1], basis[i])
		}
		secret[idx] = v
	}
	return secret, nil
}

// eval evaluates the polynomial with the given coefficients at x.
func eval(coef []byte, x byte) byte {
	var y byte
	for i := len(coef) - 1; i >= 0; i-- {
		y = mul(y, x) ^ coef[i]
	}
	return y
}

// mul multiplies in GF(2^8) with the polynomial x^8 + x^4 + x^3 + x + 1.
// It has no table lookups or branches that depend on its inputs.
func mul(a, b byte) byte {
	var r byte
	for i := 0; i < 8; i++ {
		r ^= a & -(b & 1)
		hi := a >> 7
		a <<= 1
		a ^= 0x1B & -hi
		b >>= 1
	}
	return r
}

// inv returns the multiplicative inverse in GF(2^8), computed as a^254.
// inv(0) is 0.
func inv(a byte) byte {
	b := mul(a, a) // a^2
	c := mul(a, b) // a^3
	b = mul(c, c)  // a^6
	b = mul(b, b)  // a^12
	c = mul(b, c)  // a^15
	b = mul(b, b)  // a^24
	b = mul(b, b)  // a^48
	b = mul(b, c)  // a^63
	b = mul(b, b)  // a^126
	b = mul(a, b)  // a^127
	return mul(b, b)
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

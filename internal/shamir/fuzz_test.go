package shamir

import (
	"bytes"
	"testing"
)

// Any threshold-sized choice of shares gives the secret back.
func FuzzSplitCombine(f *testing.F) {
	f.Add([]byte("a 32 byte root key goes here ...."), uint8(5), uint8(3), uint64(0))
	f.Add([]byte{0}, uint8(2), uint8(2), uint64(1))
	f.Add(bytes.Repeat([]byte{0xff}, 64), uint8(255), uint8(255), uint64(7))
	f.Fuzz(func(t *testing.T, secret []byte, parts, threshold uint8, pick uint64) {
		if len(secret) > 256 {
			t.Skip()
		}
		shares, err := Split(secret, int(parts), int(threshold))
		if err != nil {
			if len(secret) != 0 && threshold >= 2 && parts >= threshold {
				t.Fatalf("Split refused good parameters: %v", err)
			}
			return
		}
		if len(shares) != int(parts) {
			t.Fatalf("asked for %d shares, got %d", parts, len(shares))
		}
		// Choose threshold shares, starting anywhere and stepping by one.
		chosen := make([][]byte, 0, threshold)
		for i := 0; i < int(threshold); i++ {
			chosen = append(chosen, shares[(int(pick%uint64(parts))+i)%int(parts)])
		}
		got, err := Combine(chosen)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, secret) {
			t.Fatal("the chosen shares did not give the secret back")
		}
	})
}

// Combine takes shares typed in by people: whatever they are, it answers
// with a secret of the right length or an error, and never panics.
func FuzzCombine(f *testing.F) {
	f.Add([]byte{1, 10, 2, 20, 3, 30}, uint8(2))
	f.Add([]byte{0, 1, 0, 1}, uint8(2))
	f.Add([]byte{1, 1, 1, 1}, uint8(2))
	f.Add([]byte{}, uint8(0))
	f.Fuzz(func(t *testing.T, raw []byte, width uint8) {
		var shares [][]byte
		if width > 0 {
			for len(raw) >= int(width) {
				shares = append(shares, raw[:width])
				raw = raw[width:]
			}
		}
		if len(raw) > 0 {
			shares = append(shares, raw) // a share of another length
		}
		secret, err := Combine(shares)
		if err != nil {
			if secret != nil {
				t.Fatal("an error came with a secret")
			}
			return
		}
		if len(secret) != len(shares[0])-1 {
			t.Fatalf("secret of %d bytes from shares of %d", len(secret), len(shares[0]))
		}
	})
}

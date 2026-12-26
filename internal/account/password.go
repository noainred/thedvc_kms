package account

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"time"
	"unicode"

	"golang.org/x/crypto/argon2"
)

// Passwords are hashed with Argon2id at the second parameter set RFC 9106
// recommends (three passes, 64 MiB, four lanes), and the result is then
// encrypted under a key of the key node. A copy of the store file is no
// use for guessing passwords: there is nothing in it to check a guess
// against until the key node is unsealed.
const (
	MinPassword = 12
	MaxPassword = 128 // bounds the work one request can ask for

	kdfTime    = 3
	kdfMemory  = 64 * 1024 // KiB
	kdfThreads = 4
	kdfSalt    = 16
	kdfOut     = 32
)

// ErrWeakPassword is returned for a password the policy does not accept.
var ErrWeakPassword = errors.New("account: the password must be 12 to 128 characters with letters, digits and symbols")

// CheckPassword applies the policy on the activation screen: twelve
// characters or more, with letters, digits and symbols.
func CheckPassword(pw string) error {
	n, letter, digit, symbol := 0, false, false, false
	for _, r := range pw {
		n++
		switch {
		case unicode.IsLetter(r):
			letter = true
		case unicode.IsDigit(r):
			digit = true
		case unicode.IsControl(r):
			return ErrWeakPassword
		default:
			symbol = true
		}
	}
	if n < MinPassword || len(pw) > MaxPassword || !letter || !digit || !symbol {
		return ErrWeakPassword
	}
	return nil
}

type kdf func(password, salt []byte) []byte

// At most this many logins are worked through at once at one door, and one
// that has waited this long for its turn is turned away. Each takes 64 MiB
// and four cores for a moment. The doors are kept apart because everybody
// on the network reaches the portal's: a crowd there does not keep an
// approver from logging in to the console.
const (
	loginsAtOnce = 4
	loginWait    = 4 * time.Second
)

// gate lets so many in at once as it is long.
type gate chan struct{}

func (g gate) enter() bool {
	t := time.NewTimer(loginWait)
	defer t.Stop()
	select {
	case g <- struct{}{}:
		return true
	case <-t.C:
		return false
	}
}

func (g gate) leave() { <-g }

func argon(password, salt []byte) []byte {
	return argon2.IDKey(password, salt, kdfTime, kdfMemory, kdfThreads, kdfOut)
}

type passwordHash struct {
	KDF  string `json:"kdf"` // "argon2id-3-65536-4"
	Salt []byte `json:"salt"`
	Hash []byte `json:"hash"`
}

const kdfLabel = "argon2id-3-65536-4"

func (d *Directory) hashPassword(pw string) ([]byte, error) {
	salt, err := d.random(kdfSalt)
	if err != nil {
		return nil, err
	}
	return json.Marshal(passwordHash{KDF: kdfLabel, Salt: salt, Hash: d.kdf([]byte(pw), salt)})
}

// checkPassword compares a password with a stored hash. A nil hash stands
// for an account that does not exist: the work is done all the same, so
// that the time taken does not tell the two apart.
func (d *Directory) checkPassword(stored []byte, pw string) bool {
	var h passwordHash
	real := stored != nil && json.Unmarshal(stored, &h) == nil && h.KDF == kdfLabel && len(h.Salt) == kdfSalt && len(h.Hash) == kdfOut
	if !real {
		h = passwordHash{Salt: make([]byte, kdfSalt), Hash: make([]byte, kdfOut)}
	}
	if len(pw) > MaxPassword {
		pw = pw[:MaxPassword]
		real = false
	}
	got := d.kdf([]byte(pw), h.Salt)
	return subtle.ConstantTimeCompare(got, h.Hash) == 1 && real
}

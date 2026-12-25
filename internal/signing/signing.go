// Package signing is the signing side of a release: the policy a release
// is signed under, the key file of the password method, and the making of
// a manifest. It runs on the machine of the person who makes a release.
// A server never holds a signing key and does not use this package; what a
// server checks is in package release.
//
// Methods:
//
//   - "password": one Ed25519 key, kept in a file encrypted under a
//     password. One signature.
//   - "token": two or three keys that never leave hardware tokens, each
//     held by another person, and every one of them has to sign. The policy
//     format knows this method, but signing with a token is not built yet:
//     it could not be tested without the hardware.
//
// The key file is encrypted with AES-256-GCM under a key derived from the
// password with Argon2id, with the second set of parameters RFC 9106
// recommends (3 passes, 64 MiB, 4 lanes, 128-bit salt).
//
// Not reviewed by an independent party yet.
package signing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/noainred/thedvc_kms/internal/keyfile"
	"github.com/noainred/thedvc_kms/internal/release"
)

const (
	MethodPassword = "password"
	MethodToken    = "token"

	// A signature is valid for at least a week and at most a year.
	MinValidityDays = 7
	MaxValidityDays = 365

	// MinPassword is the shortest password a key file is made with, counted
	// in characters.
	MinPassword = keyfile.MinPassword

	keyFormat = "dvc-release-key/v1"
)

var (
	// ErrPolicy: the signing policy is not one this tool accepts.
	ErrPolicy = errors.New("signing: policy not acceptable")
	// ErrPassword: the key did not open. Either the password is wrong or
	// the key file was changed; the two cannot be told apart.
	ErrPassword = keyfile.ErrPassword
	// ErrKeyFile: not a key file this tool can read.
	ErrKeyFile = keyfile.ErrFile
	// ErrWeakPassword: too short to protect a key file.
	ErrWeakPassword = keyfile.ErrWeak
	// ErrNotBuilt: the method is known but cannot be used yet.
	ErrNotBuilt = errors.New("signing: signing with a hardware token is not built yet")
)

// Policy says how releases are signed. It holds no secret.
type Policy struct {
	// Method is "password" or "token".
	Method string `json:"method"`
	// Required is the number of signatures a release carries: 1 with a
	// password key, 2 or 3 with tokens (every token signs).
	Required int `json:"required"`
	// ValidityDays is how long a signature is valid for.
	ValidityDays int `json:"validity_days"`
}

// ParsePolicy reads a policy file. Every field has to be there.
func ParsePolicy(raw []byte) (*Policy, error) {
	var p Policy
	if err := strictJSON(raw, &p); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPolicy, err)
	}
	if err := p.Check(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Check says whether the policy is one of the combinations there are.
func (p *Policy) Check() error {
	switch p.Method {
	case MethodPassword:
		if p.Required != 1 {
			return fmt.Errorf("%w: a password key gives exactly 1 signature, required is %d", ErrPolicy, p.Required)
		}
	case MethodToken:
		if p.Required != 2 && p.Required != 3 {
			return fmt.Errorf("%w: tokens come in sets of 2 or 3 and every one signs, required is %d", ErrPolicy, p.Required)
		}
	default:
		return fmt.Errorf("%w: method %q (want %q or %q)", ErrPolicy, clip(p.Method), MethodPassword, MethodToken)
	}
	if p.ValidityDays < MinValidityDays || p.ValidityDays > MaxValidityDays {
		return fmt.Errorf("%w: validity_days is %d, has to be between %d and %d", ErrPolicy, p.ValidityDays, MinValidityDays, MaxValidityDays)
	}
	return nil
}

// Validity is the validity period as a duration.
func (p *Policy) Validity() time.Duration { return time.Duration(p.ValidityDays) * 24 * time.Hour }

// CheckPassword says whether a password may protect a new key file.
func CheckPassword(password []byte) error { return keyfile.CheckPassword(password) }

// NewKey makes a signing key and returns it as a key file encrypted under
// password, together with its public key. The private key exists in clear
// only inside this call.
func NewKey(password []byte) (file []byte, pub ed25519.PublicKey, err error) {
	return newKey(rand.Reader, password)
}

func newKey(rng io.Reader, password []byte) ([]byte, ed25519.PublicKey, error) {
	if err := CheckPassword(password); err != nil {
		return nil, nil, err
	}
	seed := make([]byte, ed25519.SeedSize)
	defer wipe(seed)
	if _, err := io.ReadFull(rng, seed); err != nil {
		return nil, nil, fmt.Errorf("signing: reading randomness: %w", err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	defer wipe(priv)
	pub := append(ed25519.PublicKey(nil), priv.Public().(ed25519.PublicKey)...)
	file, err := keyfile.Seal(rng, keyFormat, release.KeyID(pub), pub, seed, password)
	if err != nil {
		return nil, nil, fmt.Errorf("signing: %w", err)
	}
	return file, pub, nil
}

// OpenKey decrypts a key file. The caller wipes the key when done with it.
func OpenKey(file, password []byte) (ed25519.PrivateKey, error) {
	k, err := keyfile.Read(file, keyFormat, ed25519.PublicKeySize, ed25519.SeedSize)
	if err != nil {
		return nil, fmt.Errorf("signing: %w", err)
	}
	seed, err := k.Open(password)
	if err != nil {
		return nil, fmt.Errorf("signing: %w", err)
	}
	defer wipe(seed)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	if subtle.ConstantTimeCompare(pub, k.PublicKey) != 1 || release.KeyID(pub) != k.KeyID {
		wipe(priv)
		return nil, fmt.Errorf("%w: the key inside is not the one the file names", ErrKeyFile)
	}
	return priv, nil
}

// KeyInfo reads the public part of a key file without the password.
// Nothing it returns is trusted until OpenKey has opened the file.
func KeyInfo(file []byte) (release.TrustedKey, error) {
	k, err := keyfile.Read(file, keyFormat, ed25519.PublicKeySize, ed25519.SeedSize)
	if err != nil {
		return release.TrustedKey{}, fmt.Errorf("signing: %w", err)
	}
	if release.KeyID(k.PublicKey) != k.KeyID {
		return release.TrustedKey{}, fmt.Errorf("%w: it does not name its own key", ErrKeyFile)
	}
	return release.TrustedKey{ID: k.KeyID, PublicKey: k.PublicKey}, nil
}

// Describe reads a bundle and returns what a manifest says about it.
func Describe(path, goos, goarch string) (release.Artifact, error) {
	f, err := os.Open(path)
	if err != nil {
		return release.Artifact{}, err
	}
	defer f.Close()
	h := sha256.New()
	// One byte more than the limit is enough to know it is too large.
	n, err := io.Copy(h, io.LimitReader(f, release.MaxBundle+1))
	if err != nil {
		return release.Artifact{}, err
	}
	if n == 0 || n > release.MaxBundle {
		return release.Artifact{}, fmt.Errorf("signing: %s is empty or larger than %d MB", path, release.MaxBundle>>20)
	}
	return release.Artifact{Name: filepath.Base(path), OS: goos, Arch: goarch, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}, nil
}

// NewManifest writes the manifest of a release signed at created and valid
// for validity.
func NewManifest(version string, created time.Time, validity time.Duration, artifacts []release.Artifact, revoked []string) ([]byte, error) {
	v, err := release.ParseVersion(version)
	if err != nil {
		return nil, err
	}
	created = created.UTC().Truncate(time.Second)
	m := release.Manifest{
		Product: release.Product, Version: v.String(),
		Created: created.Format(time.RFC3339), Expires: created.Add(validity).Format(time.RFC3339),
		Artifacts: artifacts, RevokedKeys: revoked,
	}
	out, err := json.MarshalIndent(&m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// Sign signs a manifest with one key and returns the signature file, after
// checking that a server which pins this key and allows this validity
// period would accept the two at the time now. Nothing is returned that a
// server would refuse.
func Sign(manifest []byte, priv ed25519.PrivateKey, validity time.Duration, now time.Time) ([]byte, *release.Manifest, error) {
	pub := priv.Public().(ed25519.PublicKey)
	trust, err := release.NewTrust(1, pub)
	if err != nil {
		return nil, nil, err
	}
	sigs := release.EncodeSignatures(release.Sign(manifest, priv))
	m, _, err := release.Verify(manifest, sigs, trust, now, validity)
	if err != nil {
		return nil, nil, fmt.Errorf("signing: a server would refuse this release: %w", err)
	}
	return sigs, m, nil
}

// CheckManifest says whether servers would accept a manifest, apart from
// who signed it. It signs with a key made for this check and thrown away,
// so that the real key is not opened for a manifest that cannot be used.
func CheckManifest(manifest []byte, validity time.Duration, now time.Time) error {
	_, throwaway, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	defer wipe(throwaway)
	_, _, err = Sign(manifest, throwaway, validity, now)
	return err
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func strictJSON(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("data after the JSON value")
	}
	return nil
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

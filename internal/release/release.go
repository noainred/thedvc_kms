// Package release checks a signed release of the DVC Gate KMS before any
// of it is used.
//
// A release is three files: a manifest (JSON), a signature file for the
// manifest, and a bundle (tar.gz) the manifest names by size and SHA-256.
// The checks run in this order, and each one has to pass before the next
// looks at more data:
//
//  1. the manifest carries an Ed25519 signature from a key this server has
//     pinned and has not seen revoked,
//  2. the manifest is well formed and names this product,
//  3. the bundle has the size and SHA-256 the manifest gives,
//  4. the bundle unpacks to plain files and directories only, inside the
//     target directory, and says the same version as the manifest.
//
// There is no setting that turns a check off.
//
// Not reviewed by an independent party yet.
package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// Product is the name every manifest has to carry.
	Product = "dvc-gate-kms"
	// MaxManifest bounds the manifest and the signature file.
	MaxManifest = 64 << 10
	// MaxBundle bounds the bundle a manifest may name.
	MaxBundle = 200 << 20
	// VersionFile is the file at the top of a bundle that holds its version.
	VersionFile = "VERSION"

	maxUnpacked   = 1 << 30
	maxEntries    = 10000
	maxSignatures = 16
	// sigContext is signed in front of the manifest, so that a signature
	// made with the same key for anything else is not a release signature.
	sigContext = "dvc-gate-kms release manifest v1\n"
)

var (
	// ErrSignature: no acceptable signature. The manifest was not read.
	ErrSignature = errors.New("release: no valid signature from a trusted key")
	// ErrManifest: signed, but not a manifest this server accepts.
	ErrManifest = errors.New("release: manifest not acceptable")
	// ErrBundle: the bundle is not what the manifest describes.
	ErrBundle = errors.New("release: bundle not acceptable")
)

// Version is a release version, three numbers.
type Version struct{ Major, Minor, Patch int }

// ParseVersion reads "1.5.0". Nothing else is a version: no prefix, no
// suffix, no leading zeros.
func ParseVersion(s string) (Version, error) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return Version{}, fmt.Errorf("%w: version %q is not MAJOR.MINOR.PATCH", ErrManifest, clip(s))
	}
	var n [3]int
	for i, p := range parts {
		if p == "" || len(p) > 6 || (len(p) > 1 && p[0] == '0') {
			return Version{}, fmt.Errorf("%w: version %q is not MAJOR.MINOR.PATCH", ErrManifest, clip(s))
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return Version{}, fmt.Errorf("%w: version %q is not MAJOR.MINOR.PATCH", ErrManifest, clip(s))
			}
		}
		n[i], _ = strconv.Atoi(p)
	}
	return Version{n[0], n[1], n[2]}, nil
}

func (v Version) String() string { return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch) }

// Compare returns -1, 0 or 1 as v is older than, equal to or newer than o.
func (v Version) Compare(o Version) int {
	for _, d := range [3]int{v.Major - o.Major, v.Minor - o.Minor, v.Patch - o.Patch} {
		if d < 0 {
			return -1
		}
		if d > 0 {
			return 1
		}
	}
	return 0
}

// Artifact is one bundle of a release.
type Artifact struct {
	Name   string `json:"name"`
	OS     string `json:"os"`
	Arch   string `json:"arch"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest describes one release. It is trusted only as returned by Verify.
type Manifest struct {
	Product   string     `json:"product"`
	Version   string     `json:"version"`
	Created   string     `json:"created"`
	Artifacts []Artifact `json:"artifacts"`
	// RevokedKeys lists signing keys that must not be accepted any more.
	// A server that sees this list keeps it.
	RevokedKeys []string `json:"revoked_keys,omitempty"`
}

// Artifact returns the bundle for one platform.
func (m *Manifest) Artifact(goos, goarch string) (Artifact, error) {
	for _, a := range m.Artifacts {
		if a.OS == goos && a.Arch == goarch {
			return a, nil
		}
	}
	return Artifact{}, fmt.Errorf("%w: no bundle for %s/%s in release %s", ErrManifest, goos, goarch, m.Version)
}

// Signature is one signature over a manifest.
type Signature struct {
	KeyID string `json:"key_id"`
	Sig   string `json:"sig"`
}

type signatureFile struct {
	Signatures []Signature `json:"signatures"`
}

// KeyID is the fingerprint a key is pinned and revoked by.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

var keyIDPattern = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

// Trust is the set of release signing keys a server accepts.
type Trust struct {
	keys map[string]ed25519.PublicKey
}

// NewTrust pins the given keys.
func NewTrust(pubs ...ed25519.PublicKey) (Trust, error) {
	t := Trust{keys: map[string]ed25519.PublicKey{}}
	for _, p := range pubs {
		if len(p) != ed25519.PublicKeySize {
			return Trust{}, errors.New("release: a trusted key is not an Ed25519 public key")
		}
		t.keys[KeyID(p)] = p
	}
	return t, nil
}

// LoadTrust reads the pinned keys from a file:
//
//	{"keys": [{"id": "SHA256:…", "public_key": "base64"}]}
//
// The id has to be the fingerprint of the key next to it, so that what a
// person compared by eye is what gets used.
func LoadTrust(file string) (Trust, error) {
	raw, err := readCapped(file, MaxManifest)
	if err != nil {
		return Trust{}, fmt.Errorf("release: trusted keys: %w", err)
	}
	var in struct {
		Keys []struct {
			ID        string `json:"id"`
			PublicKey []byte `json:"public_key"`
		} `json:"keys"`
	}
	if err := strictJSON(raw, &in); err != nil {
		return Trust{}, fmt.Errorf("release: trusted keys %s: %w", file, err)
	}
	if len(in.Keys) == 0 {
		return Trust{}, fmt.Errorf("release: trusted keys %s: no key listed", file)
	}
	t := Trust{keys: map[string]ed25519.PublicKey{}}
	for _, k := range in.Keys {
		if len(k.PublicKey) != ed25519.PublicKeySize {
			return Trust{}, fmt.Errorf("release: trusted keys %s: %q is not an Ed25519 public key", file, clip(k.ID))
		}
		if id := KeyID(k.PublicKey); id != k.ID {
			return Trust{}, fmt.Errorf("release: trusted keys %s: id %q does not match its key (%s)", file, clip(k.ID), id)
		}
		t.keys[k.ID] = k.PublicKey
	}
	return t, nil
}

// Without returns the trust set with the given keys taken out.
func (t Trust) Without(ids []string) Trust {
	out := Trust{keys: map[string]ed25519.PublicKey{}}
	for id, k := range t.keys {
		out.keys[id] = k
	}
	for _, id := range ids {
		delete(out.keys, id)
	}
	return out
}

// IDs lists the pinned keys.
func (t Trust) IDs() []string {
	ids := make([]string, 0, len(t.keys))
	for id := range t.keys {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Sign signs a manifest. The signing side of a release uses it; a server
// never holds a private key.
func Sign(manifest []byte, priv ed25519.PrivateKey) Signature {
	sig := ed25519.Sign(priv, signedMessage(manifest))
	return Signature{
		KeyID: KeyID(priv.Public().(ed25519.PublicKey)),
		Sig:   base64.StdEncoding.EncodeToString(sig),
	}
}

// EncodeSignatures writes a signature file.
func EncodeSignatures(sigs ...Signature) []byte {
	out, _ := json.MarshalIndent(signatureFile{sigs}, "", "  ")
	return append(out, '\n')
}

func signedMessage(manifest []byte) []byte {
	return append([]byte(sigContext), manifest...)
}

// Verify checks the signature file against the exact bytes of the manifest
// and, only if a trusted key signed them, reads the manifest. It returns
// the manifest and the ids of the keys whose signatures counted.
func Verify(manifest, signatures []byte, trust Trust) (*Manifest, []string, error) {
	if len(manifest) == 0 || len(manifest) > MaxManifest || len(signatures) > MaxManifest {
		return nil, nil, fmt.Errorf("%w: manifest or signature file is empty or too large", ErrSignature)
	}
	var sf signatureFile
	if err := strictJSON(signatures, &sf); err != nil {
		return nil, nil, fmt.Errorf("%w: signature file: %v", ErrSignature, err)
	}
	if len(sf.Signatures) > maxSignatures {
		return nil, nil, fmt.Errorf("%w: too many signatures", ErrSignature)
	}
	msg := signedMessage(manifest)
	valid := map[string]bool{}
	for _, s := range sf.Signatures {
		pub, pinned := trust.keys[s.KeyID]
		if !pinned {
			continue
		}
		sig, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		if ed25519.Verify(pub, msg, sig) {
			valid[s.KeyID] = true
		}
	}
	if len(valid) == 0 {
		return nil, nil, ErrSignature
	}
	m, err := parseManifest(manifest)
	if err != nil {
		return nil, nil, err
	}
	// A key this very manifest revokes cannot be the one that vouches for it.
	for _, id := range m.RevokedKeys {
		delete(valid, id)
	}
	if len(valid) == 0 {
		return nil, nil, fmt.Errorf("%w: the only signatures are from keys the manifest revokes", ErrSignature)
	}
	signers := make([]string, 0, len(valid))
	for id := range valid {
		signers = append(signers, id)
	}
	sort.Strings(signers)
	return m, signers, nil
}

var (
	bundleName  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,99}\.tar\.gz$`)
	platformTag = regexp.MustCompile(`^[a-z0-9]{1,16}$`)
	sha256Hex   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func parseManifest(raw []byte) (*Manifest, error) {
	var m Manifest
	if err := strictJSON(raw, &m); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrManifest, err)
	}
	if m.Product != Product {
		return nil, fmt.Errorf("%w: it is for product %q", ErrManifest, clip(m.Product))
	}
	v, err := ParseVersion(m.Version)
	if err != nil {
		return nil, err
	}
	if v.String() != m.Version {
		return nil, fmt.Errorf("%w: version %q", ErrManifest, clip(m.Version))
	}
	if _, err := time.Parse(time.RFC3339, m.Created); err != nil {
		return nil, fmt.Errorf("%w: created is not a time", ErrManifest)
	}
	if len(m.Artifacts) == 0 || len(m.Artifacts) > 32 {
		return nil, fmt.Errorf("%w: it lists %d bundles", ErrManifest, len(m.Artifacts))
	}
	names, platforms := map[string]bool{}, map[string]bool{}
	for _, a := range m.Artifacts {
		switch {
		case !bundleName.MatchString(a.Name):
			return nil, fmt.Errorf("%w: bundle name %q", ErrManifest, clip(a.Name))
		case !platformTag.MatchString(a.OS) || !platformTag.MatchString(a.Arch):
			return nil, fmt.Errorf("%w: platform of %s", ErrManifest, a.Name)
		case a.Size <= 0 || a.Size > MaxBundle:
			return nil, fmt.Errorf("%w: size of %s", ErrManifest, a.Name)
		case !sha256Hex.MatchString(a.SHA256):
			return nil, fmt.Errorf("%w: sha256 of %s", ErrManifest, a.Name)
		case names[a.Name] || platforms[a.OS+"/"+a.Arch]:
			return nil, fmt.Errorf("%w: %s is listed twice", ErrManifest, a.Name)
		}
		names[a.Name], platforms[a.OS+"/"+a.Arch] = true, true
	}
	if len(m.RevokedKeys) > 64 {
		return nil, fmt.Errorf("%w: too many revoked keys", ErrManifest)
	}
	for _, id := range m.RevokedKeys {
		if !keyIDPattern.MatchString(id) {
			return nil, fmt.Errorf("%w: revoked key id %q", ErrManifest, clip(id))
		}
	}
	return &m, nil
}

// Stage copies the bundle at src into dir while hashing it and keeps the
// copy only if its size and SHA-256 are the ones the manifest gives. The
// copy, not src, is what gets unpacked, so nobody who can still write to
// src can swap the file after it was checked. dir must be writable by the
// installer only.
func Stage(src string, a Artifact, dir string) (string, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrBundle, err)
	}
	defer in.Close()
	out, err := os.CreateTemp(dir, "bundle-*")
	if err != nil {
		return "", fmt.Errorf("release: staging: %w", err)
	}
	keep := false
	defer func() {
		out.Close()
		if !keep {
			os.Remove(out.Name())
		}
	}()
	h := sha256.New()
	// One byte more than expected is enough to know the file is too long.
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(in, a.Size+1))
	if err != nil {
		return "", fmt.Errorf("release: staging: %w", err)
	}
	if n != a.Size {
		return "", fmt.Errorf("%w: %s does not have the size the manifest gives", ErrBundle, a.Name)
	}
	want, _ := hex.DecodeString(a.SHA256)
	if subtle.ConstantTimeCompare(h.Sum(nil), want) != 1 {
		return "", fmt.Errorf("%w: %s does not have the SHA-256 the manifest gives", ErrBundle, a.Name)
	}
	if err := out.Sync(); err != nil {
		return "", fmt.Errorf("release: staging: %w", err)
	}
	keep = true
	return out.Name(), nil
}

// Extract unpacks a staged bundle into dest, which must not exist yet, and
// returns the version the bundle says it is. Only regular files and
// directories are accepted, only under dest. If anything is wrong, dest is
// removed again.
func Extract(bundle, dest string) (version string, err error) {
	f, err := os.Open(bundle)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrBundle, err)
	}
	defer f.Close()
	if err := os.Mkdir(dest, 0o755); err != nil {
		return "", fmt.Errorf("release: unpacking: %w", err)
	}
	defer func() {
		if err != nil {
			os.RemoveAll(dest)
		}
	}()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", fmt.Errorf("%w: not a gzip file", ErrBundle)
	}
	tr := tar.NewReader(gz)
	var total int64
	for entries := 0; ; entries++ {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("%w: reading the archive: %v", ErrBundle, err)
		}
		if entries >= maxEntries {
			return "", fmt.Errorf("%w: too many entries", ErrBundle)
		}
		name := path.Clean(hdr.Name)
		if strings.ContainsAny(hdr.Name, "\\\x00") || !filepath.IsLocal(name) {
			return "", fmt.Errorf("%w: entry %q is outside the bundle", ErrBundle, clip(hdr.Name))
		}
		target := filepath.Join(dest, filepath.FromSlash(name))
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return "", fmt.Errorf("release: unpacking: %w", err)
			}
		case tar.TypeReg:
			if name == "." {
				return "", fmt.Errorf("%w: entry %q", ErrBundle, clip(hdr.Name))
			}
			if hdr.Size < 0 || total+hdr.Size > maxUnpacked {
				return "", fmt.Errorf("%w: unpacks to more than %d MB", ErrBundle, maxUnpacked>>20)
			}
			total += hdr.Size
			mode := os.FileMode(0o644)
			if hdr.Mode&0o100 != 0 {
				mode = 0o755
			}
			if err := writeFile(target, tr, hdr.Size, mode); err != nil {
				return "", err
			}
		default:
			// No links, devices or pipes: a link could point out of dest.
			return "", fmt.Errorf("%w: entry %q is not a plain file or directory", ErrBundle, clip(hdr.Name))
		}
	}
	raw, err := readCapped(filepath.Join(dest, VersionFile), 64)
	if err != nil {
		return "", fmt.Errorf("%w: no readable %s file", ErrBundle, VersionFile)
	}
	v, err := ParseVersion(strings.TrimSpace(string(raw)))
	if err != nil {
		return "", fmt.Errorf("%w: %s file: %v", ErrBundle, VersionFile, err)
	}
	return v.String(), nil
}

func writeFile(target string, r io.Reader, size int64, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return fmt.Errorf("release: unpacking: %w", err)
	}
	// O_EXCL: a name that appears twice in the archive is refused.
	out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("%w: entry %q: %v", ErrBundle, clip(filepath.Base(target)), err)
	}
	if _, err := io.CopyN(out, r, size); err != nil {
		out.Close()
		return fmt.Errorf("%w: reading the archive: %v", ErrBundle, err)
	}
	// The mode given to OpenFile went through the umask.
	if err := out.Chmod(mode); err != nil {
		out.Close()
		return fmt.Errorf("release: unpacking: %w", err)
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return fmt.Errorf("release: unpacking: %w", err)
	}
	return out.Close()
}

// Unpack stages the bundle, checks it against the manifest, unpacks it
// into dest and checks that it is the version the manifest names. staging
// must be a directory only the installer can write to.
func Unpack(src string, m *Manifest, a Artifact, staging, dest string) error {
	staged, err := Stage(src, a, staging)
	if err != nil {
		return err
	}
	defer os.Remove(staged)
	got, err := Extract(staged, dest)
	if err != nil {
		return err
	}
	if got != m.Version {
		os.RemoveAll(dest)
		return fmt.Errorf("%w: the bundle is version %s, the manifest says %s", ErrBundle, got, m.Version)
	}
	return nil
}

// ReadSmall reads a manifest or signature file, refusing one that is too
// large to be either.
func ReadSmall(file string) ([]byte, error) { return readCapped(file, MaxManifest) }

func readCapped(file string, max int64) ([]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", file, max)
	}
	return raw, nil
}

// strictJSON decodes exactly one JSON value with no unknown fields.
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
	if len(s) > 80 {
		return s[:80] + "…"
	}
	return s
}

package signing

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/keyfile"
	"github.com/noainred/thedvc_kms/internal/release"
	rt "github.com/noainred/thedvc_kms/internal/release/releasetest"
)

var goodPassword = []byte("correct horse battery")

func TestPolicy(t *testing.T) {
	for _, s := range []string{
		`{"method":"password","required":1,"validity_days":90}`,
		`{"method":"password","required":1,"validity_days":7}`,
		`{"method":"token","required":2,"validity_days":365}`,
		`{"method":"token","required":3,"validity_days":30}`,
	} {
		if _, err := ParsePolicy([]byte(s)); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for name, s := range map[string]string{
		"no method":                    `{"required":1,"validity_days":90}`,
		"unknown method":               `{"method":"none","required":1,"validity_days":90}`,
		"password with two signatures": `{"method":"password","required":2,"validity_days":90}`,
		"password with no signature":   `{"method":"password","required":0,"validity_days":90}`,
		"password, required missing":   `{"method":"password","validity_days":90}`,
		"one token":                    `{"method":"token","required":1,"validity_days":90}`,
		"four tokens":                  `{"method":"token","required":4,"validity_days":90}`,
		"no validity":                  `{"method":"password","required":1}`,
		"validity of a day":            `{"method":"password","required":1,"validity_days":1}`,
		"validity of two years":        `{"method":"password","required":1,"validity_days":730}`,
		"negative validity":            `{"method":"password","required":1,"validity_days":-90}`,
		"unknown field":                `{"method":"password","required":1,"validity_days":90,"skip":true}`,
		"a key in the policy":          `{"method":"password","required":1,"validity_days":90,"password":"x"}`,
		"two values":                   `{"method":"password","required":1,"validity_days":90}{}`,
		"not JSON":                     `method=password`,
	} {
		if _, err := ParsePolicy([]byte(s)); !errors.Is(err, ErrPolicy) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestKeyFileRoundTrip(t *testing.T) {
	file, pub, err := NewKey(goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := OpenKey(file, goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(priv.Public().(ed25519.PublicKey), pub) {
		t.Fatal("the key that opened is not the key that was made")
	}
	msg := []byte("a manifest")
	if !ed25519.Verify(pub, msg, ed25519.Sign(priv, msg)) {
		t.Fatal("the opened key does not sign for its public key")
	}
	info, err := KeyInfo(file)
	if err != nil || info.ID != release.KeyID(pub) || !bytes.Equal(info.PublicKey, pub) {
		t.Fatalf("KeyInfo: %+v, %v", info, err)
	}

	// The private key is nowhere in the file in clear, in any encoding the
	// file uses.
	seed := priv.Seed()
	for name, needle := range map[string][]byte{
		"raw seed":    seed,
		"base64 seed": []byte(base64.StdEncoding.EncodeToString(seed)),
		"password":    goodPassword,
	} {
		if bytes.Contains(file, needle) {
			t.Errorf("the key file holds the %s", name)
		}
	}

	// A second key shares nothing with the first.
	file2, pub2, err := NewKey(goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	var a, b keyfile.File
	json.Unmarshal(file, &a)
	json.Unmarshal(file2, &b)
	if bytes.Equal(pub, pub2) || bytes.Equal(a.Salt, b.Salt) || bytes.Equal(a.Nonce, b.Nonce) || bytes.Equal(a.Sealed, b.Sealed) {
		t.Error("two keys share a public key, salt, nonce or ciphertext")
	}
	if a.KDF != "argon2id" || a.Time != 3 || a.MemoryKiB != 64*1024 || a.Threads != 4 || len(a.Salt) != 16 {
		t.Errorf("key derivation is %s t=%d m=%d p=%d salt=%d", a.KDF, a.Time, a.MemoryKiB, a.Threads, len(a.Salt))
	}
}

func TestOpenKeyRefuses(t *testing.T) {
	file, _, err := NewKey(goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	other, otherPub, err := NewKey(goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	for name, pw := range map[string][]byte{
		"a wrong password":           []byte("correct horse battery!"),
		"the password in upper case": bytes.ToUpper(goodPassword),
		"an empty password":          nil,
		"a very long password":       bytes.Repeat([]byte("a"), 2000),
	} {
		if _, err := OpenKey(file, pw); !errors.Is(err, ErrPassword) {
			t.Errorf("%s: err = %v", name, err)
		}
	}

	var o keyfile.File
	json.Unmarshal(other, &o)
	edit := func(change func(*keyfile.File)) []byte {
		var k keyfile.File
		if err := json.Unmarshal(file, &k); err != nil {
			t.Fatal(err)
		}
		change(&k)
		out, _ := json.Marshal(&k)
		return out
	}
	flip := func(b []byte) []byte { c := append([]byte(nil), b...); c[0] ^= 1; return c }
	// Every field is either checked or bound to the ciphertext: change any
	// one of them and the key does not open, with the right password.
	for name, changed := range map[string][]byte{
		"salt changed":              edit(func(k *keyfile.File) { k.Salt = flip(k.Salt) }),
		"nonce changed":             edit(func(k *keyfile.File) { k.Nonce = flip(k.Nonce) }),
		"ciphertext changed":        edit(func(k *keyfile.File) { k.Sealed = flip(k.Sealed) }),
		"ciphertext of another key": edit(func(k *keyfile.File) { k.Sealed, k.Nonce, k.Salt = o.Sealed, o.Nonce, o.Salt }),
		"public key of another key": edit(func(k *keyfile.File) { k.PublicKey, k.KeyID = otherPub, release.KeyID(otherPub) }),
		"key id of another key":     edit(func(k *keyfile.File) { k.KeyID = release.KeyID(otherPub) }),
		"weaker key derivation":     edit(func(k *keyfile.File) { k.Time, k.MemoryKiB = 1, 8 }),
		"huge key derivation":       edit(func(k *keyfile.File) { k.MemoryKiB = 1 << 31 }),
		"another key derivation":    edit(func(k *keyfile.File) { k.KDF = "pbkdf2" }),
		"another format":            edit(func(k *keyfile.File) { k.Format = "dvc-release-key/v0" }),
		"short salt":                edit(func(k *keyfile.File) { k.Salt = k.Salt[:8] }),
		"truncated ciphertext":      edit(func(k *keyfile.File) { k.Sealed = k.Sealed[:16] }),
		"an unknown field":          append([]byte(`{"seed":"AAAA",`), file[1:]...),
		"two JSON values":           append(append([]byte(nil), file...), file...),
		"not JSON":                  []byte("-----BEGIN PRIVATE KEY-----"),
		"empty":                     nil,
		"larger than a key file is": append(append([]byte(nil), file...), bytes.Repeat([]byte(" "), 8<<10)...),
	} {
		priv, err := OpenKey(changed, goodPassword)
		if err == nil || priv != nil {
			t.Errorf("%s: the key opened", name)
			continue
		}
		if !errors.Is(err, ErrPassword) && !errors.Is(err, ErrKeyFile) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestWeakPasswordsMakeNoKey(t *testing.T) {
	for name, pw := range map[string][]byte{
		"empty":             nil,
		"eleven characters": []byte("elevenchars"),
		// Twelve bytes, but only four characters.
		"four characters in twelve bytes": []byte("비밀번호"),
		"not text":                        {0xff, 0xfe, 0xfd, 0xff, 0xfe, 0xfd, 0xff, 0xfe, 0xfd, 0xff, 0xfe, 0xfd},
		"far too long":                    bytes.Repeat([]byte("a"), 2000),
	} {
		if file, _, err := NewKey(pw); !errors.Is(err, ErrWeakPassword) || file != nil {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	for _, pw := range [][]byte{[]byte("twelve chars"), []byte("열두 글자가 되는 비밀번호")} {
		if err := CheckPassword(pw); err != nil {
			t.Errorf("%q: %v", pw, err)
		}
	}
}

// What this package signs, a server that pins the key accepts; and it
// refuses to hand out a signature for what a server would not accept.
func TestSignedReleaseIsWhatAServerAccepts(t *testing.T) {
	file, pub, err := NewKey(goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := OpenKey(file, goodPassword)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bundle := filepath.Join(dir, "dvc-gate-kms-1.5.0.tar.gz")
	if err := os.WriteFile(bundle, rt.Plain(t, "1.5.0"), 0o644); err != nil {
		t.Fatal(err)
	}
	a, err := Describe(bundle, "linux", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 24, 3, 10, 0, 987, time.UTC)
	policy := &Policy{Method: MethodPassword, Required: 1, ValidityDays: 90}
	manifest, err := NewManifest("1.5.0", now, policy.Validity(), []release.Artifact{a}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sigs, m, err := Sign(manifest, priv, policy.Validity(), now)
	if err != nil {
		t.Fatal(err)
	}
	if m.Created != "2026-12-24T03:10:00Z" || m.Expires != "2027-03-24T03:10:00Z" {
		t.Fatalf("created %s, expires %s", m.Created, m.Expires)
	}

	// The server side: its own trusted keys file, its own limit.
	raw, err := release.EncodeTrust(1, pub)
	if err != nil {
		t.Fatal(err)
	}
	trust, err := release.ParseTrust(raw)
	if err != nil {
		t.Fatal(err)
	}
	got, signers, err := release.Verify(manifest, sigs, trust, now.Add(24*time.Hour), 90*24*time.Hour)
	if err != nil || len(signers) != 1 || signers[0] != release.KeyID(pub) {
		t.Fatalf("server: signers %v, err %v", signers, err)
	}
	art, err := got.Artifact("linux", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	staging := filepath.Join(dir, "staging")
	os.Mkdir(staging, 0o700)
	if err := release.Unpack(bundle, got, art, staging, filepath.Join(dir, "unpacked")); err != nil {
		t.Fatalf("server: unpack: %v", err)
	}
	// A server that allows only 30 days refuses the same release.
	if _, _, err := release.Verify(manifest, sigs, trust, now, 30*24*time.Hour); !errors.Is(err, release.ErrValidity) {
		t.Errorf("a 90 day signature on a 30 day server: err = %v", err)
	}

	// No signature leaves this package for a manifest servers would refuse.
	for name, bad := range map[string]func() ([]byte, error){
		"a bundle name servers refuse": func() ([]byte, error) {
			b := a
			b.Name = "Bundle.zip"
			return NewManifest("1.5.0", now, policy.Validity(), []release.Artifact{b}, nil)
		},
		"no bundle": func() ([]byte, error) {
			return NewManifest("1.5.0", now, policy.Validity(), nil, nil)
		},
		"revoking the signing key itself": func() ([]byte, error) {
			return NewManifest("1.5.0", now, policy.Validity(), []release.Artifact{a}, []string{release.KeyID(pub)})
		},
		"made an hour in the future": func() ([]byte, error) {
			return NewManifest("1.5.0", now.Add(time.Hour), policy.Validity(), []release.Artifact{a}, nil)
		},
	} {
		manifest, err := bad()
		if err != nil {
			continue
		}
		if sigs, _, err := Sign(manifest, priv, policy.Validity(), now); err == nil || sigs != nil {
			t.Errorf("%s: signed", name)
		}
	}
	if _, err := NewManifest("1.5", now, policy.Validity(), []release.Artifact{a}, nil); err == nil {
		t.Error("a manifest for version 1.5 was made")
	}
}

func TestDescribeRefuses(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.tar.gz")
	os.WriteFile(empty, nil, 0o644)
	if _, err := Describe(empty, "linux", "amd64"); err == nil {
		t.Error("an empty bundle was described")
	}
	if _, err := Describe(filepath.Join(dir, "missing.tar.gz"), "linux", "amd64"); err == nil {
		t.Error("a missing bundle was described")
	}
}

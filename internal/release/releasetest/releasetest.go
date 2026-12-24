// Package releasetest builds releases for tests.
package releasetest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/release"
)

// Entry is one member of a bundle. Type 0 means a regular file.
type Entry struct {
	Name string
	Body string
	Mode int64
	Type byte
	Link string
}

// Bundle builds a tar.gz from entries, exactly as given.
func Bundle(t testing.TB, entries ...Entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		typ := e.Type
		if typ == 0 {
			typ = tar.TypeReg
		}
		mode := e.Mode
		if mode == 0 {
			mode = 0o644
		}
		hdr := &tar.Header{Name: e.Name, Typeflag: typ, Mode: mode, Linkname: e.Link}
		if typ == tar.TypeReg {
			hdr.Size = int64(len(e.Body))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			if _, err := tw.Write([]byte(e.Body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// Plain is a well-formed bundle of one version.
func Plain(t testing.TB, version string) []byte {
	return Bundle(t,
		Entry{Name: "VERSION", Body: version + "\n"},
		Entry{Name: "bin/", Type: tar.TypeDir, Mode: 0o755},
		Entry{Name: "bin/kmsd", Body: "#!/bin/sh\n# " + version + "\n", Mode: 0o755},
	)
}

// Key makes a signing key.
func Key(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// Releases made by Write are signed at Created for MaxValidity. Now is a
// moment inside that period, for tests that fix the clock.
const (
	Created     = "2026-12-24T03:10:00Z"
	Expires     = "2027-03-24T03:10:00Z"
	MaxValidity = 90 * 24 * time.Hour
)

var Now = time.Date(2026, 12, 24, 4, 0, 0, 0, time.UTC)

// Fresh dates a manifest from the real clock, for tests that run a program
// which reads the time itself.
func Fresh(m *release.Manifest) {
	created := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	m.Created = created.Format(time.RFC3339)
	m.Expires = created.Add(MaxValidity).Format(time.RFC3339)
}

// Files is a release written to a directory.
type Files struct{ Manifest, Signatures, Bundle string }

// Write puts a signed release of the bundle into dir and returns the three
// paths. edit, if given, changes the manifest before it is signed.
func Write(t testing.TB, dir, version string, bundle []byte, edit func(*release.Manifest), signers ...ed25519.PrivateKey) Files {
	t.Helper()
	sum := sha256.Sum256(bundle)
	m := release.Manifest{
		Product: release.Product, Version: version, Created: Created, Expires: Expires,
		Artifacts: []release.Artifact{{
			Name: "dvc-gate-kms-" + version + "-linux-amd64.tar.gz", OS: "linux", Arch: "amd64",
			Size: int64(len(bundle)), SHA256: hex.EncodeToString(sum[:]),
		}},
	}
	if edit != nil {
		edit(&m)
	}
	raw, err := json.Marshal(&m)
	if err != nil {
		t.Fatal(err)
	}
	var sigs []release.Signature
	for _, k := range signers {
		sigs = append(sigs, release.Sign(raw, k))
	}
	f := Files{
		Manifest:   filepath.Join(dir, "manifest-"+version+".json"),
		Signatures: filepath.Join(dir, "manifest-"+version+".json.sig"),
		Bundle:     filepath.Join(dir, "bundle-"+version+".tar.gz"),
	}
	for name, data := range map[string][]byte{f.Manifest: raw, f.Signatures: release.EncodeSignatures(sigs...), f.Bundle: bundle} {
		if err := os.WriteFile(name, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The fuzz targets feed the parts of this package that read data from
// outside: the version, the manifest, the signature file and the bundle.
// `go test` runs each of them over its seeds; `go test -fuzz=<name>`
// searches for new inputs.

func FuzzParseVersion(f *testing.F) {
	for _, s := range []string{"1.5.0", "0.0.0", "999999.999999.999999", "1.5", "01.5.0", "1.5.0-rc1", "v1.5.0", "", "1..0", "1.5.0\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, err := ParseVersion(s)
		if err != nil {
			return
		}
		// What is accepted has exactly one spelling.
		if v.String() != s {
			t.Fatalf("ParseVersion(%q) gave %s", s, v)
		}
		if v.Major < 0 || v.Minor < 0 || v.Patch < 0 {
			t.Fatalf("ParseVersion(%q) gave a negative number", s)
		}
	})
}

const fuzzManifest = `{"product":"dvc-gate-kms","version":"1.5.0","created":"2026-12-24T03:10:00Z","expires":"2027-03-24T03:10:00Z",` +
	`"artifacts":[{"name":"dvc-gate-kms-1.5.0-linux-amd64.tar.gz","os":"linux","arch":"amd64","size":1024,` +
	`"sha256":"0000000000000000000000000000000000000000000000000000000000000000"}]}`

var fuzzNow = time.Date(2026, 12, 24, 4, 0, 0, 0, time.UTC)

const fuzzValidity = 90 * 24 * time.Hour

func FuzzParseManifest(f *testing.F) {
	f.Add([]byte(fuzzManifest))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"product":"dvc-gate-kms","version":"1.5.0","artifacts":[]}`))
	f.Add([]byte(fuzzManifest + fuzzManifest))
	f.Fuzz(func(t *testing.T, raw []byte) {
		m, err := parseManifest(raw)
		if err != nil {
			if m != nil {
				t.Fatal("a refused manifest was returned")
			}
			return
		}
		// Whatever is accepted holds what the installer relies on.
		if m.Product != Product {
			t.Fatalf("accepted product %q", m.Product)
		}
		if v, err := ParseVersion(m.Version); err != nil || v.String() != m.Version {
			t.Fatalf("accepted version %q", m.Version)
		}
		if len(m.Artifacts) == 0 {
			t.Fatal("accepted a manifest without bundles")
		}
		for _, a := range m.Artifacts {
			if a.Size <= 0 || a.Size > MaxBundle || len(a.SHA256) != 64 || filepath.Base(a.Name) != a.Name {
				t.Fatalf("accepted bundle %+v", a)
			}
		}
		if !m.ExpiresAt().After(m.CreatedAt()) {
			t.Fatalf("accepted a release that expires (%s) before it was made (%s)", m.Expires, m.Created)
		}
		// And it survives being written out again.
		again, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseManifest(again); err != nil {
			t.Fatalf("accepted manifest is refused after re-encoding: %v", err)
		}
	})
}

// A signature covers the exact bytes of the manifest: no changed manifest
// may pass with the signature of the original.
func FuzzVerifyChangedManifest(f *testing.F) {
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	priv := ed25519.NewKeyFromSeed(seed)
	trust, err := NewTrust(1, priv.Public().(ed25519.PublicKey))
	if err != nil {
		f.Fatal(err)
	}
	good := []byte(fuzzManifest)
	sigs := EncodeSignatures(Sign(good, priv))
	if _, _, err := Verify(good, sigs, trust, fuzzNow, fuzzValidity); err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add(append([]byte(" "), good...))
	f.Add(append(append([]byte{}, good...), '\n'))
	f.Add(bytes.Replace(good, []byte("1.5.0"), []byte("1.5.1"), 1))
	f.Fuzz(func(t *testing.T, manifest []byte) {
		m, signers, err := Verify(manifest, sigs, trust, fuzzNow, fuzzValidity)
		if bytes.Equal(manifest, good) {
			if err != nil {
				t.Fatalf("the signed manifest was refused: %v", err)
			}
			return
		}
		if err == nil || m != nil || signers != nil {
			t.Fatalf("a changed manifest passed with the signature of the original")
		}
	})
}

// Whatever the signature file holds, nothing passes without a signature
// from a pinned key.
func FuzzVerifySignatureFile(f *testing.F) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	trust, err := NewTrust(1, priv.Public().(ed25519.PublicKey))
	if err != nil {
		f.Fatal(err)
	}
	good := []byte(fuzzManifest)
	real := Sign(good, priv)
	f.Add(EncodeSignatures(real))
	f.Add(EncodeSignatures(Sign(good, other)))
	f.Add(EncodeSignatures(Signature{KeyID: real.KeyID, Sig: Sign(good, other).Sig}))
	f.Add(EncodeSignatures())
	f.Add([]byte(`{"signatures":null}`))
	f.Fuzz(func(t *testing.T, sigFile []byte) {
		_, signers, err := Verify(good, sigFile, trust, fuzzNow, fuzzValidity)
		if err != nil {
			return
		}
		// Ed25519 signatures are deterministic, so the only signature that
		// can count is the one made above with the pinned key.
		if len(signers) != 1 || signers[0] != real.KeyID || !bytes.Contains(sigFile, []byte(real.Sig)) {
			t.Fatalf("passed without the signature of the pinned key: %s", sigFile)
		}
	})
}

func fuzzTar(t *testing.T, name string, typ byte, mode int64, body []byte, link string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	write := func(h *tar.Header, b []byte) bool {
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(b))
		}
		if err := tw.WriteHeader(h); err != nil {
			return false
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write(b); err != nil {
				return false
			}
		}
		return true
	}
	if !write(&tar.Header{Name: VersionFile, Typeflag: tar.TypeReg, Mode: 0o644}, []byte("1.5.0\n")) {
		t.Skip()
	}
	if !write(&tar.Header{Name: name, Typeflag: typ, Mode: mode, Linkname: link}, body) {
		t.Skip() // the tar writer itself cannot express this entry
	}
	if tw.Close() != nil || gz.Close() != nil {
		t.Skip()
	}
	return buf.Bytes()
}

// checkUnpacked fails if Extract left anything behind that is not a plain
// file or directory under dest, or anything at all outside dest.
func checkUnpacked(t *testing.T, outer, dest string, ok bool) {
	entries, err := os.ReadDir(outer)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		switch {
		case e.Name() == "bundle":
		case e.Name() == "dest" && ok:
		default:
			t.Fatalf("Extract left %q behind next to the bundle (accepted: %v)", e.Name(), ok)
		}
	}
	if !ok {
		return
	}
	err = filepath.WalkDir(dest, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		mode := info.Mode()
		if !mode.IsRegular() && !mode.IsDir() {
			t.Fatalf("Extract made %s, which is %s", p, mode)
		}
		if mode&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || mode.Perm()&0o022 != 0 {
			t.Fatalf("Extract made %s with mode %s", p, mode)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// One entry of any name and kind next to a good VERSION file.
func FuzzExtractEntry(f *testing.F) {
	f.Add("bin/kmsd", byte(tar.TypeReg), int64(0o755), []byte("binary"), "")
	f.Add("../escape", byte(tar.TypeReg), int64(0o644), []byte("x"), "")
	f.Add("/etc/passwd", byte(tar.TypeReg), int64(0o644), []byte("x"), "")
	f.Add("link", byte(tar.TypeSymlink), int64(0o777), []byte(nil), "/etc")
	f.Add("hard", byte(tar.TypeLink), int64(0o644), []byte(nil), "VERSION")
	f.Add("dev", byte(tar.TypeChar), int64(0o644), []byte(nil), "")
	f.Add("VERSION", byte(tar.TypeReg), int64(0o644), []byte("9.9.9"), "")
	f.Add("a/../../b", byte(tar.TypeDir), int64(0o755), []byte(nil), "")
	f.Add("suid", byte(tar.TypeReg), int64(0o6777), []byte("x"), "")
	f.Add("a\\b", byte(tar.TypeReg), int64(0o644), []byte("x"), "")
	f.Fuzz(func(t *testing.T, name string, typ byte, mode int64, body []byte, link string) {
		if len(body) > 1<<16 {
			t.Skip()
		}
		outer := t.TempDir()
		bundle, dest := filepath.Join(outer, "bundle"), filepath.Join(outer, "dest")
		if err := os.WriteFile(bundle, fuzzTar(t, name, typ, mode, body, link), 0o600); err != nil {
			t.Fatal(err)
		}
		version, err := Extract(bundle, dest)
		if err == nil && version != "1.5.0" {
			t.Fatalf("Extract gave version %q", version)
		}
		checkUnpacked(t, outer, dest, err == nil)
	})
}

// Any bytes at all in place of the bundle.
func FuzzExtractBytes(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("not an archive"))
	f.Add([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, raw []byte) {
		outer := t.TempDir()
		bundle, dest := filepath.Join(outer, "bundle"), filepath.Join(outer, "dest")
		if err := os.WriteFile(bundle, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Extract(bundle, dest)
		checkUnpacked(t, outer, dest, err == nil)
	})
}

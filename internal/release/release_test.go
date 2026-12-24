package release_test

import (
	"archive/tar"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/release"
	rt "github.com/noainred/thedvc_kms/internal/release/releasetest"
)

func read(t *testing.T, file string) []byte {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestParseVersion(t *testing.T) {
	for _, s := range []string{"1.5.0", "0.0.1", "12.34.56"} {
		v, err := release.ParseVersion(s)
		if err != nil || v.String() != s {
			t.Errorf("ParseVersion(%q) = %v, %v", s, v, err)
		}
	}
	for _, s := range []string{"", "1.5", "1.5.0.1", "v1.5.0", "1.5.0-rc1", "01.5.0", "1..0", "1.5.x", "1.5.0 ", "-1.0.0", "1.5.1000000"} {
		if _, err := release.ParseVersion(s); !errors.Is(err, release.ErrManifest) {
			t.Errorf("ParseVersion(%q) accepted, err=%v", s, err)
		}
	}
	older, _ := release.ParseVersion("1.4.9")
	newer, _ := release.ParseVersion("1.10.0")
	if older.Compare(newer) != -1 || newer.Compare(older) != 1 || newer.Compare(newer) != 0 {
		t.Error("1.10.0 must be newer than 1.4.9")
	}
}

func TestVerify(t *testing.T) {
	dir := t.TempDir()
	pub, priv := rt.Key(t)
	_, stranger := rt.Key(t)
	trust, err := release.NewTrust(1, pub)
	if err != nil {
		t.Fatal(err)
	}
	f := rt.Write(t, dir, "1.5.0", rt.Plain(t, "1.5.0"), nil, priv)
	manifest, sigs := read(t, f.Manifest), read(t, f.Signatures)

	m, signers, err := release.Verify(manifest, sigs, trust, rt.Now, rt.MaxValidity)
	if err != nil {
		t.Fatalf("a correctly signed manifest was refused: %v", err)
	}
	if m.Version != "1.5.0" || len(signers) != 1 || signers[0] != release.KeyID(pub) {
		t.Fatalf("got version %s, signers %v", m.Version, signers)
	}

	t.Run("one changed byte", func(t *testing.T) {
		changed := []byte(strings.Replace(string(manifest), "1.5.0", "1.5.1", 1))
		if _, _, err := release.Verify(changed, sigs, trust, rt.Now, rt.MaxValidity); !errors.Is(err, release.ErrSignature) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("signed by a key that is not pinned", func(t *testing.T) {
		g := rt.Write(t, t.TempDir(), "1.5.0", rt.Plain(t, "1.5.0"), nil, stranger)
		if _, _, err := release.Verify(read(t, g.Manifest), read(t, g.Signatures), trust, rt.Now, rt.MaxValidity); !errors.Is(err, release.ErrSignature) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("no signature", func(t *testing.T) {
		if _, _, err := release.Verify(manifest, release.EncodeSignatures(), trust, rt.Now, rt.MaxValidity); !errors.Is(err, release.ErrSignature) {
			t.Fatalf("err = %v", err)
		}
		if _, _, err := release.Verify(manifest, nil, trust, rt.Now, rt.MaxValidity); !errors.Is(err, release.ErrSignature) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("pinned key id with a stranger's signature", func(t *testing.T) {
		forged := release.Sign(manifest, stranger)
		forged.KeyID = release.KeyID(pub)
		if _, _, err := release.Verify(manifest, release.EncodeSignatures(forged), trust, rt.Now, rt.MaxValidity); !errors.Is(err, release.ErrSignature) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("signature made for something else", func(t *testing.T) {
		// A bare Ed25519 signature over the manifest, without the
		// release context in front, is not a release signature.
		bare := release.Sign(nil, priv)
		if _, _, err := release.Verify(manifest, release.EncodeSignatures(bare), trust, rt.Now, rt.MaxValidity); !errors.Is(err, release.ErrSignature) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("key taken out of the trust set", func(t *testing.T) {
		if _, _, err := release.Verify(manifest, sigs, trust.Without([]string{release.KeyID(pub)}), rt.Now, rt.MaxValidity); !errors.Is(err, release.ErrSignature) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("a stranger's signature next to a good one does not hurt", func(t *testing.T) {
		both := release.EncodeSignatures(release.Sign(manifest, stranger), release.Sign(manifest, priv))
		if _, signers, err := release.Verify(manifest, both, trust, rt.Now, rt.MaxValidity); err != nil || len(signers) != 1 {
			t.Fatalf("signers %v, err %v", signers, err)
		}
	})
}

func TestVerifyRevocation(t *testing.T) {
	pubA, privA := rt.Key(t)
	pubB, privB := rt.Key(t)
	trust, _ := release.NewTrust(1, pubA, pubB)
	revokeA := func(m *release.Manifest) { m.RevokedKeys = []string{release.KeyID(pubA)} }

	// B revokes A: accepted, and only B counts as a signer.
	f := rt.Write(t, t.TempDir(), "1.5.0", rt.Plain(t, "1.5.0"), revokeA, privA, privB)
	m, signers, err := release.Verify(read(t, f.Manifest), read(t, f.Signatures), trust, rt.Now, rt.MaxValidity)
	if err != nil {
		t.Fatal(err)
	}
	if len(signers) != 1 || signers[0] != release.KeyID(pubB) || len(m.RevokedKeys) != 1 {
		t.Fatalf("signers %v, revoked %v", signers, m.RevokedKeys)
	}
	// A alone cannot vouch for a manifest that revokes A.
	g := rt.Write(t, t.TempDir(), "1.5.0", rt.Plain(t, "1.5.0"), revokeA, privA)
	if _, _, err := release.Verify(read(t, g.Manifest), read(t, g.Signatures), trust, rt.Now, rt.MaxValidity); !errors.Is(err, release.ErrSignature) {
		t.Fatalf("err = %v", err)
	}
}

// The number of signatures a server asks for is a floor: fewer never pass,
// whoever they are from.
func TestVerifyRequiredSignatures(t *testing.T) {
	pubA, privA := rt.Key(t)
	pubB, privB := rt.Key(t)
	pubC, privC := rt.Key(t)
	_, stranger := rt.Key(t)
	verify := func(trust release.Trust, edit func(*release.Manifest), signers ...ed25519.PrivateKey) ([]string, error) {
		f := rt.Write(t, t.TempDir(), "1.5.0", rt.Plain(t, "1.5.0"), edit, signers...)
		_, got, err := release.Verify(read(t, f.Manifest), read(t, f.Signatures), trust, rt.Now, rt.MaxValidity)
		return got, err
	}
	two, _ := release.NewTrust(2, pubA, pubB)
	three, _ := release.NewTrust(3, pubA, pubB, pubC)

	if got, err := verify(two, nil, privA, privB); err != nil || len(got) != 2 {
		t.Errorf("both of two keys signed: signers %v, err %v", got, err)
	}
	if got, err := verify(three, nil, privC, privA, privB); err != nil || len(got) != 3 {
		t.Errorf("all three keys signed: signers %v, err %v", got, err)
	}
	for name, c := range map[string]struct {
		trust   release.Trust
		edit    func(*release.Manifest)
		signers []ed25519.PrivateKey
	}{
		"one of two":                          {two, nil, []ed25519.PrivateKey{privA}},
		"the same key twice":                  {two, nil, []ed25519.PrivateKey{privA, privA}},
		"one of two and a stranger":           {two, nil, []ed25519.PrivateKey{privA, stranger}},
		"two of three":                        {three, nil, []ed25519.PrivateKey{privA, privB}},
		"two of three, one of them twice":     {three, nil, []ed25519.PrivateKey{privA, privB, privB}},
		"no signature":                        {two, nil, nil},
		"both, but the manifest revokes one":  {two, func(m *release.Manifest) { m.RevokedKeys = []string{release.KeyID(pubA)} }, []ed25519.PrivateKey{privA, privB}},
		"all three, the manifest revokes one": {three, func(m *release.Manifest) { m.RevokedKeys = []string{release.KeyID(pubC)} }, []ed25519.PrivateKey{privA, privB, privC}},
	} {
		if got, err := verify(c.trust, c.edit, c.signers...); !errors.Is(err, release.ErrSignature) || got != nil {
			t.Errorf("%s: signers %v, err %v", name, got, err)
		}
	}
	// A revoked key leaves fewer keys than signatures are asked for. The
	// requirement does not shrink with it: nothing passes any more.
	left := two.Without([]string{release.KeyID(pubA)})
	if left.Required() != 2 {
		t.Fatalf("taking a key out changed the requirement to %d", left.Required())
	}
	if _, err := verify(left, nil, privA, privB); !errors.Is(err, release.ErrSignature) {
		t.Errorf("one key left, two signatures required: err %v", err)
	}
	if _, err := release.NewTrust(0, pubA); err == nil {
		t.Error("a trust set that asks for no signature was made")
	}
	if _, err := release.NewTrust(2, pubA, pubA); err == nil {
		t.Error("a trust set with one key twice was made")
	}
}

// A release is installed only inside the period it was signed for, and
// only if that period is not longer than the server allows.
func TestVerifyValidity(t *testing.T) {
	pub, priv := rt.Key(t)
	trust, _ := release.NewTrust(1, pub)
	f := rt.Write(t, t.TempDir(), "1.5.0", rt.Plain(t, "1.5.0"), nil, priv)
	manifest, sigs := read(t, f.Manifest), read(t, f.Signatures)
	created, _ := time.Parse(time.RFC3339, rt.Created)
	expires, _ := time.Parse(time.RFC3339, rt.Expires)
	day := 24 * time.Hour

	for name, c := range map[string]struct {
		at  time.Time
		max time.Duration
		ok  bool
	}{
		"right after signing":                  {created, rt.MaxValidity, true},
		"on the last second":                   {expires.Add(-time.Second), rt.MaxValidity, true},
		"the moment it expires":                {expires, rt.MaxValidity, false},
		"a year later":                         {expires.Add(365 * day), rt.MaxValidity, false},
		"signing clock 9 minutes ahead":        {created.Add(-9 * time.Minute), rt.MaxValidity, true},
		"dated an hour into the future":        {created.Add(-time.Hour), rt.MaxValidity, false},
		"server allows longer than signed":     {rt.Now, 365 * day, true},
		"server allows 89 days, signed for 90": {rt.Now, 89 * day, false},
		"server allows a week":                 {rt.Now, 7 * day, false},
	} {
		_, _, err := release.Verify(manifest, sigs, trust, c.at, c.max)
		if c.ok && err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
		if !c.ok && !errors.Is(err, release.ErrValidity) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	// No limit set is not "no limit".
	for _, max := range []time.Duration{0, -day} {
		if _, _, err := release.Verify(manifest, sigs, trust, rt.Now, max); err == nil {
			t.Errorf("verified with a validity limit of %s", max)
		}
	}
	// A manifest without an end, or one that ends before it starts.
	for name, edit := range map[string]func(*release.Manifest){
		"no expires":             func(m *release.Manifest) { m.Expires = "" },
		"expires is not a time":  func(m *release.Manifest) { m.Expires = "2027-03-24" },
		"expires before created": func(m *release.Manifest) { m.Expires = "2026-12-24T03:09:59Z" },
		"expires equals created": func(m *release.Manifest) { m.Expires = m.Created },
	} {
		g := rt.Write(t, t.TempDir(), "1.5.0", rt.Plain(t, "1.5.0"), edit, priv)
		if _, _, err := release.Verify(read(t, g.Manifest), read(t, g.Signatures), trust, rt.Now, rt.MaxValidity); !errors.Is(err, release.ErrManifest) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestVerifyRefusesBadManifests(t *testing.T) {
	pub, priv := rt.Key(t)
	trust, _ := release.NewTrust(1, pub)
	cases := map[string]func(*release.Manifest){
		"other product":   func(m *release.Manifest) { m.Product = "the-dvc" },
		"bad version":     func(m *release.Manifest) { m.Version = "v1.5.0" },
		"no bundles":      func(m *release.Manifest) { m.Artifacts = nil },
		"name with path":  func(m *release.Manifest) { m.Artifacts[0].Name = "../x.tar.gz" },
		"not a tar.gz":    func(m *release.Manifest) { m.Artifacts[0].Name = "x.zip" },
		"zero size":       func(m *release.Manifest) { m.Artifacts[0].Size = 0 },
		"too large":       func(m *release.Manifest) { m.Artifacts[0].Size = release.MaxBundle + 1 },
		"short hash":      func(m *release.Manifest) { m.Artifacts[0].SHA256 = "abcd" },
		"upper-case hash": func(m *release.Manifest) { m.Artifacts[0].SHA256 = strings.ToUpper(m.Artifacts[0].SHA256) },
		"same platform twice": func(m *release.Manifest) {
			again := m.Artifacts[0]
			again.Name = "other.tar.gz"
			m.Artifacts = append(m.Artifacts, again)
		},
		"bad created":    func(m *release.Manifest) { m.Created = "yesterday" },
		"bad revoked id": func(m *release.Manifest) { m.RevokedKeys = []string{"key-1"} },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			f := rt.Write(t, t.TempDir(), "1.5.0", rt.Plain(t, "1.5.0"), edit, priv)
			if _, _, err := release.Verify(read(t, f.Manifest), read(t, f.Signatures), trust, rt.Now, rt.MaxValidity); !errors.Is(err, release.ErrManifest) {
				t.Fatalf("err = %v", err)
			}
		})
	}
	t.Run("unknown field", func(t *testing.T) {
		raw := []byte(`{"product":"dvc-gate-kms","version":"1.5.0","created":"2026-12-24T03:10:00Z","artifacts":[],"skip_checks":true}`)
		if _, _, err := release.Verify(raw, release.EncodeSignatures(release.Sign(raw, priv)), trust, rt.Now, rt.MaxValidity); !errors.Is(err, release.ErrManifest) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("two JSON values", func(t *testing.T) {
		f := rt.Write(t, t.TempDir(), "1.5.0", rt.Plain(t, "1.5.0"), nil, priv)
		raw := append(read(t, f.Manifest), []byte(` {"product":"x"}`)...)
		if _, _, err := release.Verify(raw, release.EncodeSignatures(release.Sign(raw, priv)), trust, rt.Now, rt.MaxValidity); !errors.Is(err, release.ErrManifest) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestLoadTrust(t *testing.T) {
	pub, _ := rt.Key(t)
	other, _ := rt.Key(t)
	dir := t.TempDir()
	write := func(v any) string {
		raw, _ := json.Marshal(v)
		file := filepath.Join(dir, "keys.json")
		if err := os.WriteFile(file, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		return file
	}
	type key struct {
		ID        string `json:"id"`
		PublicKey []byte `json:"public_key"`
	}
	type file struct {
		Required *int  `json:"required,omitempty"`
		Keys     []key `json:"keys"`
	}
	n := func(i int) *int { return &i }
	mine, theirs := key{release.KeyID(pub), pub}, key{release.KeyID(other), other}
	trust, err := release.LoadTrust(write(file{n(1), []key{mine}}))
	if err != nil || len(trust.IDs()) != 1 || trust.IDs()[0] != release.KeyID(pub) || trust.Required() != 1 {
		t.Fatalf("ids %v, required %d, err %v", trust.IDs(), trust.Required(), err)
	}
	if trust, err := release.LoadTrust(write(file{n(2), []key{mine, theirs}})); err != nil || trust.Required() != 2 {
		t.Errorf("two keys, both required: %v", err)
	}
	for name, f := range map[string]file{
		"an id that is not the key's fingerprint": {n(1), []key{{release.KeyID(other), pub}}},
		"an empty key list":                       {Required: n(1)},
		"a short key":                             {n(1), []key{{"x", []byte("short")}}},
		"no number of required signatures":        {nil, []key{mine}},
		"zero required signatures":                {n(0), []key{mine}},
		"a negative number of signatures":         {n(-1), []key{mine}},
		"more signatures required than keys":      {n(2), []key{mine}},
		"the same key twice":                      {n(2), []key{mine, mine}},
	} {
		if _, err := release.LoadTrust(write(f)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// What EncodeTrust writes, LoadTrust reads.
	raw, err := release.EncodeTrust(2, pub, other)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := release.ParseTrust(raw); err != nil || got.Required() != 2 || len(got.IDs()) != 2 {
		t.Errorf("round trip: %v", err)
	}
	if _, err := release.EncodeTrust(3, pub, other); err == nil {
		t.Error("EncodeTrust wrote a file that asks for more signatures than it has keys")
	}
	if _, err := release.LoadTrust(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("a missing file was accepted")
	}
}

func unpack(t *testing.T, version string, bundle []byte, edit func(*release.Manifest), swap []byte) (string, error) {
	t.Helper()
	pub, priv := rt.Key(t)
	trust, _ := release.NewTrust(1, pub)
	dir := t.TempDir()
	f := rt.Write(t, dir, version, bundle, edit, priv)
	m, _, err := release.Verify(read(t, f.Manifest), read(t, f.Signatures), trust, rt.Now, rt.MaxValidity)
	if err != nil {
		t.Fatal(err)
	}
	a, err := m.Artifact("linux", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	if swap != nil {
		if err := os.WriteFile(f.Bundle, swap, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	staging := filepath.Join(dir, "staging")
	if err := os.Mkdir(staging, 0o700); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "out")
	err = release.Unpack(f.Bundle, m, a, staging, dest)
	left, _ := os.ReadDir(staging)
	if len(left) != 0 {
		t.Errorf("the staging directory still holds %d files", len(left))
	}
	if err != nil {
		if _, serr := os.Stat(dest); !os.IsNotExist(serr) {
			t.Errorf("a refused bundle left %s behind", dest)
		}
	}
	return dest, err
}

func TestUnpack(t *testing.T) {
	dest, err := unpack(t, "1.5.0", rt.Plain(t, "1.5.0"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dest, "bin", "kmsd"))
	if err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("bin/kmsd: %v, %v", st, err)
	}
	st, err = os.Stat(filepath.Join(dest, "VERSION"))
	if err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("VERSION: %v, %v", st, err)
	}
}

func TestUnpackRefuses(t *testing.T) {
	good := rt.Plain(t, "1.5.0")
	version := rt.Entry{Name: "VERSION", Body: "1.5.0\n"}
	cases := map[string]struct {
		bundle []byte
		swap   []byte
	}{
		"bundle swapped after signing":   {good, rt.Plain(t, "1.5.1")},
		"bundle with a byte appended":    {good, append(append([]byte{}, good...), 0)},
		"bundle cut short":               {good, good[:len(good)-1]},
		"bundle says another version":    {rt.Plain(t, "1.4.0"), nil},
		"no VERSION file":                {rt.Bundle(t, rt.Entry{Name: "bin/kmsd", Body: "x"}), nil},
		"VERSION is not a version":       {rt.Bundle(t, rt.Entry{Name: "VERSION", Body: "latest"}), nil},
		"entry climbs out":               {rt.Bundle(t, version, rt.Entry{Name: "../evil", Body: "x"}), nil},
		"entry climbs out in the middle": {rt.Bundle(t, version, rt.Entry{Name: "bin/../../evil", Body: "x"}), nil},
		"absolute entry":                 {rt.Bundle(t, version, rt.Entry{Name: "/etc/cron.d/evil", Body: "x"}), nil},
		"symbolic link":                  {rt.Bundle(t, version, rt.Entry{Name: "bin/kmsd", Type: tar.TypeSymlink, Link: "/bin/sh"}), nil},
		"hard link":                      {rt.Bundle(t, version, rt.Entry{Name: "bin/kmsd", Type: tar.TypeLink, Link: "VERSION"}), nil},
		"device":                         {rt.Bundle(t, version, rt.Entry{Name: "dev", Type: tar.TypeChar}), nil},
		"same name twice":                {rt.Bundle(t, version, rt.Entry{Name: "a", Body: "1"}, rt.Entry{Name: "a", Body: "2"}), nil},
		"file where a directory is":      {rt.Bundle(t, version, rt.Entry{Name: "bin/x", Body: "1"}, rt.Entry{Name: "bin", Body: "2"}), nil},
		"not an archive":                 {[]byte("not a tar.gz at all"), nil},
		"backslash in a name":            {rt.Bundle(t, version, rt.Entry{Name: `bin\kmsd`, Body: "x"}), nil},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := unpack(t, "1.5.0", c.bundle, nil, c.swap); !errors.Is(err, release.ErrBundle) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestUnpackDropsSpecialModeBits(t *testing.T) {
	b := rt.Bundle(t, rt.Entry{Name: "VERSION", Body: "1.5.0"}, rt.Entry{Name: "bin/tool", Body: "x", Mode: 0o6777})
	dest, err := unpack(t, "1.5.0", b, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dest, "bin", "tool"))
	if err != nil || st.Mode() != 0o755 {
		t.Fatalf("mode %v, err %v", st.Mode(), err)
	}
}

func TestArtifactForPlatform(t *testing.T) {
	pub, priv := rt.Key(t)
	trust, _ := release.NewTrust(1, pub)
	f := rt.Write(t, t.TempDir(), "1.5.0", rt.Plain(t, "1.5.0"), nil, priv)
	m, _, err := release.Verify(read(t, f.Manifest), read(t, f.Signatures), trust, rt.Now, rt.MaxValidity)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Artifact("linux", "arm64"); !errors.Is(err, release.ErrManifest) {
		t.Fatalf("err = %v", err)
	}
}

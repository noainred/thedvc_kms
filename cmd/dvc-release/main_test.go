package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/release"
	rt "github.com/noainred/thedvc_kms/internal/release/releasetest"
	"github.com/noainred/thedvc_kms/internal/signing"
)

const password = "correct horse battery"

// desk is the working directory of a person who signs releases: a policy
// file, and a terminal that answers password prompts from a list.
type desk struct {
	t       *testing.T
	dir     string
	answers []string
	prompts []string
	now     time.Time
}

func newDesk(t *testing.T, policy string) *desk {
	t.Helper()
	d := &desk{t: t, dir: t.TempDir(), now: time.Date(2026, 12, 24, 3, 10, 0, 0, time.UTC)}
	d.write("dvc-release.json", policy, 0o644)
	return d
}

const passwordPolicy = `{"method":"password","required":1,"validity_days":90}`

func (d *desk) path(name string) string { return filepath.Join(d.dir, name) }

func (d *desk) write(name, content string, mode os.FileMode) {
	d.t.Helper()
	if err := os.WriteFile(d.path(name), []byte(content), mode); err != nil {
		d.t.Fatal(err)
	}
}

func (d *desk) bundle(name, version string) string {
	d.t.Helper()
	if err := os.WriteFile(d.path(name), rt.Plain(d.t, version), 0o644); err != nil {
		d.t.Fatal(err)
	}
	return d.path(name)
}

// run runs one command with the given answers to its password prompts.
func (d *desk) run(answers []string, args ...string) (string, error) {
	d.t.Helper()
	var out bytes.Buffer
	d.answers, d.prompts = answers, nil
	e := env{out: &out, now: func() time.Time { return d.now }, ask: func(prompt string) ([]byte, error) {
		d.prompts = append(d.prompts, prompt)
		if len(d.answers) == 0 {
			return nil, errors.New("no more answers")
		}
		a := d.answers[0]
		d.answers = d.answers[1:]
		return []byte(a), nil
	}}
	err := run(args, e)
	if strings.Contains(out.String(), password) {
		d.t.Fatalf("the password is in the output: %q", out.String())
	}
	if err != nil && strings.Contains(err.Error(), password) {
		d.t.Fatalf("the password is in the error: %v", err)
	}
	return out.String(), err
}

func (d *desk) keygen() {
	d.t.Helper()
	if out, err := d.run([]string{password, password}, "keygen", "-out", d.path("release-key.json")); err != nil {
		d.t.Fatalf("keygen: %q, %v", out, err)
	}
}

func (d *desk) signArgs(version, bundle string, more ...string) []string {
	return append([]string{"sign", "-version", version, "-bundle", bundle,
		"-config", d.path("dvc-release.json"), "-key", d.path("release-key.json"), "-out", d.dir}, more...)
}

func (d *desk) noRelease() {
	d.t.Helper()
	for _, f := range []string{"manifest.json", "manifest.json.sig"} {
		if _, err := os.Stat(d.path(f)); err == nil {
			d.t.Fatalf("%s was written", f)
		}
	}
}

func TestKeygenTrustSignVerify(t *testing.T) {
	d := newDesk(t, passwordPolicy)
	out, err := d.run([]string{password, password}, "keygen", "-out", d.path("release-key.json"))
	if err != nil || !strings.Contains(out, "지문         SHA256:") {
		t.Fatalf("keygen: %q, %v", out, err)
	}
	if fi, err := os.Stat(d.path("release-key.json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v, %v", fi, err)
	}

	out, err = d.run(nil, "trust", "-required", "1", "-out", d.path("release-keys.json"), d.path("release-key.json.pub"))
	if err != nil || !strings.Contains(out, "필요한 서명  1개 (키 1개)") {
		t.Fatalf("trust: %q, %v", out, err)
	}

	bundle := d.bundle("dvc-gate-kms-1.5.0.tar.gz", "1.5.0")
	out, err = d.run([]string{password}, d.signArgs("1.5.0", bundle)...)
	if err != nil {
		t.Fatalf("sign: %q, %v", out, err)
	}
	for _, want := range []string{
		"서명 방식   비밀번호 키 · 1개 중 1개 필요",
		"유효 기간   90일 · 2027-03-24까지",
		"서명 1 / 1 · manifest.json 과 manifest.json.sig 를 만들었습니다.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("sign output lacks %q:\n%s", want, out)
		}
	}
	if len(d.prompts) != 1 || d.prompts[0] != "서명 키 비밀번호: " {
		t.Errorf("prompts: %q", d.prompts)
	}

	out, err = d.run(nil, "verify", "-config", d.path("dvc-release.json"), "-trust", d.path("release-keys.json"),
		"-manifest", d.path("manifest.json"), "-bundle", bundle)
	if err != nil || !strings.Contains(out, "릴리스 1.5.0 · 서명 1 / 1 확인 · 2027-03-24까지 유효") || !strings.Contains(out, "묶음") {
		t.Fatalf("verify: %q, %v", out, err)
	}

	// A server, with nothing but the three files and its trusted keys.
	trust, err := release.LoadTrust(d.path("release-keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	manifest, _ := os.ReadFile(d.path("manifest.json"))
	sigs, _ := os.ReadFile(d.path("manifest.json.sig"))
	m, signers, err := release.Verify(manifest, sigs, trust, d.now.Add(time.Hour), 90*24*time.Hour)
	if err != nil || len(signers) != 1 || m.Version != "1.5.0" {
		t.Fatalf("server: %v, signers %v", err, signers)
	}

	// After the validity period the same files are refused, by this tool
	// and by a server.
	d.now = d.now.Add(90 * 24 * time.Hour)
	if out, err := d.run(nil, "verify", "-config", d.path("dvc-release.json"), "-trust", d.path("release-keys.json"),
		"-manifest", d.path("manifest.json")); !errors.Is(err, release.ErrValidity) {
		t.Fatalf("verify after 90 days: %q, %v", out, err)
	}
}

func TestSignRefuses(t *testing.T) {
	d := newDesk(t, passwordPolicy)
	d.keygen()
	good := d.bundle("dvc-gate-kms-1.5.0.tar.gz", "1.5.0")
	keyID := func() string {
		raw, _ := os.ReadFile(d.path("release-key.json"))
		info, err := signing.KeyInfo(raw)
		if err != nil {
			t.Fatal(err)
		}
		return info.ID
	}()

	cases := map[string]struct {
		answers []string
		args    []string
	}{
		"a wrong password":                     {[]string{"correct horse battery?"}, d.signArgs("1.5.0", good)},
		"no password":                          {[]string{""}, d.signArgs("1.5.0", good)},
		"a bundle of another version":          {[]string{password}, d.signArgs("1.5.1", good)},
		"a version that is not one":            {[]string{password}, d.signArgs("v1.5.0", good)},
		"a missing bundle":                     {[]string{password}, d.signArgs("1.5.0", d.path("missing.tar.gz"))},
		"a bundle name servers refuse":         {[]string{password}, d.signArgs("1.5.0", d.bundle("Release.tgz", "1.5.0"))},
		"revoking the signing key":             {[]string{password}, d.signArgs("1.5.0", good, "-revoke", keyID)},
		"revoking something that is no key id": {[]string{password}, d.signArgs("1.5.0", good, "-revoke", "park.sec")},
		"no version":                           {[]string{password}, []string{"sign", "-bundle", good, "-config", d.path("dvc-release.json"), "-key", d.path("release-key.json"), "-out", d.dir}},
		"a missing key file":                   {[]string{password}, append(d.signArgs("1.5.0", good), "-key", d.path("nokey.json"))},
		"a missing policy":                     {[]string{password}, append(d.signArgs("1.5.0", good), "-config", d.path("nopolicy.json"))},
		"an extra argument":                    {[]string{password}, append(d.signArgs("1.5.0", good), "extra")},
	}
	for name, c := range cases {
		if out, err := d.run(c.answers, c.args...); err == nil {
			t.Errorf("%s: signed: %q", name, out)
		}
		d.noRelease()
		// Only a refusal about the password itself comes after the prompt.
		if !strings.Contains(name, "password") && len(d.prompts) != 0 {
			t.Errorf("%s: the password was asked for before this was refused", name)
		}
	}

	// A bundle that is not an archive, and one with a link in it.
	d.write("dvc-gate-kms-1.6.0.tar.gz", "not an archive", 0o644)
	if _, err := d.run([]string{password}, d.signArgs("1.6.0", d.path("dvc-gate-kms-1.6.0.tar.gz"))...); !errors.Is(err, release.ErrBundle) {
		t.Errorf("not an archive: err = %v", err)
	}
	d.noRelease()
	// The password is not even asked for when the bundle is refused.
	if len(d.prompts) != 0 {
		t.Errorf("asked for the password before checking the bundle: %q", d.prompts)
	}

	// A key file other accounts can read.
	if err := os.Chmod(d.path("release-key.json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := d.run([]string{password}, d.signArgs("1.5.0", good)...); err == nil {
		t.Error("signed with a key file others can read")
	}
	d.noRelease()
	os.Chmod(d.path("release-key.json"), 0o600)

	// Nothing is written over an earlier release.
	if out, err := d.run([]string{password}, d.signArgs("1.5.0", good)...); err != nil {
		t.Fatalf("sign: %q, %v", out, err)
	}
	before, _ := os.ReadFile(d.path("manifest.json"))
	if _, err := d.run([]string{password}, d.signArgs("1.5.0", good)...); err == nil {
		t.Error("signed over an existing manifest")
	}
	if after, _ := os.ReadFile(d.path("manifest.json")); !bytes.Equal(before, after) {
		t.Error("the existing manifest was changed")
	}
}

func TestTokenMethodIsNotBuilt(t *testing.T) {
	d := newDesk(t, `{"method":"token","required":2,"validity_days":90}`)
	d.keygen()
	bundle := d.bundle("dvc-gate-kms-1.5.0.tar.gz", "1.5.0")
	out, err := d.run([]string{password}, d.signArgs("1.5.0", bundle)...)
	if !errors.Is(err, signing.ErrNotBuilt) {
		t.Fatalf("token method: %q, %v", out, err)
	}
	if !strings.Contains(out, "보안 토큰 · 2개 중 2개 필요") {
		t.Errorf("output: %q", out)
	}
	d.noRelease()
	if len(d.prompts) != 0 {
		t.Errorf("a password was asked for under the token method: %q", d.prompts)
	}
}

func TestPolicyIsChecked(t *testing.T) {
	for name, policy := range map[string]string{
		"password with two signatures": `{"method":"password","required":2,"validity_days":90}`,
		"validity of two years":        `{"method":"password","required":1,"validity_days":730}`,
		"no validity":                  `{"method":"password","required":1}`,
		"unknown field":                `{"method":"password","required":1,"validity_days":90,"key":"x"}`,
	} {
		d := newDesk(t, policy)
		d.keygen()
		bundle := d.bundle("dvc-gate-kms-1.5.0.tar.gz", "1.5.0")
		if out, err := d.run([]string{password}, d.signArgs("1.5.0", bundle)...); !errors.Is(err, signing.ErrPolicy) {
			t.Errorf("%s: %q, %v", name, out, err)
		}
		d.noRelease()
	}
}

func TestKeygenRefuses(t *testing.T) {
	d := newDesk(t, passwordPolicy)
	key := d.path("release-key.json")
	for name, answers := range map[string][]string{
		"a short password":        {"short", "short"},
		"two different passwords": {password, password + "x"},
		"no confirmation":         {password},
	} {
		if out, err := d.run(answers, "keygen", "-out", key); err == nil {
			t.Errorf("%s: a key was made: %q", name, out)
		}
		for _, f := range []string{key, key + ".pub"} {
			if _, err := os.Stat(f); err == nil {
				t.Fatalf("%s: %s was written", name, f)
			}
		}
	}
	d.keygen()
	before, _ := os.ReadFile(key)
	if _, err := d.run([]string{password, password}, "keygen", "-out", key); err == nil {
		t.Error("a key was made over an existing key")
	}
	if after, _ := os.ReadFile(key); !bytes.Equal(before, after) {
		t.Error("the existing key was changed")
	}
}

func TestTrustRefuses(t *testing.T) {
	d := newDesk(t, passwordPolicy)
	d.keygen()
	pub, out := d.path("release-key.json.pub"), d.path("release-keys.json")
	for name, args := range map[string][]string{
		"no number of signatures":       {"trust", "-out", out, pub},
		"more signatures than keys":     {"trust", "-required", "2", "-out", out, pub},
		"the same key twice":            {"trust", "-required", "2", "-out", out, pub, pub},
		"no key":                        {"trust", "-required", "1", "-out", out},
		"no output file":                {"trust", "-required", "1", pub},
		"the private key file as a key": {"trust", "-required", "1", "-out", out, d.path("release-key.json")},
	} {
		if o, err := d.run(nil, args...); err == nil {
			t.Errorf("%s: %q", name, o)
		}
		if _, err := os.Stat(out); err == nil {
			t.Fatalf("%s: the file was written", name)
		}
	}
}

func TestVerifyRefusesAChangedRelease(t *testing.T) {
	d := newDesk(t, passwordPolicy)
	d.keygen()
	if _, err := d.run(nil, "trust", "-required", "1", "-out", d.path("release-keys.json"), d.path("release-key.json.pub")); err != nil {
		t.Fatal(err)
	}
	bundle := d.bundle("dvc-gate-kms-1.5.0.tar.gz", "1.5.0")
	if out, err := d.run([]string{password}, d.signArgs("1.5.0", bundle)...); err != nil {
		t.Fatalf("sign: %q, %v", out, err)
	}
	verify := func(more ...string) error {
		_, err := d.run(nil, append([]string{"verify", "-config", d.path("dvc-release.json"), "-trust", d.path("release-keys.json"),
			"-manifest", d.path("manifest.json")}, more...)...)
		return err
	}
	if err := verify("-bundle", bundle); err != nil {
		t.Fatal(err)
	}
	// Another build under the same name.
	d.bundle("dvc-gate-kms-1.5.0.tar.gz", "1.5.1")
	if err := verify("-bundle", bundle); !errors.Is(err, release.ErrBundle) {
		t.Errorf("swapped bundle: err = %v", err)
	}
	raw, _ := os.ReadFile(d.path("manifest.json"))
	d.write("manifest.json", strings.Replace(string(raw), `"1.5.0"`, `"1.5.9"`, 1), 0o644)
	if err := verify(); !errors.Is(err, release.ErrSignature) {
		t.Errorf("changed manifest: err = %v", err)
	}
}

func TestExamplePolicyLoads(t *testing.T) {
	p, err := loadPolicy(filepath.Join("..", "..", "configs", "dvc-release.example.json"))
	if err != nil || p.Method != signing.MethodPassword || p.Required != 1 || p.ValidityDays != 90 {
		t.Fatalf("%+v, %v", p, err)
	}
}

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/release"
	"github.com/noainred/thedvc_kms/internal/signing"
)

const modulePath = "github.com/noainred/thedvc_kms"

// findSource finds the checkout to build from: the directory given, or the
// first one at or above the working directory whose go.mod is this module.
func findSource(given string) (string, error) {
	isSource := func(dir string) bool {
		raw, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err != nil {
			return false
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if f := strings.Fields(line); len(f) == 2 && f[0] == "module" {
				return f[1] == modulePath
			}
		}
		return false
	}
	if given != "" {
		dir, err := filepath.Abs(given)
		if err != nil {
			return "", err
		}
		if !isSource(dir) {
			return "", fmt.Errorf("-src %s 은(는) 이 제품의 소스 디렉터리가 아닙니다 (go.mod 의 module 이 %s 이어야 합니다)", dir, modulePath)
		}
		return dir, nil
	}
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if isSource(dir) {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("소스 디렉터리를 찾지 못했습니다. 저장소 안에서 실행하거나 -src 로 알려 주세요")
		}
		dir = parent
	}
}

// goBuild builds one of the module's commands. version, if not empty, is
// what the program reports as its version.
func goBuild(src, pkg, version, out string) error {
	args := []string{"build", "-trimpath"}
	if version != "" {
		args = append(args, "-ldflags", "-X main.version="+version)
	}
	args = append(args, "-o", out, pkg)
	cmd := exec.Command("go", args...)
	cmd.Dir = src
	if b, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("go build %s: %w\n%s", pkg, err, bytes.TrimSpace(b))
	}
	return nil
}

// buildNode builds the key node program so that it reports "reports" as
// its version, and returns its path.
func (e *env) buildNode(label, reports string) (string, error) {
	dir := e.p("build", label)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	out := filepath.Join(dir, "kmsd")
	return out, goBuild(e.Meta.Source, "./cmd/kmsd", reports, out)
}

// makeBundle writes a release bundle: the VERSION file and bin/kmsd.
func makeBundle(version, kmsd, out string) error {
	prog, err := os.ReadFile(kmsd)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	now := time.Now()
	files := []struct {
		name string
		body []byte
		mode int64
		dir  bool
	}{
		{name: release.VersionFile, body: []byte(version + "\n"), mode: 0o644},
		{name: "bin/", mode: 0o755, dir: true},
		{name: "bin/kmsd", body: prog, mode: 0o755},
	}
	for _, f := range files {
		hdr := &tar.Header{Name: f.name, Mode: f.mode, ModTime: now, Typeflag: tar.TypeReg, Size: int64(len(f.body))}
		if f.dir {
			hdr.Typeflag, hdr.Size = tar.TypeDir, 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(f.body); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	return os.WriteFile(out, buf.Bytes(), 0o644)
}

// releaseFiles are the three files of a signed release.
type releaseFiles struct{ Manifest, Signatures, Bundle string }

func (e *env) releaseDir(label string) string { return e.p("releases", label) }

func bundleName(version string) string {
	return fmt.Sprintf("dvc-gate-kms-%s-%s-%s.tar.gz", version, runtime.GOOS, runtime.GOARCH)
}

// randomText returns n characters from the system's random source.
func randomText(n int) (string, error) {
	raw := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)[:n], nil
}

// makeSigningKey makes the release signing key of the mock environment,
// the signing policy next to it, and the password file.
//
// The real tool (dvc-release keygen) asks for the password at a terminal
// and takes it from nowhere else. Here the password is made up and kept in
// a file, so that the mock environment can sign without a person.
func (e *env) makeSigningKey() (release.TrustedKey, error) {
	var none release.TrustedKey
	pw, err := randomText(24)
	if err != nil {
		return none, err
	}
	file, pub, err := signing.NewKey([]byte(pw))
	if err != nil {
		return none, err
	}
	entry := release.TrustedKey{ID: release.KeyID(pub), PublicKey: pub}
	pubJSON, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return none, err
	}
	policy, err := json.MarshalIndent(signing.Policy{Method: signing.MethodPassword, Required: 1, ValidityDays: 90}, "", "  ")
	if err != nil {
		return none, err
	}
	for _, f := range []struct {
		path string
		data []byte
		mode os.FileMode
	}{
		{e.passwordFile(), []byte(pw + "\n"), 0o600},
		{e.signingKey(), file, 0o600},
		{e.signingKey() + ".pub", append(pubJSON, '\n'), 0o644},
		{e.policyFile(), append(policy, '\n'), 0o644},
	} {
		if err := writeNewFile(f.path, f.data, f.mode); err != nil {
			return none, err
		}
	}
	return entry, nil
}

// signRelease makes and signs the manifest of a bundle, with the same
// steps and the same code as "dvc-release sign": describe the bundle,
// write the manifest, check that a server would accept it, open the key,
// sign. password is the password of the mock signing key unless a test
// of the refusal gives another one.
func (e *env) signRelease(version, bundle, dir string, password []byte) (releaseFiles, error) {
	out := releaseFiles{
		Manifest:   filepath.Join(dir, "manifest.json"),
		Signatures: filepath.Join(dir, "manifest.json.sig"),
		Bundle:     bundle,
	}
	rawPolicy, err := os.ReadFile(e.policyFile())
	if err != nil {
		return out, err
	}
	policy, err := signing.ParsePolicy(rawPolicy)
	if err != nil {
		return out, err
	}
	keyFile, err := os.ReadFile(e.signingKey())
	if err != nil {
		return out, err
	}
	artifact, err := signing.Describe(bundle, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return out, err
	}
	now := time.Now()
	manifest, err := signing.NewManifest(version, now, policy.Validity(), []release.Artifact{artifact}, nil)
	if err != nil {
		return out, err
	}
	if err := signing.CheckManifest(manifest, policy.Validity(), now); err != nil {
		return out, err
	}
	priv, err := signing.OpenKey(keyFile, password)
	if err != nil {
		return out, err
	}
	sigs, _, err := signing.Sign(manifest, priv, policy.Validity(), now)
	for i := range priv {
		priv[i] = 0
	}
	if err != nil {
		return out, err
	}
	if err := writeNewFile(out.Manifest, manifest, 0o644); err != nil {
		return out, err
	}
	return out, writeNewFile(out.Signatures, sigs, 0o644)
}

func (e *env) signingPassword() ([]byte, error) {
	raw, err := os.ReadFile(e.passwordFile())
	if err != nil {
		return nil, err
	}
	return bytes.TrimSpace(raw), nil
}

// makeRelease builds a key node, bundles it and signs the bundle. reports
// is the version the program inside answers with; a release whose program
// answers with another version than the manifest names is what the
// installer has to catch after the switch.
func (e *env) makeRelease(version, reports string) (releaseFiles, error) {
	var none releaseFiles
	dir := e.releaseDir(version)
	if err := os.RemoveAll(dir); err != nil {
		return none, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return none, err
	}
	kmsd, err := e.buildNode(version, reports)
	if err != nil {
		return none, err
	}
	bundle := filepath.Join(dir, bundleName(version))
	if err := makeBundle(version, kmsd, bundle); err != nil {
		return none, err
	}
	pw, err := e.signingPassword()
	if err != nil {
		return none, err
	}
	return e.signRelease(version, bundle, dir, pw)
}

// writeUpgradeConfig writes the installer's configuration. The restart
// command is this tool itself: there is no service manager in the mock
// environment.
func (e *env) writeUpgradeConfig() error {
	cfg := map[string]any{
		"root":                   e.p("install"),
		"trusted_keys":           e.trustFile(),
		"audit_log":              e.upgradeAuditLog(),
		"restart":                []string{e.tool("dvc-mock"), "restart-kmsd", "-dir", e.Dir},
		"admin_socket":           e.adminSocket(),
		"health_timeout_seconds": 8,
		"keep":                   2,
		"max_validity_days":      90,
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return writeNewFile(e.upgradeConfig(), append(raw, '\n'), 0o600)
}

// runTool runs one of the product's own programs and returns what it
// printed.
func runTool(stdin string, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	text := strings.TrimRight(string(out), "\n")
	if err != nil {
		return text, fmt.Errorf("%s %s: %w", filepath.Base(name), strings.Join(args, " "), err)
	}
	return text, nil
}

func (e *env) upgrade(args ...string) (string, error) {
	return runTool("", e.tool("dvc-upgrade"), append([]string{args[0], "-config", e.upgradeConfig()}, args[1:]...)...)
}

func (e *env) install(f releaseFiles) (string, error) {
	return e.upgrade("install", "-manifest", f.Manifest, "-sig", f.Signatures, "-bundle", f.Bundle)
}

// Command dvc-release signs a release of the DVC Gate KMS. It runs on the
// machine of the person who makes the release, never on a server.
//
//	dvc-release keygen -out release-key.json
//	dvc-release trust  -required 1 -out release-keys.json release-key.json.pub
//	dvc-release sign   -version 1.5.0 -bundle dvc-gate-kms-1.5.0.tar.gz
//	dvc-release verify -trust release-keys.json
//
// The password of a signing key is read from the terminal and from nowhere
// else: there is no flag, no environment variable and no file for it.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/noainred/thedvc_kms/internal/release"
	"github.com/noainred/thedvc_kms/internal/signing"
)

const (
	defaultPolicy = "dvc-release.json"
	defaultKey    = "release-key.json"
	manifestName  = "manifest.json"
)

// env is what the commands need from outside, so that tests can stand in
// for the terminal and the clock.
type env struct {
	out io.Writer
	// ask shows a prompt and reads a password without echoing it.
	ask func(prompt string) ([]byte, error)
	now func() time.Time
}

func main() {
	e := env{out: os.Stdout, ask: askTerminal, now: time.Now}
	if err := run(os.Args[1:], e); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "dvc-release:", err)
		}
		os.Exit(1)
	}
}

// askTerminal reads a password from the terminal. Input that is piped in
// is refused: a password in a script or a shell history is a password on
// disk.
func askTerminal(prompt string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("비밀번호는 터미널에서 직접 입력해야 합니다 (파이프나 파일로 넘길 수 없습니다)")
	}
	fmt.Fprint(os.Stderr, prompt)
	pw, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	return pw, err
}

func usage(w io.Writer) {
	fmt.Fprint(w, `사용법: dvc-release <명령> [옵션]

  keygen  서명 키를 만들어 비밀번호로 암호화한 파일로 저장   -out FILE
  trust   서버에 둘 신뢰 공개키 파일을 만듦                 -required N -out FILE 공개키파일...
  sign    릴리스 목록을 만들고 서명                         -version X.Y.Z -bundle FILE
  verify  서명한 릴리스를 서버와 같은 방법으로 확인          -trust FILE [-bundle FILE]

  -config FILE  서명 정책 파일 (기본 `+defaultPolicy+`): 방식, 필요한 서명 수, 유효 기간
  -key FILE     서명 키 파일 (기본 `+defaultKey+`)
`)
}

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func run(args []string, e env) error {
	if len(args) == 0 {
		usage(os.Stderr)
		return errors.New("명령이 없습니다")
	}
	cmd := args[0]
	fs := flag.NewFlagSet("dvc-release "+cmd, flag.ContinueOnError)
	fs.Usage = func() { usage(os.Stderr) }
	var (
		config   = fs.String("config", defaultPolicy, "")
		keyPath  = fs.String("key", defaultKey, "")
		out      = fs.String("out", "", "")
		version  = fs.String("version", "", "")
		bundle   = fs.String("bundle", "", "")
		goos     = fs.String("os", "linux", "")
		goarch   = fs.String("arch", "amd64", "")
		required = fs.Int("required", 0, "")
		trust    = fs.String("trust", "", "")
		manifest = fs.String("manifest", manifestName, "")
		revoke   list
	)
	fs.Var(&revoke, "revoke", "")
	switch cmd {
	case "keygen", "trust", "sign", "verify":
	default:
		usage(os.Stderr)
		return fmt.Errorf("모르는 명령 %q", cmd)
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if cmd != "trust" && fs.NArg() != 0 {
		return fmt.Errorf("알 수 없는 인자 %q", fs.Arg(0))
	}
	switch cmd {
	case "keygen":
		if *out == "" {
			*out = defaultKey
		}
		return keygen(e, *out)
	case "trust":
		return writeTrust(e, *required, *out, fs.Args())
	case "sign":
		if *out == "" {
			*out = "."
		}
		return sign(e, *config, *keyPath, *version, *bundle, *goos, *goarch, revoke, *out)
	default:
		return verify(e, *config, *trust, *manifest, *bundle)
	}
}

func loadPolicy(file string) (*signing.Policy, error) {
	raw, err := release.ReadSmall(file)
	if err != nil {
		return nil, fmt.Errorf("서명 정책 파일: %w", err)
	}
	p, err := signing.ParsePolicy(raw)
	if err != nil {
		return nil, fmt.Errorf("서명 정책 파일 %s: %w", file, err)
	}
	return p, nil
}

func methodLine(p *signing.Policy) string {
	if p.Method == signing.MethodToken {
		return fmt.Sprintf("보안 토큰 · %d개 중 %d개 필요", p.Required, p.Required)
	}
	return fmt.Sprintf("비밀번호 키 · %d개 중 %d개 필요", p.Required, p.Required)
}

// writeNew writes a file that must not exist yet. Nothing this tool makes
// is written over something that is already there.
func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s 이(가) 이미 있습니다. 덮어쓰지 않습니다", path)
		}
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
	}
	return err
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func keygen(e env, out string) error {
	for _, p := range []string{out, out + ".pub"} {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("%s 이(가) 이미 있습니다. 덮어쓰지 않습니다", p)
		}
	}
	pw, err := e.ask(fmt.Sprintf("서명 키 비밀번호 (%d자 이상): ", signing.MinPassword))
	if err != nil {
		return err
	}
	defer wipe(pw)
	if err := signing.CheckPassword(pw); err != nil {
		return fmt.Errorf("비밀번호는 %d자 이상이어야 합니다", signing.MinPassword)
	}
	again, err := e.ask("한 번 더: ")
	if err != nil {
		return err
	}
	defer wipe(again)
	if !bytes.Equal(pw, again) {
		return errors.New("두 번 입력한 비밀번호가 서로 다릅니다. 키를 만들지 않았습니다")
	}
	file, pub, err := signing.NewKey(pw)
	if err != nil {
		return err
	}
	entry, err := json.MarshalIndent(release.TrustedKey{ID: release.KeyID(pub), PublicKey: pub}, "", "  ")
	if err != nil {
		return err
	}
	if err := writeNew(out, file, 0o600); err != nil {
		return err
	}
	if err := writeNew(out+".pub", append(entry, '\n'), 0o644); err != nil {
		os.Remove(out)
		return err
	}
	fmt.Fprintf(e.out, "서명 키를 만들었습니다.\n")
	fmt.Fprintf(e.out, "키 파일      %s  (비밀번호로 암호화됨)\n", out)
	fmt.Fprintf(e.out, "공개키 파일  %s\n", out+".pub")
	fmt.Fprintf(e.out, "지문         %s\n", release.KeyID(pub))
	fmt.Fprintf(e.out, "비밀번호를 잃으면 이 키로 다시 서명할 수 없습니다. 비밀번호를 키 파일과 같은 곳에 적어 두지 마세요.\n")
	return nil
}

func writeTrust(e env, required int, out string, pubFiles []string) error {
	if out == "" {
		return errors.New("trust 에는 -out 이 필요합니다")
	}
	if len(pubFiles) == 0 {
		return errors.New("공개키 파일을 하나 이상 적어야 합니다")
	}
	var set []release.TrustedKey
	for _, p := range pubFiles {
		raw, err := release.ReadSmall(p)
		if err != nil {
			return err
		}
		var k release.TrustedKey
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&k); err != nil {
			return fmt.Errorf("%s: 공개키 파일이 아닙니다: %w", p, err)
		}
		set = append(set, k)
	}
	// Through the same parser a server uses: ids are checked against their
	// keys, and required against the number of keys.
	raw, err := json.MarshalIndent(struct {
		Required int                  `json:"required"`
		Keys     []release.TrustedKey `json:"keys"`
	}{required, set}, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	t, err := release.ParseTrust(raw)
	if err != nil {
		return fmt.Errorf("신뢰 공개키 파일을 만들 수 없습니다: %w", err)
	}
	if err := writeNew(out, raw, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(e.out, "신뢰 공개키 파일 %s 을(를) 만들었습니다.\n", out)
	fmt.Fprintf(e.out, "필요한 서명  %d개 (키 %d개)\n", t.Required(), len(t.IDs()))
	for _, id := range t.IDs() {
		fmt.Fprintf(e.out, "키           %s\n", id)
	}
	return nil
}

var keyIDPattern = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

func sign(e env, config, keyPath, version, bundle, goos, goarch string, revoke []string, outDir string) error {
	if version == "" || bundle == "" {
		return errors.New("sign 에는 -version 과 -bundle 이 필요합니다")
	}
	policy, err := loadPolicy(config)
	if err != nil {
		return err
	}
	fmt.Fprintf(e.out, "서명 방식   %s\n", methodLine(policy))
	if policy.Method != signing.MethodPassword {
		return fmt.Errorf("보안 토큰으로 서명하는 기능은 아직 만들지 않았습니다: %w", signing.ErrNotBuilt)
	}
	for _, id := range revoke {
		if !keyIDPattern.MatchString(id) {
			return fmt.Errorf("-revoke %q 은(는) 키 지문이 아닙니다", id)
		}
	}
	manifestPath := filepath.Join(outDir, manifestName)
	sigPath := manifestPath + ".sig"
	for _, p := range []string{manifestPath, sigPath} {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("%s 이(가) 이미 있습니다. 덮어쓰지 않습니다", p)
		}
	}
	keyFile, err := readKeyFile(keyPath)
	if err != nil {
		return err
	}
	info, err := signing.KeyInfo(keyFile)
	if err != nil {
		return fmt.Errorf("서명 키 파일 %s: %w", keyPath, err)
	}
	for _, id := range revoke {
		if id == info.ID {
			return errors.New("서명하는 키 자신을 폐기하는 릴리스는 그 키로 서명할 수 없습니다")
		}
	}

	artifact, err := signing.Describe(bundle, goos, goarch)
	if err != nil {
		return err
	}
	now := e.now()
	manifest, err := signing.NewManifest(version, now, policy.Validity(), []release.Artifact{artifact}, revoke)
	if err != nil {
		return err
	}
	// Everything that can be wrong without the key is checked before the
	// password is asked for: the manifest the way a server reads it, and
	// the bundle unpacked the way a server unpacks it, from a private copy.
	if err := signing.CheckManifest(manifest, policy.Validity(), now); err != nil {
		return err
	}
	if err := checkBundle(bundle, version, artifact); err != nil {
		return err
	}

	pw, err := e.ask("서명 키 비밀번호: ")
	if err != nil {
		return err
	}
	defer wipe(pw)
	priv, err := signing.OpenKey(keyFile, pw)
	if err != nil {
		if errors.Is(err, signing.ErrPassword) {
			return errors.New("비밀번호가 맞지 않거나 키 파일이 바뀌었습니다. 서명하지 않았습니다")
		}
		return err
	}
	defer wipe(priv)
	sigs, m, err := signing.Sign(manifest, priv, policy.Validity(), now)
	if err != nil {
		return err
	}
	if err := writeNew(manifestPath, manifest, 0o644); err != nil {
		return err
	}
	if err := writeNew(sigPath, sigs, 0o644); err != nil {
		os.Remove(manifestPath)
		return err
	}
	fmt.Fprintf(e.out, "릴리스     %s · %s · SHA-256 %s\n", m.Version, artifact.Name, artifact.SHA256)
	fmt.Fprintf(e.out, "서명 키     %s\n", info.ID)
	fmt.Fprintf(e.out, "유효 기간   %d일 · %s까지\n", policy.ValidityDays, m.ExpiresAt().Format("2006-01-02"))
	fmt.Fprintf(e.out, "서명 1 / %d · %s 과 %s 를 만들었습니다.\n", policy.Required, manifestName, manifestName+".sig")
	return nil
}

// readKeyFile reads a key file that only its owner can read. The file is
// encrypted, but whoever can copy it can try passwords against it for as
// long as they like.
func readKeyFile(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("서명 키 파일: %w", err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("서명 키 파일 %s 을(를) 다른 계정이 읽을 수 있습니다 (권한 %04o). chmod 600 으로 바꾼 뒤 다시 실행하세요", path, fi.Mode().Perm())
	}
	return release.ReadSmall(path)
}

func checkBundle(bundle, version string, a release.Artifact) error {
	tmp, err := os.MkdirTemp("", "dvc-release-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	m := &release.Manifest{Version: version}
	if err := release.Unpack(bundle, m, a, tmp, filepath.Join(tmp, "unpacked")); err != nil {
		return fmt.Errorf("이 묶음은 서버가 받지 않습니다: %w", err)
	}
	return nil
}

func verify(e env, config, trustPath, manifestPath, bundle string) error {
	if trustPath == "" {
		return errors.New("verify 에는 -trust (서버에 둘 신뢰 공개키 파일) 가 필요합니다")
	}
	policy, err := loadPolicy(config)
	if err != nil {
		return err
	}
	trust, err := release.LoadTrust(trustPath)
	if err != nil {
		return err
	}
	manifest, err := release.ReadSmall(manifestPath)
	if err != nil {
		return err
	}
	sigs, err := release.ReadSmall(manifestPath + ".sig")
	if err != nil {
		return err
	}
	m, signers, err := release.Verify(manifest, sigs, trust, e.now(), policy.Validity())
	if err != nil {
		return err
	}
	fmt.Fprintf(e.out, "릴리스 %s · 서명 %d / %d 확인 · %s까지 유효\n", m.Version, len(signers), trust.Required(), m.ExpiresAt().Format("2006-01-02"))
	for _, id := range signers {
		fmt.Fprintf(e.out, "서명 키     %s\n", id)
	}
	if bundle != "" {
		if len(m.Artifacts) != 1 {
			return errors.New("목록에 묶음이 여러 개입니다. 하나씩 확인하는 기능은 아직 없습니다")
		}
		if err := checkBundle(bundle, m.Version, m.Artifacts[0]); err != nil {
			return err
		}
		fmt.Fprintf(e.out, "묶음       크기, SHA-256, 내용, 버전이 목록과 같습니다\n")
	}
	return nil
}

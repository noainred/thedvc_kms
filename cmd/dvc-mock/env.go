package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/noainred/thedvc_kms/internal/mock"
)

const (
	defaultDir    = "mock-env"
	defaultListen = "127.0.0.1:8200"
	region        = "kr"
	nodeName      = "kms-kr-01"
	gateName      = "gate-kr-01"
	monitorName   = "monitor"
	// unlistedName has a certificate of the node CA but no entry in the
	// key node's configuration.
	unlistedName = "unlisted-node"
	// strangerName has a certificate of another CA.
	strangerName = "stranger"

	firstVersion = "1.0.0"

	markerFile = "MOCK-ENVIRONMENT"
	markerText = `이 디렉터리는 the DVC Gate KMS 의 목업 환경입니다 (dvc-mock 이 만들었습니다).

시연과 시험에만 씁니다. 실제 운영에 쓰면 안 됩니다.

  - secrets/ 아래에 키 조각 전부와 릴리스 서명 키의 비밀번호가 평문으로 있습니다.
    실제 키 노드는 키 조각을 저장하지 않고, 조각은 사람마다 하나씩 나눠 가집니다.
  - 장비, 계정, 비밀번호, SSH 키는 모두 지어낸 것입니다.
  - 키 API는 이 컴퓨터 안(루프백 주소)에서만 열립니다.

지우려면: dvc-mock down -purge -dir <이 디렉터리>
`
)

// meta is what the environment remembers about itself (env.json).
type meta struct {
	Format  int       `json:"format"`
	Created time.Time `json:"created"`
	Spec    mock.Spec `json:"spec"`
	Region  string    `json:"region"`
	Listen  string    `json:"listen"`
	// Source is the checkout the programs were built from. The tour builds
	// the releases it installs from there.
	Source string `json:"source"`
	// NextMinor is the minor version the next tour gives its release, so
	// that every tour installs something newer than what is there.
	NextMinor int `json:"next_minor"`
}

// env is a mock environment on disk.
type env struct {
	Dir  string
	Meta meta
}

func (e *env) p(parts ...string) string {
	return filepath.Join(append([]string{e.Dir}, parts...)...)
}

func (e *env) adminSocket() string     { return e.p("run", "admin.sock") }
func (e *env) pidFile() string         { return e.p("run", "kmsd.pid") }
func (e *env) nodeConfig() string      { return e.p("etc", "kmsd.json") }
func (e *env) upgradeConfig() string   { return e.p("etc", "upgrade.json") }
func (e *env) trustFile() string       { return e.p("etc", "release-keys.json") }
func (e *env) policyFile() string      { return e.p("signing", "dvc-release.json") }
func (e *env) signingKey() string      { return e.p("signing", "release-key.json") }
func (e *env) sharesFile() string      { return e.p("secrets", "key-shares.json") }
func (e *env) passwordFile() string    { return e.p("secrets", "signing-password.txt") }
func (e *env) auditLog() string        { return e.p("audit", "audit.log") }
func (e *env) upgradeAuditLog() string { return e.p("upgrade-audit", "audit.log") }
func (e *env) nodeLog() string         { return e.p("logs", "kmsd.log") }
func (e *env) tool(name string) string { return e.p("tools", name) }

// kmsd is the key node program that is installed right now.
func (e *env) kmsd() string { return e.p("install", "current", "bin", "kmsd") }

func (e *env) saveMeta() error {
	raw, err := json.MarshalIndent(&e.Meta, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(e.p("env.json"), append(raw, '\n'), 0o600)
}

// absDir turns the -dir flag into an absolute path.
func absDir(dir string) (string, error) {
	if dir == "" {
		dir = defaultDir
	}
	return filepath.Abs(dir)
}

// The admin socket sits in the environment, and a Unix socket's path has
// to fit into about a hundred bytes.
const maxSocketPath = 100

// createEnv makes a new environment directory. It refuses a directory that
// already holds anything: this tool only ever touches what it made itself.
func createEnv(dir string, m meta) (*env, error) {
	dir, err := absDir(dir)
	if err != nil {
		return nil, err
	}
	e := &env{Dir: dir, Meta: m}
	if n := len(e.adminSocket()); n > maxSocketPath {
		return nil, fmt.Errorf("디렉터리 경로가 너무 깁니다 (관리 소켓 경로가 %d바이트, 최대 %d). -dir 로 더 짧은 경로를 주세요", n, maxSocketPath)
	}
	if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
		if _, merr := os.Stat(e.p(markerFile)); merr == nil {
			return nil, fmt.Errorf("%s 에 이미 목업 환경이 있습니다. 지우고 다시 만들려면 먼저 \"dvc-mock down -purge -dir %s\"", dir, dir)
		}
		return nil, fmt.Errorf("%s 은(는) 비어 있지 않습니다. 목업 환경은 새 디렉터리에만 만듭니다", dir)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// 0700 even if the directory was there, empty, with another mode.
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(e.p(markerFile), []byte(markerText), 0o600); err != nil {
		return nil, err
	}
	for _, d := range []string{"tools", "build", "pki", "etc", "signing", "secrets", "data", "audit", "run", "logs", "releases", "upgrade-audit"} {
		if err := os.Mkdir(e.p(d), 0o700); err != nil {
			return nil, err
		}
	}
	// The installation directory is what dvc-upgrade guards: only its
	// owner may write there.
	if err := os.Mkdir(e.p("install"), 0o755); err != nil {
		return nil, err
	}
	return e, e.saveMeta()
}

// openEnv opens an environment that createEnv made.
func openEnv(dir string) (*env, error) {
	dir, err := absDir(dir)
	if err != nil {
		return nil, err
	}
	e := &env{Dir: dir}
	if _, err := os.Stat(e.p(markerFile)); err != nil {
		return nil, fmt.Errorf("%s 은(는) 목업 환경이 아닙니다 (%s 파일이 없습니다). 먼저 \"dvc-mock up\" 으로 만드세요", dir, markerFile)
	}
	raw, err := os.ReadFile(e.p("env.json"))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &e.Meta); err != nil {
		return nil, fmt.Errorf("%s: %w", e.p("env.json"), err)
	}
	if e.Meta.Format != 1 {
		return nil, fmt.Errorf("%s: 이 dvc-mock 이 모르는 형식입니다", e.p("env.json"))
	}
	return e, nil
}

// checkLoopback refuses any address but one on this computer. The mock
// environment keeps its key shares on disk, so its key API must not be
// reachable from anywhere else.
func checkLoopback(listen string) error {
	host, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" {
		return fmt.Errorf("-listen %q 은(는) 주소:포트 형식이 아닙니다", listen)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.IsLoopback() {
		return fmt.Errorf("-listen 은 이 컴퓨터 안의 주소(127.0.0.1 등)만 받습니다. 목업 환경은 키 조각을 디스크에 두므로 네트워크로 열지 않습니다")
	}
	return nil
}

// writeFileAtomic writes a file through a temporary one next to it.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Chmod(mode)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// writeNewFile writes a file that must not be there yet.
func writeNewFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

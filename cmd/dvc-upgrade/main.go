// Command dvc-upgrade installs a signed release of the DVC Gate KMS on one
// server and goes back to the previous version when the new one does not
// come up.
//
//	dvc-upgrade status    show the installed and the kept versions
//	dvc-upgrade verify    check a release without installing it
//	dvc-upgrade install   verify a release and switch to it
//	dvc-upgrade rollback  go back to the previous version
//	dvc-upgrade recover   finish what an interrupted run left
//
// It runs as root and is the only thing that writes under the installation
// directory. The service account cannot, so a compromised service cannot
// replace its own program.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/release"
	"github.com/noainred/thedvc_kms/internal/upgrade"
)

// configPaths is where the packages of the three kinds of node put the
// configuration file.
var configPaths = []string{"/etc/dvc-kms/upgrade.json", "/etc/dvc-gate/upgrade.json", "/etc/dvc-portal/upgrade.json", "/etc/dvc-recovery/upgrade.json"}

// findConfig returns the one of the paths that is there. With several on
// one server it does not guess which node is meant.
func findConfig(paths []string) (string, error) {
	var there []string
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			there = append(there, p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}
	switch len(there) {
	case 1:
		return there[0], nil
	case 0:
		return "", fmt.Errorf("there is no configuration file (%s); name one with -config", strings.Join(paths, ", "))
	}
	return "", fmt.Errorf("more than one node is installed here; say which with -config: %s", strings.Join(there, ", "))
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "dvc-upgrade:", err)
		os.Exit(1)
	}
}

// config is the installer's configuration file. Unknown fields are refused.
type config struct {
	// Root is the installation directory.
	Root string `json:"root"`
	// TrustedKeys is the file with the pinned release signing keys.
	TrustedKeys string `json:"trusted_keys"`
	// AuditLog is the installer's own hash-chained log.
	AuditLog string `json:"audit_log"`
	// Restart is the command that restarts the service, without a shell.
	Restart []string `json:"restart"`
	// AdminSocket is the service's local socket (the key node's admin
	// socket, the status socket of a gate node or a portal); the installer
	// asks it which version is running.
	AdminSocket string `json:"admin_socket"`
	// HealthTimeoutSeconds is how long the service gets to restart, and
	// then to say which version it is.
	HealthTimeoutSeconds int `json:"health_timeout_seconds"`
	// Keep is how many previous versions stay on disk. Default 2.
	Keep *int `json:"keep"`
	// MaxValidityDays is the longest validity period a release may be
	// signed for. Default 90. An expired release, or one signed for longer,
	// is not installed.
	MaxValidityDays *int `json:"max_validity_days"`
}

func loadConfig(file string) (*config, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var c config
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	for name, p := range map[string]string{"root": c.Root, "trusted_keys": c.TrustedKeys, "audit_log": c.AuditLog, "admin_socket": c.AdminSocket} {
		if !filepath.IsAbs(p) {
			return nil, fmt.Errorf("%s: %s must be an absolute path", file, name)
		}
	}
	if len(c.Restart) == 0 || !filepath.IsAbs(c.Restart[0]) {
		return nil, fmt.Errorf("%s: restart must be a command with an absolute path", file)
	}
	if c.HealthTimeoutSeconds == 0 {
		c.HealthTimeoutSeconds = 60
	}
	if c.HealthTimeoutSeconds < 5 || c.HealthTimeoutSeconds > 900 {
		return nil, fmt.Errorf("%s: health_timeout_seconds must be between 5 and 900", file)
	}
	if c.Keep == nil {
		two := 2
		c.Keep = &two
	}
	if *c.Keep < 1 || *c.Keep > 10 {
		return nil, fmt.Errorf("%s: keep must be between 1 and 10", file)
	}
	if c.MaxValidityDays == nil {
		ninety := 90
		c.MaxValidityDays = &ninety
	}
	if *c.MaxValidityDays < 7 || *c.MaxValidityDays > 365 {
		return nil, fmt.Errorf("%s: max_validity_days must be between 7 and 365", file)
	}
	return &c, nil
}

func usage(w io.Writer) {
	fmt.Fprint(w, `usage: dvc-upgrade <command> [flags]

  status    show the installed and the kept versions
  verify    check a release without installing it   -manifest FILE -sig FILE [-bundle FILE]
  install   verify a release and switch to it       -manifest FILE -sig FILE -bundle FILE
  rollback  go back to the previous version
  recover   finish what an interrupted run left

  -config FILE  the installer's configuration (default: the one of the node installed here)
`)
}

// ownDirectory makes a directory only root can change what is in, or makes
// sure that one that is there is such a one. Whoever could put a link in
// it would have root write where they like.
func ownDirectory(dir string) error {
	there := dir
	for {
		_, err := os.Lstat(there)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		there = filepath.Dir(there)
	}
	if err := upgrade.Trusted(there); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return upgrade.Trusted(dir)
}

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		usage(os.Stderr)
		return errors.New("no command given")
	}
	cmd := args[0]
	fs := flag.NewFlagSet("dvc-upgrade "+cmd, flag.ContinueOnError)
	configPath := fs.String("config", "", "configuration file")
	manifest := fs.String("manifest", "", "release manifest")
	sig := fs.String("sig", "", "signature file of the manifest")
	bundle := fs.String("bundle", "", "release bundle (tar.gz)")
	switch cmd {
	case "status", "verify", "install", "rollback", "recover":
	default:
		usage(os.Stderr)
		return fmt.Errorf("unknown command %q", cmd)
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if *configPath == "" {
		var err error
		if *configPath, err = findConfig(configPaths); err != nil {
			return err
		}
	}
	// Whoever can change these files, or the program that restarts the
	// service, decides what runs here. Nobody but root may.
	file, err := filepath.Abs(*configPath)
	if err != nil {
		return err
	}
	if err := upgrade.Trusted(file); err != nil {
		return err
	}
	cfg, err := loadConfig(file)
	if err != nil {
		return err
	}
	check := []string{cfg.TrustedKeys, cfg.Restart[0]}
	for _, arg := range cfg.Restart[1:] {
		// A script given to an interpreter is run as much as a program is.
		if filepath.IsAbs(arg) {
			check = append(check, arg)
		}
	}
	for _, p := range check {
		if err := upgrade.Trusted(p); err != nil {
			return err
		}
	}
	trust, err := release.LoadTrust(cfg.TrustedKeys)
	if err != nil {
		return err
	}
	in := &upgrade.Installer{
		Root: cfg.Root, Trust: trust, Keep: *cfg.Keep, OS: runtime.GOOS, Arch: runtime.GOARCH,
		MaxValidity:   time.Duration(*cfg.MaxValidityDays) * 24 * time.Hour,
		HealthTimeout: time.Duration(cfg.HealthTimeoutSeconds) * time.Second,
		Restart:       restarter(cfg.Restart),
		Healthy:       serviceReports(cfg.AdminSocket),
	}

	switch cmd {
	case "status":
		st, err := in.Status()
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "installed      %s\n", orNone(st.Current))
		fmt.Fprintf(out, "kept           %s\n", orNone(strings.Join(st.Previous, ", ")))
		fmt.Fprintf(out, "trusted keys   %s\n", strings.Join(trust.Without(st.Revoked).IDs(), ", "))
		fmt.Fprintf(out, "revoked keys   %s\n", orNone(strings.Join(st.Revoked, ", ")))
		fmt.Fprintf(out, "signatures     %d required\n", trust.Required())
		fmt.Fprintf(out, "validity       at most %d days\n", *cfg.MaxValidityDays)
		if st.Pending != nil {
			fmt.Fprintf(out, "interrupted    %s to %s; run recover\n", orNone(st.Pending.From), st.Pending.To)
		}
		return nil
	case "verify":
		if *manifest == "" || *sig == "" {
			return errors.New("verify needs -manifest and -sig")
		}
		m, signers, err := in.Check(*manifest, *sig, *bundle)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "release %s: %d of %d required signatures valid (%s)\n", m.Version, len(signers), trust.Required(), strings.Join(signers, ", "))
		fmt.Fprintf(out, "valid until %s\n", m.Expires)
		if *bundle != "" {
			fmt.Fprintln(out, "bundle: size, SHA-256, contents and version match the manifest")
		}
		return nil
	}

	// The commands below change the installation, so they need the log.
	who, err := user.Current()
	if err != nil {
		return fmt.Errorf("cannot tell who is running this: %w", err)
	}
	in.Actor = who.Username
	if err := ownDirectory(filepath.Dir(cfg.AuditLog)); err != nil {
		return err
	}
	if _, err := os.Lstat(cfg.AuditLog); err == nil {
		if err := upgrade.Trusted(cfg.AuditLog); err != nil {
			return err
		}
	}
	log, err := audit.Open(cfg.AuditLog)
	if err != nil {
		return err
	}
	defer log.Close()
	in.Audit = log

	var res upgrade.Result
	switch cmd {
	case "install":
		if *manifest == "" || *sig == "" || *bundle == "" {
			return errors.New("install needs -manifest, -sig and -bundle")
		}
		res, err = in.Install(ctx, *manifest, *sig, *bundle)
	case "rollback":
		res, err = in.Rollback(ctx)
	case "recover":
		res, err = in.Recover(ctx)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%s: now running %s (was %s)\n", cmd, orNone(res.To), orNone(res.From))
	return nil
}

// restarter runs the configured command directly, never through a shell,
// with an environment that does not depend on who called the installer.
func restarter(argv []string) func(context.Context) error {
	return func(ctx context.Context) error {
		c := exec.CommandContext(ctx, argv[0], argv[1:]...)
		c.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
		out, err := c.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s: %w: %s", argv[0], err, firstLine(out))
		}
		return nil
	}
}

// serviceReports asks the service's local socket for its status and
// accepts only an answer that carries the expected version. A sealed key
// node is healthy here: it seals on every restart and waits for its key
// shares.
func serviceReports(socket string) func(context.Context, string) error {
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
			DisableKeepAlives: true,
		},
	}
	return func(ctx context.Context, want string) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://service/v1/sys/status", nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("status answer %d", resp.StatusCode)
		}
		var st struct {
			Version string `json:"version"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&st); err != nil {
			return err
		}
		if st.Version != want {
			return fmt.Errorf("the service reports version %q", st.Version)
		}
		return nil
	}
}

func firstLine(b []byte) string {
	s := strings.TrimSpace(string(b))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

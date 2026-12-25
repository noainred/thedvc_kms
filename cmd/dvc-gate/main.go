// Command dvc-gate is the gate node of the DVC Gate KMS. So far it
// serves the management console: the pages approvers and administrators
// use, from their own PCs, to log in and decide account applications.
// Access to the devices themselves, the other half of a gate node, is
// not built.
//
// It holds no accounts and no sessions and checks nothing itself. A
// login, a session and every decision is handed to the key node over
// the key API, under this node's own certificate, and the key node
// answers.
//
// Usage:
//
//	dvc-gate server [-config FILE]
//	dvc-gate check  [-config FILE]
//	dvc-gate version
//
// Build with the release version stamped in:
//
//	go build -ldflags "-X main.version=1.5.0" ./cmd/dvc-gate
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/noainred/thedvc_kms/internal/console"
	"github.com/noainred/thedvc_kms/internal/keyclient"
	"github.com/noainred/thedvc_kms/internal/web"
)

var version = "dev"

const defaultConfigPath = "/etc/dvc-gate-kms/dvc-gate.json"

// Config is the gate node's configuration file. It holds no secret: the
// private keys are in files of their own, which it names.
type Config struct {
	// Console is the management console.
	Console struct {
		// Listen is where browsers reach it, as [host]:port.
		Listen string `json:"listen"`
		// TLS is the certificate browsers see.
		TLS struct {
			Cert string `json:"cert"`
			Key  string `json:"key"`
		} `json:"tls"`
	} `json:"console"`
	// KeyAPI is the key node and this node's certificate for it.
	KeyAPI struct {
		Address string `json:"address"`
		CA      string `json:"ca"`
		Cert    string `json:"cert"`
		Key     string `json:"key"`
	} `json:"key_api"`
	// PortalURL is the portal, which the login page links to for
	// applying and activating, as https://host:port.
	PortalURL string `json:"portal_url"`
	// MailDomain is the company mail domain shown as the example.
	MailDomain string `json:"mail_domain"`

	port string
}

func loadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%s: more than one value", path)
	}
	_, port, err := net.SplitHostPort(cfg.Console.Listen)
	if err != nil || port == "" || port == "0" {
		return nil, fmt.Errorf("configuration: console.listen must be [host]:port, not %q", cfg.Console.Listen)
	}
	cfg.port = port
	for name, v := range map[string]string{
		"console.tls.cert": cfg.Console.TLS.Cert, "console.tls.key": cfg.Console.TLS.Key,
		"key_api.address": cfg.KeyAPI.Address, "key_api.ca": cfg.KeyAPI.CA, "key_api.cert": cfg.KeyAPI.Cert, "key_api.key": cfg.KeyAPI.Key,
		"portal_url": cfg.PortalURL, "mail_domain": cfg.MailDomain,
	} {
		if strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("configuration: %s is required", name)
		}
	}
	// A private key others on the server can read is not private.
	for name, file := range map[string]string{"console.tls.key": cfg.Console.TLS.Key, "key_api.key": cfg.KeyAPI.Key} {
		st, err := os.Stat(file)
		if err != nil {
			return nil, fmt.Errorf("configuration: %s: %w", name, err)
		}
		if st.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("configuration: %s (%s) can be read by others (mode %04o); make it 0600 or 0400", name, file, st.Mode().Perm())
		}
	}
	return &cfg, nil
}

// build makes the console and the TLS settings from the configuration.
func build(cfg *Config, logf func(string, ...any)) (http.Handler, *tls.Config, error) {
	keys, err := keyclient.New(keyclient.Config{Address: cfg.KeyAPI.Address, CAFile: cfg.KeyAPI.CA, CertFile: cfg.KeyAPI.Cert, KeyFile: cfg.KeyAPI.Key})
	if err != nil {
		return nil, nil, err
	}
	c, err := console.New(console.Config{Keys: keys, PortalURL: cfg.PortalURL, MailDomain: cfg.MailDomain, Port: cfg.port, Logf: logf})
	if err != nil {
		return nil, nil, err
	}
	cert, err := tls.LoadX509KeyPair(cfg.Console.TLS.Cert, cfg.Console.TLS.Key)
	if err != nil {
		return nil, nil, fmt.Errorf("loading the console's certificate: %w", err)
	}
	return c.Handler(), &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}, nil
}

// serve runs the console until ctx is done. If ready is not nil it gets
// the address the console listens on once it does.
func serve(ctx context.Context, cfg *Config, ready chan<- string) error {
	locked, noCore := web.Harden()
	if !locked {
		log.Print("warning: memory is not locked; a password in a request could reach swap. Give the service CAP_IPC_LOCK or raise its memlock limit")
	}
	if !noCore {
		log.Print("warning: core dumps are not disabled for this process")
	}
	handler, tlsCfg, err := build(cfg, log.Printf)
	if err != nil {
		return err
	}
	ln, err := tls.Listen("tcp", cfg.Console.Listen, tlsCfg)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		// Handshake noise from scanners is not worth a line each; what
		// the console serves, it logs itself.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	log.Printf("gate %s: management console %s (TLS 1.3); key API %s; portal %s", version, ln.Addr(), cfg.KeyAPI.Address, cfg.PortalURL)
	log.Print("gate: device access is not part of this version; only the management console is served")
	if ready != nil {
		ready <- ln.Addr().String()
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(stop); err != nil {
		srv.Close()
	}
	log.Print("gate: stopped")
	return nil
}

func usage() {
	fmt.Fprint(os.Stderr, `dvc-gate is the gate node of the DVC Gate KMS. It serves the management console.

  dvc-gate server [-config FILE]   serve the management console
  dvc-gate check  [-config FILE]   read the configuration and the certificates, and stop
  dvc-gate version

The default configuration file is `+defaultConfigPath+`.
`)
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath, "configuration file")
	var err error
	switch cmd {
	case "version":
		fmt.Println(version)
		return
	case "server", "check":
		if err = fs.Parse(args); err != nil {
			break
		}
		if fs.NArg() != 0 {
			err = errors.New("unexpected argument " + fs.Arg(0))
			break
		}
		var cfg *Config
		if cfg, err = loadConfig(*cfgPath); err != nil {
			break
		}
		if cmd == "check" {
			if _, _, err = build(cfg, log.Printf); err == nil {
				fmt.Println("The configuration and the certificates can be read. The key node was not asked.")
			}
			break
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		err = serve(ctx, cfg, nil)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "dvc-gate:", err)
		os.Exit(1)
	}
}

// Command dvc-portal serves the account portal of the DVC Gate KMS: the
// pages people on the company network use to apply for an account, prove
// their mail address, activate the account once it is approved, and
// later look after their own authenticator app, recovery codes and
// address.
//
// It holds no accounts and checks nothing itself. Everything a person
// types is handed to the key node over the key API, under this node's
// own certificate, and the key node answers.
//
// Usage:
//
//	dvc-portal server [-config FILE]
//	dvc-portal check  [-config FILE]
//	dvc-portal enroll [-config FILE]
//	dvc-portal version
//
// Build with the release version stamped in:
//
//	go build -ldflags "-X main.version=1.5.0" ./cmd/dvc-portal
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/noainred/thedvc_kms/internal/daemon"
	"github.com/noainred/thedvc_kms/internal/keyclient"
	"github.com/noainred/thedvc_kms/internal/portal"
	"github.com/noainred/thedvc_kms/internal/service"
)

var version = "dev"

const defaultConfigPath = "/etc/dvc-portal/dvc-portal.json"

// Config is the portal's configuration file. It holds no secret: the
// private keys are in files of their own, which it names.
type Config struct {
	// Listen is where browsers reach the portal, as [host]:port.
	Listen string `json:"listen"`
	// TLS is the certificate browsers see.
	TLS service.TLS `json:"tls"`
	// KeyAPI is the key node and this node's certificate for it.
	KeyAPI service.KeyAPI `json:"key_api"`
	// LoginURL is the login screen the pages link to.
	LoginURL string `json:"login_url"`
	// Contact is who the pages tell people to ask.
	Contact string `json:"contact"`
	// MailDomain is the company mail domain shown as the example.
	MailDomain string `json:"mail_domain"`
	// StatusSocket is where the installer asks which version is running.
	// Left out, there is no such socket.
	StatusSocket string `json:"status_socket,omitempty"`

	port string
}

func loadConfig(path string) (*Config, error) {
	var cfg Config
	err := daemon.Read(path, &cfg)
	if err != nil {
		return nil, err
	}
	if cfg.port, err = daemon.Port("listen", cfg.Listen); err != nil {
		return nil, err
	}
	if err := daemon.Required(map[string]string{
		"tls.cert": cfg.TLS.Cert, "tls.key": cfg.TLS.Key,
		"key_api.address": cfg.KeyAPI.Address,
		"login_url":       cfg.LoginURL, "contact": cfg.Contact, "mail_domain": cfg.MailDomain,
	}); err != nil {
		return nil, err
	}
	if err := cfg.KeyAPI.Check("key_api"); err != nil {
		return nil, err
	}
	return &cfg, daemon.Local("status_socket", cfg.StatusSocket)
}

// build makes the portal and the TLS settings from the configuration.
func build(cfg *Config, logf func(string, ...any)) (http.Handler, *tls.Config, *keyclient.Client, error) {
	if err := errors.Join(daemon.Private(map[string]string{"tls.key": cfg.TLS.Key}), cfg.KeyAPI.Private("key_api")); err != nil {
		return nil, nil, nil, err
	}
	keys, err := cfg.KeyAPI.Client()
	if err != nil {
		return nil, nil, nil, err
	}
	p, err := portal.New(portal.Config{Keys: keys, LoginURL: cfg.LoginURL, Contact: cfg.Contact, MailDomain: cfg.MailDomain, Port: cfg.port, Logf: logf})
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := tls.LoadX509KeyPair(cfg.TLS.Cert, cfg.TLS.Key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("loading the portal's certificate: %w", err)
	}
	return p.Handler(), &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}, keys, nil
}

// serve runs the portal until ctx is done. If ready is not nil it gets
// the address the portal listens on once it does.
func serve(ctx context.Context, cfg *Config, ready chan<- string) error {
	handler, tlsCfg, keys, err := build(cfg, log.Printf)
	if err != nil {
		return err
	}
	go keys.Upkeep(ctx, func(f string, a ...any) { log.Printf("portal: "+f, a...) })
	log.Printf("portal: key API %s; login screen %s", cfg.KeyAPI.Address, cfg.LoginURL)
	return service.Pages{Name: "portal", Version: version, Listen: cfg.Listen, Handler: handler, TLS: tlsCfg, Status: cfg.StatusSocket,
		Ready: func(addr string) {
			if ready != nil {
				ready <- addr
			}
		}}.Serve(ctx)
}

func usage() {
	fmt.Fprint(os.Stderr, `dvc-portal serves the account portal of the DVC Gate KMS.

  dvc-portal server [-config FILE]   serve the portal
  dvc-portal check  [-config FILE]   read the configuration and the certificates, and stop
  dvc-portal enroll [-config FILE]   get this node its certificate, with a code from the key node
  dvc-portal version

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
	case "server", "check", "enroll":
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
			var keys *keyclient.Client
			if _, _, keys, err = build(cfg, log.Printf); err == nil {
				fmt.Println("The configuration and the certificates can be read. The key node was not asked.")
				service.Enrolled(os.Stdout, cfg.KeyAPI, "the portal", keys)
			}
			break
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if cmd == "enroll" {
			err = service.Enroll(ctx, cfg.KeyAPI, "key_api.identity", os.Stdin, os.Stdout)
			break
		}
		err = serve(ctx, cfg, nil)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "dvc-portal:", err)
		os.Exit(1)
	}
}

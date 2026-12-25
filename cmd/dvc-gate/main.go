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
// A second service, "dvc-gate firewall", runs apart from the pages under
// an account of its own. It keeps the console's port shut to every
// address the key node does not name.
//
// Usage:
//
//	dvc-gate server   [-config FILE]
//	dvc-gate firewall [-config FILE]
//	dvc-gate check    [-config FILE]
//	dvc-gate version
//
// Build with the release version stamped in:
//
//	go build -ldflags "-X main.version=1.5.0" ./cmd/dvc-gate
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
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/noainred/thedvc_kms/internal/console"
	"github.com/noainred/thedvc_kms/internal/firewall"
	"github.com/noainred/thedvc_kms/internal/service"
)

var version = "dev"

const defaultConfigPath = "/etc/dvc-gate-kms/dvc-gate.json"

// Config is the gate node's configuration file. It holds no secret: the
// private keys are in files of their own, which it names. Both services
// of a gate node read it, so that the firewall keeps the very port the
// console is served on.
type Config struct {
	// Console is the management console.
	Console struct {
		// Listen is where browsers reach it, as [host]:port.
		Listen string `json:"listen"`
		// TLS is the certificate browsers see.
		TLS service.TLS `json:"tls"`
	} `json:"console"`
	// KeyAPI is the key node and this node's certificate for it.
	KeyAPI service.KeyAPI `json:"key_api"`
	// Firewall keeps the console's port shut to addresses the key node
	// does not name. It has a certificate of its own for the key API, one
	// that opens nothing but the list of addresses.
	Firewall struct {
		Cert string `json:"cert"`
		Key  string `json:"key"`
		// NFT is the nft program. Default /usr/sbin/nft.
		NFT string `json:"nft,omitempty"`
	} `json:"firewall"`
	// PortalURL is the portal, which the login page links to for
	// applying and activating, as https://host:port.
	PortalURL string `json:"portal_url"`
	// MailDomain is the company mail domain shown as the example.
	MailDomain string `json:"mail_domain"`
	// StatusSocket is where the installer asks which version is running.
	// Left out, there is no such socket.
	StatusSocket string `json:"status_socket,omitempty"`

	port string
}

// loadConfig reads the file and checks what both services need of it.
// Each service then checks its own private keys: it cannot, and need
// not, read those of the other.
func loadConfig(path string) (*Config, error) {
	var cfg Config
	err := service.Read(path, &cfg)
	if err != nil {
		return nil, err
	}
	if cfg.port, err = service.Port("console.listen", cfg.Console.Listen); err != nil {
		return nil, err
	}
	if err := service.Required(map[string]string{
		"console.tls.cert": cfg.Console.TLS.Cert, "console.tls.key": cfg.Console.TLS.Key,
		"key_api.address": cfg.KeyAPI.Address, "key_api.ca": cfg.KeyAPI.CA, "key_api.cert": cfg.KeyAPI.Cert, "key_api.key": cfg.KeyAPI.Key,
		"firewall.cert": cfg.Firewall.Cert, "firewall.key": cfg.Firewall.Key,
		"portal_url": cfg.PortalURL, "mail_domain": cfg.MailDomain,
	}); err != nil {
		return nil, err
	}
	if cfg.Firewall.Key == cfg.KeyAPI.Key || cfg.Firewall.Cert == cfg.KeyAPI.Cert {
		return nil, errors.New("configuration: the firewall needs a certificate and a key of its own, not those of key_api")
	}
	if cfg.Firewall.NFT == "" {
		cfg.Firewall.NFT = "/usr/sbin/nft"
	}
	if !filepath.IsAbs(cfg.Firewall.NFT) {
		return nil, errors.New("configuration: firewall.nft must be an absolute path")
	}
	return &cfg, service.Local("status_socket", cfg.StatusSocket)
}

// build makes the console and the TLS settings from the configuration.
func build(cfg *Config, logf func(string, ...any)) (http.Handler, *tls.Config, error) {
	if err := service.Private(map[string]string{"console.tls.key": cfg.Console.TLS.Key, "key_api.key": cfg.KeyAPI.Key}); err != nil {
		return nil, nil, err
	}
	keys, err := cfg.KeyAPI.Client()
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
	handler, tlsCfg, err := build(cfg, log.Printf)
	if err != nil {
		return err
	}
	log.Printf("gate: key API %s; portal %s", cfg.KeyAPI.Address, cfg.PortalURL)
	log.Print("gate: device access is not part of this version; only the management console is served")
	return service.Pages{Name: "gate: management console", Version: version, Listen: cfg.Console.Listen, Handler: handler, TLS: tlsCfg, Status: cfg.StatusSocket,
		Ready: func(addr string) {
			if ready != nil {
				ready <- addr
			}
		}}.Serve(ctx)
}

// guard makes the service that keeps the firewall, from the configuration.
func guard(cfg *Config, logf func(string, ...any)) (*firewall.Agent, error) {
	if err := service.Private(map[string]string{"firewall.key": cfg.Firewall.Key}); err != nil {
		return nil, err
	}
	keys, err := service.KeyAPI{Address: cfg.KeyAPI.Address, CA: cfg.KeyAPI.CA, Cert: cfg.Firewall.Cert, Key: cfg.Firewall.Key}.Client()
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(cfg.port, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("configuration: console.listen must name its port by number: %q", cfg.port)
	}
	return &firewall.Agent{
		Rules: &firewall.NFT{Path: cfg.Firewall.NFT, Ports: firewall.Ports{Console: uint16(port)}},
		Keys:  keys,
		Ready: func() {
			logf("gate %s: firewall: port %d is shut to every address the key node does not name", version, port)
			service.Notify("READY=1")
		},
		Alive: func() { service.Notify("WATCHDOG=1") },
		Logf:  logf,
	}, nil
}

func usage() {
	fmt.Fprint(os.Stderr, `dvc-gate is the gate node of the DVC Gate KMS. It serves the management console.

  dvc-gate server   [-config FILE]   serve the management console
  dvc-gate firewall [-config FILE]   keep the console's port shut to other PCs than those allowed (needs CAP_NET_ADMIN)
  dvc-gate check    [-config FILE]   read the configuration and the certificates, and stop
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
	case "server", "firewall", "check":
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
				_, err = guard(cfg, log.Printf)
			}
			if err == nil {
				fmt.Println("The configuration and the certificates can be read. The key node was not asked.")
			}
			break
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if cmd == "server" {
			err = serve(ctx, cfg, nil)
			break
		}
		var g *firewall.Agent
		if g, err = guard(cfg, log.Printf); err == nil {
			err = g.Run(ctx)
		}
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "dvc-gate:", err)
		os.Exit(1)
	}
}

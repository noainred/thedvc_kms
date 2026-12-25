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
// address the key node does not name. The console asks it about every
// connection and serves nothing without its answer.
//
// Usage:
//
//	dvc-gate server   [-config FILE]
//	dvc-gate firewall [-config FILE]
//	dvc-gate shut     [-config FILE]
//	dvc-gate check    [-config FILE]
//	dvc-gate enroll   [-config FILE] [-firewall]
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
	"time"

	"github.com/noainred/thedvc_kms/internal/console"
	"github.com/noainred/thedvc_kms/internal/daemon"
	"github.com/noainred/thedvc_kms/internal/firewall"
	"github.com/noainred/thedvc_kms/internal/keyclient"
	"github.com/noainred/thedvc_kms/internal/localsock"
	"github.com/noainred/thedvc_kms/internal/service"
)

var version = "dev"

const (
	defaultConfigPath = "/etc/dvc-gate/dvc-gate.json"
	defaultSocket     = "/run/dvc-gate-firewall/door.sock"
)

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
		// Identity is the file of that certificate when the key node issues
		// it, as key_api.identity is for the pages.
		Identity string `json:"identity,omitempty"`
		// Cert and Key are in its place where the company's own CA
		// certifies the nodes.
		Cert string `json:"cert,omitempty"`
		Key  string `json:"key,omitempty"`
		// NFT is the nft program. Default /usr/sbin/nft.
		NFT string `json:"nft,omitempty"`
		// Socket is where the console asks the firewall service whether it
		// keeps the console's port and who may come in. Default
		// /run/dvc-gate-firewall/door.sock.
		Socket string `json:"socket,omitempty"`
	} `json:"firewall"`
	// PortalURL is the portal, which the login page links to for
	// applying and activating, as https://host:port.
	PortalURL string `json:"portal_url"`
	// MailDomain is the company mail domain shown as the example.
	MailDomain string `json:"mail_domain"`
	// StatusSocket is where the installer asks which version is running.
	// Left out, there is no such socket.
	StatusSocket string `json:"status_socket,omitempty"`

	port uint16
}

// firewallKeys is the key node, with the certificate of the firewall
// service.
func (c *Config) firewallKeys() service.KeyAPI {
	k := service.KeyAPI{Address: c.KeyAPI.Address, Identity: c.Firewall.Identity, Cert: c.Firewall.Cert, Key: c.Firewall.Key}
	if k.Identity == "" {
		k.CA = c.KeyAPI.CA
	}
	return k
}

// loadConfig reads the file and checks what both services need of it.
// Each service then checks its own private keys: it cannot, and need
// not, read those of the other.
func loadConfig(path string) (*Config, error) {
	var cfg Config
	err := daemon.Read(path, &cfg)
	if err != nil {
		return nil, err
	}
	port, err := daemon.Port("console.listen", cfg.Console.Listen)
	if err != nil {
		return nil, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return nil, fmt.Errorf("configuration: console.listen must name its port by number: %q", port)
	}
	cfg.port = uint16(n)
	if err := daemon.Required(map[string]string{
		"console.tls.cert": cfg.Console.TLS.Cert, "console.tls.key": cfg.Console.TLS.Key,
		"key_api.address": cfg.KeyAPI.Address, "portal_url": cfg.PortalURL, "mail_domain": cfg.MailDomain,
	}); err != nil {
		return nil, err
	}
	if err := cfg.KeyAPI.Check("key_api"); err != nil {
		return nil, err
	}
	if (cfg.KeyAPI.Identity == "") != (cfg.Firewall.Identity == "") {
		return nil, errors.New("configuration: key_api and firewall both have an identity, or neither has: one CA certifies both services")
	}
	if err := cfg.firewallKeys().Check("firewall"); err != nil {
		return nil, err
	}
	if cfg.KeyAPI.Identity != "" {
		if filepath.Dir(cfg.Firewall.Identity) == filepath.Dir(cfg.KeyAPI.Identity) {
			return nil, errors.New("configuration: firewall.identity has to be in a directory of its own: each service writes its own certificate and must not reach the other's")
		}
	} else if cfg.Firewall.Key == cfg.KeyAPI.Key || cfg.Firewall.Cert == cfg.KeyAPI.Cert {
		return nil, errors.New("configuration: the firewall needs a certificate and a key of its own, not those of key_api")
	}
	if cfg.Firewall.NFT == "" {
		cfg.Firewall.NFT = "/usr/sbin/nft"
	}
	if !filepath.IsAbs(cfg.Firewall.NFT) {
		return nil, errors.New("configuration: firewall.nft must be an absolute path")
	}
	if cfg.Firewall.Socket == "" {
		cfg.Firewall.Socket = defaultSocket
	}
	if err := daemon.Local("firewall.socket", cfg.Firewall.Socket); err != nil {
		return nil, err
	}
	return &cfg, daemon.Local("status_socket", cfg.StatusSocket)
}

// build makes the console and the TLS settings from the configuration.
func build(cfg *Config, logf func(string, ...any)) (http.Handler, *tls.Config, *keyclient.Client, error) {
	if err := errors.Join(daemon.Private(map[string]string{"console.tls.key": cfg.Console.TLS.Key}), cfg.KeyAPI.Private("key_api")); err != nil {
		return nil, nil, nil, err
	}
	keys, err := cfg.KeyAPI.Client()
	if err != nil {
		return nil, nil, nil, err
	}
	c, err := console.New(console.Config{Keys: keys, PortalURL: cfg.PortalURL, MailDomain: cfg.MailDomain, Port: strconv.Itoa(int(cfg.port)), Logf: logf})
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := tls.LoadX509KeyPair(cfg.Console.TLS.Cert, cfg.Console.TLS.Key)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("loading the console's certificate: %w", err)
	}
	return c.Handler(), &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}, keys, nil
}

// serve runs the console until ctx is done. If ready is not nil it gets
// the address the console listens on once it does.
func serve(ctx context.Context, cfg *Config, ready chan<- string) error {
	handler, tlsCfg, keys, err := build(cfg, log.Printf)
	if err != nil {
		return err
	}
	go keys.Upkeep(ctx, func(f string, a ...any) { log.Printf("gate: "+f, a...) })
	// The configuration may have been changed since the firewall service
	// read it. Then the port in it is one that nobody keeps.
	door := firewall.DoorAt(cfg.Firewall.Socket, cfg.port)
	if err := door.Kept(ctx); err != nil {
		return fmt.Errorf("the console is not served on port %d: %w; start the firewall service again after a change of console.listen (systemctl restart dvc-gate-firewall)", cfg.port, err)
	}
	log.Printf("gate: key API %s; portal %s", cfg.KeyAPI.Address, cfg.PortalURL)
	log.Print("gate: device access is not part of this version; only the management console is served")
	return service.Pages{Name: "gate: management console", Version: version, Listen: cfg.Console.Listen, Handler: handler, TLS: tlsCfg, Status: cfg.StatusSocket,
		Admit: door.Admit,
		Ready: func(addr string) {
			if ready != nil {
				ready <- addr
			}
		}}.Serve(ctx)
}

// guard makes what keeps the firewall, from the configuration.
func guard(cfg *Config, logf func(string, ...any)) (*firewall.Agent, *keyclient.Client, error) {
	k := cfg.firewallKeys()
	if err := k.Private("firewall"); err != nil {
		return nil, nil, err
	}
	keys, err := k.Client()
	if err != nil {
		return nil, nil, err
	}
	return &firewall.Agent{
		Rules:   &firewall.NFT{Path: cfg.Firewall.NFT, Ports: firewall.Ports{Console: cfg.port}},
		Keys:    keys,
		Console: cfg.port,
		Watch:   firewall.Watch,
		Alive:   func() { daemon.Notify("WATCHDOG=1") },
		Logf:    logf,
	}, keys, nil
}

// keep runs the firewall service until ctx is done: the rules, and the
// local socket on which the console asks about them. It is ready when
// the port is shut and the socket answers. Without either it ends, and
// the console with it.
func keep(ctx context.Context, cfg *Config, g *firewall.Agent) error {
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	srv := &http.Server{Handler: g.Handler(), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, MaxHeaderBytes: 4 << 10}
	defer srv.Close()
	g.Ready = func(context.Context) error {
		ln, err := localsock.ListenGroup(cfg.Firewall.Socket)
		if err != nil {
			return err
		}
		go func() {
			if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
				stop(fmt.Errorf("the socket for the console: %w", err))
			}
		}()
		g.Logf("gate %s: firewall: port %d is shut to every address the key node does not name", version, cfg.port)
		daemon.Notify("READY=1")
		return nil
	}
	if err := g.Run(ctx); err != nil {
		return err
	}
	if err := context.Cause(ctx); !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

// shut leaves the console's port shut when the firewall service could not
// do it itself: it was killed. systemd runs this after it, however it
// ended.
func shut(ctx context.Context, cfg *Config) error {
	ctx, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	rules := &firewall.NFT{Path: cfg.Firewall.NFT, Ports: firewall.Ports{Console: cfg.port}}
	if err := rules.Apply(ctx, firewall.Lists{}); err != nil {
		return fmt.Errorf("port %d could not be shut: %w", cfg.port, err)
	}
	return nil
}

func usage() {
	fmt.Fprint(os.Stderr, `dvc-gate is the gate node of the DVC Gate KMS. It serves the management console.

  dvc-gate server   [-config FILE]   serve the management console
  dvc-gate firewall [-config FILE]   keep the console's port shut to other PCs than those allowed (needs CAP_NET_ADMIN)
  dvc-gate shut     [-config FILE]   shut that port to everybody, once; run after the firewall service has ended
  dvc-gate check    [-config FILE]   read the configuration and the certificates, and stop
  dvc-gate enroll   [-config FILE]   get this node its certificate, with a code from the key node
                    [-firewall]      ... the certificate of its firewall service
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
	forFirewall := new(bool)
	if cmd == "enroll" {
		forFirewall = fs.Bool("firewall", false, "for the firewall service")
	}
	var err error
	switch cmd {
	case "version":
		fmt.Println(version)
		return
	case "server", "firewall", "check", "shut", "enroll":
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
			var pages, fw *keyclient.Client
			if _, _, pages, err = build(cfg, log.Printf); err == nil {
				_, fw, err = guard(cfg, log.Printf)
			}
			if err == nil {
				fmt.Println("The configuration and the certificates can be read. The key node was not asked.")
				service.Enrolled(os.Stdout, cfg.KeyAPI, "the management console", pages)
				service.Enrolled(os.Stdout, cfg.firewallKeys(), "the firewall service", fw)
			}
			break
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if cmd == "server" {
			err = serve(ctx, cfg, nil)
			break
		}
		if cmd == "enroll" {
			if *forFirewall {
				err = service.Enroll(ctx, cfg.firewallKeys(), "firewall.identity", os.Stdin, os.Stdout)
			} else {
				err = service.Enroll(ctx, cfg.KeyAPI, "key_api.identity", os.Stdin, os.Stdout)
			}
			break
		}
		if cmd == "shut" {
			err = shut(ctx, cfg)
			break
		}
		var g *firewall.Agent
		var keys *keyclient.Client
		if g, keys, err = guard(cfg, log.Printf); err == nil {
			go keys.Upkeep(ctx, func(f string, a ...any) { log.Printf("gate: firewall: "+f, a...) })
			err = keep(ctx, cfg, g)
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

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/mailer"
	"github.com/noainred/thedvc_kms/internal/storage"
)

func runServer(args []string) error {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath, "configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serve(ctx, cfg, nil)
}

// serve runs the key node until ctx is done. If ready is not nil it is
// closed once the listeners are up.
func serve(ctx context.Context, cfg *Config, ready chan<- struct{}) error {
	hardening := harden()
	if !hardening.MemoryLocked {
		log.Print("warning: memory is not locked; keys could reach swap. Give the service CAP_IPC_LOCK or raise its memlock limit")
	}
	if !hardening.CoreDumpsOff {
		log.Print("warning: core dumps are not disabled for this process")
	}
	for _, dir := range []string{cfg.DataDir, cfg.AuditDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	store, err := storage.Open(filepath.Join(cfg.DataDir, "kms.db"))
	if err != nil {
		return err
	}
	defer store.Close()
	auditLog, err := audit.Open(filepath.Join(cfg.AuditDir, "audit.log"))
	if err != nil {
		return err
	}
	defer auditLog.Close()
	core, err := kms.New(kms.Config{Store: store, Audit: auditLog, Region: cfg.Region})
	if err != nil {
		return err
	}
	// Whatever way this function ends, the keys leave memory first.
	defer core.Seal(kms.System)
	srv, err := api.New(core, cfg.Clients, hardening)
	if err != nil {
		return err
	}
	srv.SetVersion(version)

	// The account directory, and the mailer its codes go out through.
	var dir *account.Directory
	if cfg.Accounts != nil {
		mcfg := mailer.Config{Server: cfg.Mail.Server, TLS: cfg.Mail.TLS, CAFile: cfg.Mail.CAFile,
			From: cfg.Mail.From, Contact: cfg.Mail.Contact, Audit: auditLog, Logf: log.Printf,
			// Nothing is sent, and so nothing reported, before Run is
			// started below.
			Report: func(m account.Mail, state string, tries int) { dir.MailReport(m, state, tries) }}
		if cfg.Mail.Username != "" {
			login := &mailer.Password{Store: store, Keys: core, Audit: auditLog, Server: cfg.Mail.Server, Username: cfg.Mail.Username}
			mcfg.Username, mcfg.Password = cfg.Mail.Username, login.Get
			srv.SetMailLogin(login)
		}
		mails, err := mailer.New(mcfg)
		if err != nil {
			return err
		}
		dir, err = account.New(account.Config{Store: store, Audit: auditLog, Keys: core, Mail: mails,
			Domains: cfg.Accounts.Domains, ManagementNets: cfg.Accounts.nets, Issuer: cfg.Accounts.Issuer})
		if err != nil {
			return err
		}
		srv.SetAccounts(dir)
		srv.SetMailTest(func(ctx context.Context, to string) error {
			return mails.SendNow(ctx, mailer.Test(to, time.Now()))
		})
		mailCtx, stopMail := context.WithCancel(context.Background())
		defer stopMail()
		go mails.Run(mailCtx)
		log.Printf("accounts: on, for %s; mail goes through %s", strings.Join(cfg.Accounts.Domains, ", "), cfg.Mail.Server)
	} else {
		log.Print("accounts: off (no \"accounts\" in the configuration)")
	}

	adminLn, err := listenAdmin(cfg.AdminSocket)
	if err != nil {
		return err
	}
	defer os.Remove(cfg.AdminSocket)
	adminSrv := newHTTPServer(srv.LocalHandler())
	servers := []*http.Server{adminSrv}
	errc := make(chan error, 2)
	go func() { errc <- adminSrv.Serve(adminLn) }()
	log.Printf("local admin socket: %s", cfg.AdminSocket)

	if cfg.Listen != "" {
		tlsCfg, err := api.TLSConfig(cfg.TLS.Cert, cfg.TLS.Key, cfg.TLS.ClientCA)
		if err != nil {
			return err
		}
		ln, err := tls.Listen("tcp", cfg.Listen, tlsCfg)
		if err != nil {
			return err
		}
		hs := newHTTPServer(srv.NetworkHandler())
		servers = append(servers, hs)
		go func() { errc <- hs.Serve(ln) }()
		log.Printf("key API: %s (TLS 1.3, client certificates required, %d client(s) listed)", ln.Addr(), len(cfg.Clients))
	} else {
		log.Print("key API: not listening on the network (no \"listen\" in the configuration)")
	}

	st := core.Status()
	switch {
	case !st.Initialized:
		log.Print("the key node is not initialized: run \"kmsd init\"")
	default:
		log.Printf("the key node is sealed: %d of %d key shares are needed (\"kmsd unseal\")", st.Threshold, st.Shares)
	}
	if ready != nil {
		close(ready)
	}

	purge := time.NewTicker(time.Hour)
	defer purge.Stop()
	// What time does to accounts: applications run out, accounts nobody
	// activated are removed.
	var sweep <-chan time.Time
	if dir != nil {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		sweep = t.C
	}
	for {
		select {
		case <-sweep:
			if _, err := dir.Sweep(kms.System); err != nil && !errors.Is(err, kms.ErrSealed) && !errors.Is(err, kms.ErrNotInitialized) {
				log.Printf("accounts: clearing what ran out: %v", err)
			}
		case <-purge.C:
			n, err := core.PurgeDue(kms.System)
			if err != nil && !errors.Is(err, kms.ErrSealed) && !errors.Is(err, kms.ErrNotInitialized) {
				log.Printf("destroying keys that are due: %v", err)
			}
			if n > 0 {
				log.Printf("destroyed %d key(s) whose scheduled deletion time had passed", n)
			}
		case err := <-errc:
			shutdown(servers)
			return fmt.Errorf("a listener stopped: %w", err)
		case <-ctx.Done():
			log.Print("stopping")
			shutdown(servers)
			return nil
		}
	}
}

func newHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

func shutdown(servers []*http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		s.Shutdown(ctx)
	}
}

// listenAdmin opens the local admin socket, readable and writable by the
// service's own user only. A socket file left behind by a process that is
// gone is replaced; one that still answers is not.
func listenAdmin(path string) (net.Listener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
			conn.Close()
			return nil, fmt.Errorf("another key node is already serving %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

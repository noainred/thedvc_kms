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
	"github.com/noainred/thedvc_kms/internal/backup"
	"github.com/noainred/thedvc_kms/internal/daemon"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/listen"
	"github.com/noainred/thedvc_kms/internal/localsock"
	"github.com/noainred/thedvc_kms/internal/mailer"
	"github.com/noainred/thedvc_kms/internal/nodes"
	"github.com/noainred/thedvc_kms/internal/recovery"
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

// openStore is storage.Open; a test puts a failing disk in its place.
var openStore = storage.Open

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
	store, err := openStore(filepath.Join(cfg.DataDir, "kms.db"))
	if err != nil {
		return err
	}
	defer store.Close()
	auditLog, err := audit.Open(filepath.Join(cfg.AuditDir, "audit.log"))
	if err != nil {
		return err
	}
	defer auditLog.Close()
	core, err := kms.New(kms.Config{Store: store, Audit: auditLog, Region: cfg.Region, Logf: log.Printf})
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

	if cfg.Backup != nil {
		bcfg := backup.Config{Store: store, Audit: auditLog, Core: core, Conf: cfg.raw, Version: version,
			Dir: cfg.Backup.Dir, At: cfg.Backup.At, Keep: *cfg.Backup.Keep, Work: cfg.DataDir, Logf: log.Printf}
		if dir != nil {
			bcfg.Failed = dir.BackupFailed
		}
		backups, err := backup.NewRunner(bcfg)
		if err != nil {
			return err
		}
		srv.SetBackups(backups)
		backupCtx, stopBackups := context.WithCancel(context.Background())
		defer stopBackups()
		go backups.Run(backupCtx)
		log.Printf("backups: every day at %s and after a change of the keys, to %s", cfg.Backup.At, cfg.Backup.Dir)
		if backups.SameDisk() {
			log.Print("warning: the backups are on the same disk as the store; one broken disk takes both")
		}
	} else {
		log.Print("warning: backups are off (no \"backup\" in the configuration); a broken disk would take the keys and everything encrypted with them")
	}

	// The certificates of the other nodes, if this key node issues them.
	var ring *nodes.Directory
	if len(cfg.TLS.Names) != 0 {
		tell, stop := nodeTeller(dir)
		defer stop()
		listed := map[string]bool{}
		for _, c := range cfg.Clients {
			listed[c.Name] = true
		}
		ring, err = nodes.New(nodes.Config{Store: store, Audit: auditLog, Keys: core, Names: cfg.TLS.Names,
			Listed: func(name string) bool { return listed[name] }, Tell: tell, Logf: log.Printf})
		if err != nil {
			return fmt.Errorf("configuration: tls.names: %w", err)
		}
		srv.SetNodes(ring)
	}

	// The way to a recovery server, if one is set. The backups of before
	// have to do with it only in that a whole copy is one.
	tellStandby, stopTelling := standbyTeller(dir)
	defer stopTelling()
	whole := backup.Config{Store: store, Audit: auditLog, Core: core, Conf: cfg.raw, Version: version, Now: time.Now}
	away, err := recovery.New(recovery.Config{Store: store, Audit: auditLog, Core: core, Version: version, Mark: string(cfg.raw), Work: cfg.DataDir, Tell: tellStandby, Logf: log.Printf,
		Whole: func(path string) (recovery.Whole, error) {
			m, err := backup.Whole(path, whole)
			return recovery.Whole{Made: m.Created, Set: m.Set, Seq: m.AuditSeq, Stream: m.Stream}, err
		}})
	if err != nil {
		return err
	}
	srv.SetRecovery(away)
	awayCtx, stopAway := context.WithCancel(context.Background())
	awayDone := make(chan struct{})
	go func() { defer close(awayDone); away.Run(awayCtx) }()
	// Sealed before that ends, so that the recovery server hears of it too.
	defer func() { core.Seal(kms.System); stopAway(); <-awayDone }()

	adminLn, err := localsock.Listen(cfg.AdminSocket)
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
		how := "certificates of the company's CA"
		var tlsCfg *tls.Config
		if ring != nil {
			how, tlsCfg = "certificates this key node issues", ring.TLS()
		} else if tlsCfg, err = api.TLSConfig(cfg.TLS.Cert, cfg.TLS.Key, cfg.TLS.ClientCA); err != nil {
			return err
		}
		raw, err := net.Listen("tcp", cfg.Listen)
		if err != nil {
			return err
		}
		// A page server has 32 requests here at the most, and a gate node
		// has two services: twice that from one address, and room for it
		// in what is counted before anyone has shown a certificate.
		door := &listen.Door{PerAddr: 2 * listen.PerAddr, Logf: func(f string, a ...any) { log.Printf("key API: "+f, a...) }}
		ln := tls.NewListener(door.Wrap(raw), tlsCfg)
		hs := newHTTPServer(srv.NetworkHandler())
		hs.ConnContext = listen.Context
		hs.ErrorLog = listen.Quiet(func(f string, a ...any) { log.Printf("key API: "+f, a...) })
		if ring != nil {
			hs.TLSNextProto = ring.Protocols()
		}
		servers = append(servers, hs)
		go func() { errc <- hs.Serve(ln) }()
		log.Printf("key API: %s (TLS 1.3, %s, %d client(s) listed)", ln.Addr(), how, len(cfg.Clients))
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
	// Sealed is up: people can come with their shares.
	daemon.Notify("READY=1")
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
	// What was taken out of the store and could not be scrubbed from its
	// file at once.
	scrub := time.NewTicker(time.Minute)
	defer scrub.Stop()
	// What time does to certificates.
	var look <-chan time.Time
	if ring != nil {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		look = t.C
	}
	up := false // the key node could issue certificates when it looked last
	for {
		select {
		case <-look:
			up = ring.Tick(up)
		case <-store.Doubt():
			// Started again, the key node goes by what is on the disk. Until
			// then nobody can tell, and nothing may build on a guess. It
			// comes up sealed.
			auditLog.Append(audit.Event{Actor: kms.System.Name, Action: "sys.store.in-doubt", Outcome: audit.OutcomeError,
				Detail: map[string]string{"error": storage.ErrInDoubt.Error()}})
			shutdown(servers)
			return storage.ErrInDoubt
		case <-scrub.C:
			if err := store.Scrub(); err != nil {
				log.Printf("what was removed is still in the store's file, encrypted: %v", err)
			}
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
			daemon.Notify("STOPPING=1")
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

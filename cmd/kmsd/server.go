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
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/backup"
	"github.com/noainred/thedvc_kms/internal/cluster"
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

// keyNode is a key node that runs: what it has whether it works or follows
// another one.
type keyNode struct {
	cfg       *Config
	hardening api.Hardening
	store     *storage.Store
	audit     *audit.Log
	core      *kms.Core
	ctx       context.Context // done when the program is to stop
	local     atomic.Pointer[http.Handler]
	begun     atomic.Pointer[chan struct{}] // closed once local is not only an excuse
	up        func()                        // people can come with their shares
	ctl       *clusterCtl
	torn      string     // the last line of the audit log, if it was not complete
	backing   sync.Mutex // held while a backup is made, however often the lead comes and goes
}

// during runs something until the function it returns is called, which waits
// for its end.
func during(run func(context.Context)) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); run(ctx) }()
	return func() { cancel(); <-done }
}

// answers says who answers on the local admin socket from now on.
func (k *keyNode) answers(h http.Handler) {
	k.local.Store(&h)
	if c := k.begun.Swap(nil); c != nil {
		close(*c)
	}
}

// excuses answers on that socket while the key node becomes something else.
func (k *keyNode) excuses() {
	h := http.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":"the key node is starting"}`, http.StatusServiceUnavailable)
	}))
	c := make(chan struct{})
	k.begun.Store(&c)
	k.local.Store(&h)
}

// serve runs the key node until ctx is done. If ready is not nil it is
// closed once the listeners are up.
func serve(ctx context.Context, cfg *Config, ready chan<- struct{}) error {
	k := &keyNode{cfg: cfg, hardening: harden(), ctx: ctx}
	k.up = sync.OnceFunc(func() {
		daemon.Notify("READY=1")
		if ready != nil {
			close(ready)
		}
	})
	if !k.hardening.MemoryLocked {
		log.Print("warning: memory is not locked; keys could reach swap. Give the service CAP_IPC_LOCK or raise its memlock limit")
	}
	if !k.hardening.CoreDumpsOff {
		log.Print("warning: core dumps are not disabled for this process")
	}
	for _, dir := range []string{cfg.DataDir, cfg.AuditDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	member, err := cluster.In(cfg.DataDir)
	if err != nil {
		return err
	}
	if member && cfg.Cluster == nil {
		// By itself it would become a second original.
		return errors.New("this key node is in a cluster, and its configuration has no \"cluster\" part; it does not run by itself")
	}
	if k.store, err = openStore(filepath.Join(cfg.DataDir, "kms.db")); err != nil {
		return err
	}
	defer k.store.Close()
	path := filepath.Join(cfg.AuditDir, "audit.log")
	if member {
		if k.audit, k.torn, err = audit.OpenShared(path); k.torn != "" {
			log.Printf("the last line of the audit log was not complete; it is kept as %s and comes again from the others", k.torn)
		}
	} else {
		k.audit, err = audit.Open(path)
	}
	if err != nil {
		return err
	}
	defer k.audit.Close()
	if member {
		// Not a line before it has its part: the others would not have it.
		cluster.Hold(k.store, k.audit)
	}
	if k.core, err = kms.New(kms.Config{Store: k.store, Audit: k.audit, Region: cfg.Region, Logf: log.Printf}); err != nil {
		return err
	}
	// Whatever way this function ends, the keys leave memory first.
	defer k.core.Seal(kms.System)
	if cfg.Cluster != nil {
		k.ctl = newClusterCtl(k)
	}

	adminLn, err := localsock.Listen(cfg.AdminSocket)
	if err != nil {
		return err
	}
	defer os.Remove(cfg.AdminSocket)
	k.excuses()
	adminSrv := newHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { (*k.local.Load()).ServeHTTP(w, r) }))
	errc := make(chan error, 1)
	go func() { errc <- adminSrv.Serve(adminLn) }()
	defer shutdown([]*http.Server{adminSrv})
	log.Printf("local admin socket: %s", cfg.AdminSocket)

	for {
		if member, err = cluster.In(cfg.DataDir); err != nil {
			return err
		}
		run, end := context.WithCancel(ctx)
		done := make(chan error, 1)
		if member {
			go func() { done <- k.ctl.run(run) }()
		} else {
			go func() { done <- k.work(run, "") }()
		}
		var turn <-chan *turning
		if k.ctl != nil {
			turn = k.ctl.turn
		}
		select {
		case err := <-done:
			end()
			return err
		case <-k.store.Doubt():
			// Started again, the key node goes by what is on the disk. Until
			// then nobody can tell, and nothing may build on a guess. It
			// comes up sealed.
			k.audit.Append(audit.Event{Actor: kms.System.Name, Action: "sys.store.in-doubt", Outcome: audit.OutcomeError,
				Detail: map[string]string{"error": storage.ErrInDoubt.Error()}})
			end()
			<-done
			return storage.ErrInDoubt
		case err := <-errc:
			end()
			<-done
			return fmt.Errorf("a listener stopped: %w", err)
		case t := <-turn:
			// It becomes one of several.
			end()
			<-done
			k.excuses()
			t.begun = *k.begun.Load()
			t.err = t.do()
			close(t.done)
		}
	}
}

// newServer returns what answers requests, without the parts that only a
// key node that works has.
func (k *keyNode) newServer() (*api.Server, error) {
	srv, err := api.New(k.core, k.cfg.Clients, k.hardening)
	if err != nil {
		return nil, err
	}
	srv.SetVersion(version)
	if k.ctl != nil {
		srv.SetCluster(k.ctl)
	}
	return srv, nil
}

// work does what a key node is for until ctx is done: it is the only one,
// or it leads. anew, if not empty, is why nothing goes on that another one
// has begun.
func (k *keyNode) work(ctx context.Context, anew string) error {
	cfg, store, auditLog, core := k.cfg, k.store, k.audit, k.core
	srv, err := k.newServer()
	if err != nil {
		return err
	}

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
		defer during(mails.Run)()
		log.Printf("accounts: on, for %s; mail goes through %s", strings.Join(cfg.Accounts.Domains, ", "), cfg.Mail.Server)
	} else {
		log.Print("accounts: off (no \"accounts\" in the configuration)")
	}

	if cfg.Backup != nil {
		bcfg := backup.Config{Store: store, Audit: auditLog, Core: core, Conf: cfg.raw, Version: version,
			Dir: cfg.Backup.Dir, At: cfg.Backup.At, Keep: *cfg.Backup.Keep, Work: cfg.DataDir, Logf: log.Printf, Busy: &k.backing}
		if dir != nil {
			bcfg.Failed = dir.BackupFailed
		}
		backups, err := backup.NewRunner(bcfg)
		if err != nil {
			return err
		}
		srv.SetBackups(backups)
		backupCtx, stopBackups := context.WithCancel(context.Background())
		defer stopBackups() // one that goes on is not waited for: its disk may have stopped answering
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
	away, err := recovery.New(recovery.Config{Anew: anew, Store: store, Audit: auditLog, Core: core, Version: version, Mark: string(cfg.raw), Work: cfg.DataDir, Tell: tellStandby, Logf: log.Printf,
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
	defer func() {
		if k.ctx.Err() != nil {
			// Sealed before that ends, so that the recovery server hears of
			// it too.
			core.Seal(kms.System)
		}
		stopAway()
		<-awayDone
		store.SetConfirmer(nil)
		store.SetNotify(nil)
		auditLog.SetNotify(nil)
	}()

	if k.ctl != nil {
		stop := k.ctl.tell(dir)
		defer stop()
	}

	var servers []*http.Server
	errc := make(chan error, 1)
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
	k.answers(srv.LocalHandler())
	k.up()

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
			if k.ctx.Err() != nil {
				log.Print("stopping")
				daemon.Notify("STOPPING=1")
			}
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

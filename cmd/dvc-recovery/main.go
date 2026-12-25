// Command dvc-recovery is a recovery server of the DVC Gate KMS. It keeps,
// on a server of its own, every change and every entry of the audit log of
// a key node as it happens. When the key node is gone, another one is put
// together from that with "kmsd restore".
//
// It holds no key: all it has is encrypted, and takes the key shares to
// open. Nothing can be read from it or deleted on it over the network.
//
//	dvc-recovery server            take what the key node sends
//	dvc-recovery check             read the configuration, and stop
//	dvc-recovery pair              make a code to pair a key node with
//	dvc-recovery status            show who sends, and what is here
//	dvc-recovery export FILE       write what a key node is restored from
//	dvc-recovery verify            read everything that is here and check it
//	dvc-recovery version
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/noainred/thedvc_kms/internal/become"
	"github.com/noainred/thedvc_kms/internal/daemon"
	"github.com/noainred/thedvc_kms/internal/depot"
	"github.com/noainred/thedvc_kms/internal/localsock"
)

var version = "dev"

const defaultConfigPath = "/etc/dvc-recovery/dvc-recovery.json"

// Config is the configuration file. There is no secret in it.
type Config struct {
	// Name is what people know this server by. The key node shows it.
	Name string `json:"name"`
	// Listen is where the key node reaches it, as [host]:port.
	Listen string `json:"listen"`
	// Dir is where everything is kept, the key of this server as well.
	Dir string `json:"dir"`
	// KeepDays is how many days one can go back. 0 keeps everything.
	KeepDays *int `json:"keep_days,omitempty"`
	// MinFreeMiB stays free on the disk: with less, nothing is taken.
	MinFreeMiB *int64 `json:"min_free_mib,omitempty"`
	// StatusSocket is where the installer asks which version is running.
	StatusSocket string `json:"status_socket,omitempty"`
}

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$`)

func loadConfig(path string) (*Config, error) {
	var cfg Config
	if err := daemon.Read(path, &cfg); err != nil {
		return nil, err
	}
	if err := daemon.Required(map[string]string{"name": cfg.Name, "listen": cfg.Listen, "dir": cfg.Dir}); err != nil {
		return nil, err
	}
	if !nameRE.MatchString(cfg.Name) {
		return nil, errors.New("configuration: name takes letters, digits, dots and hyphens, 63 at most")
	}
	port, err := daemon.Port("listen", cfg.Listen)
	if err != nil {
		return nil, err
	}
	if _, err := strconv.ParseUint(port, 10, 16); err != nil {
		return nil, errors.New("configuration: listen takes the port as a number")
	}
	if cfg.KeepDays == nil {
		n := int(depot.DefaultKeep / (24 * time.Hour))
		cfg.KeepDays = &n
	}
	if *cfg.KeepDays < 0 || *cfg.KeepDays > 36500 {
		return nil, errors.New("configuration: keep_days is a number of days, or 0 to keep everything")
	}
	if cfg.MinFreeMiB == nil {
		n := int64(depot.DefaultMinFree >> 20)
		cfg.MinFreeMiB = &n
	}
	if *cfg.MinFreeMiB < 100 {
		return nil, errors.New("configuration: min_free_mib has to be 100 or more: a full disk stops more than this server")
	}
	return &cfg, errors.Join(daemon.Local("dir", cfg.Dir), daemon.Local("status_socket", cfg.StatusSocket))
}

// serve takes what the key node sends until ctx is done. If ready is not
// nil it gets the address it listens on once it does.
func serve(ctx context.Context, cfg *Config, ready chan<- string) error {
	own, err := depot.LoadOwn(cfg.Dir, cfg.Name)
	if err != nil {
		return err
	}
	d, err := depot.Open(depot.Config{Dir: cfg.Dir, Keep: time.Duration(*cfg.KeepDays) * 24 * time.Hour, MinFree: *cfg.MinFreeMiB << 20, Logf: log.Printf})
	if err != nil {
		return err
	}
	defer d.Close()
	srv, err := depot.NewServer(d, own, cfg.Name)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	errc := make(chan error, 2)
	if cfg.StatusSocket != "" {
		sock, err := localsock.Listen(cfg.StatusSocket)
		if err != nil {
			ln.Close()
			return err
		}
		st := &http.Server{Handler: daemon.VersionStatus(version), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, MaxHeaderBytes: 4 << 10}
		go func() { errc <- st.Serve(sock) }()
		defer st.Close()
	}
	go func() { errc <- srv.Serve(ctx, ln) }()
	log.Printf("recovery server %s %s: on %s (TLS 1.3), keeps it in %s for %d days", cfg.Name, version, ln.Addr(), cfg.Dir, *cfg.KeepDays)
	if p := srv.Peer(); p != nil {
		log.Printf("the key node is that of region %q, paired on %s", p.Name, p.Paired.Format(time.RFC3339))
	} else {
		log.Print("no key node is paired with this server yet: run \"dvc-recovery pair\"")
	}
	daemon.Notify("READY=1")
	if ready != nil {
		ready <- ln.Addr().String()
	}
	err = <-errc
	daemon.Notify("STOPPING=1")
	return err
}

func pair(cfg *Config, out io.Writer) error {
	own, err := depot.LoadOwn(cfg.Dir, cfg.Name)
	if err != nil {
		return err
	}
	was, err := depot.ReadPeer(cfg.Dir)
	if err != nil {
		return err
	}
	code, until, err := depot.NewPairing(cfg.Dir, own, time.Now())
	if err != nil {
		return err
	}
	_, port, _ := net.SplitHostPort(cfg.Listen)
	fmt.Fprintf(out, `
%s

On the key node, run

  kmsd recovery set %s:%s

with the address the key node reaches this server by, and type this code. It
works once, until %s, and is not shown again.
`, code, cfg.Name, port, until.Local().Format("15:04"))
	if was != nil {
		fmt.Fprintf(out, "\ncareful: this server is paired with the key node in region %q since %s. When the\ncode is used, that one is not let in any more. What it sent stays here.\n", was.Name, was.Paired.Local().Format("2006-01-02 15:04"))
	}
	return nil
}

func when(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

func status(cfg *Config, out io.Writer) error {
	peer, err := depot.ReadPeer(cfg.Dir)
	if err != nil {
		return err
	}
	all, bad, err := depot.Copies(cfg.Dir)
	if err != nil {
		return err
	}
	for _, u := range bad {
		fmt.Fprintf(out, "careful: something here cannot be read: %v\n", u)
	}
	if peer == nil {
		fmt.Fprintln(out, "No key node is paired with this server yet (\"dvc-recovery pair\").")
	} else {
		fmt.Fprintf(out, "Paired with the key node in region %q since %s.\n", peer.Name, when(peer.Paired))
	}
	if len(all) == 0 {
		fmt.Fprintln(out, "There is no whole copy of a key node here yet: nothing can be restored.")
		return nil
	}
	return list(out, all)
}

func list(out io.Writer, all []depot.Held) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "WHOLE COPY OF\tMiB\tWHAT CAME AFTER IT, UNTIL\tKEY SHARES\tSTREAM")
	for _, h := range all {
		id := h.Stream[:8]
		if h.Goes {
			id += " (goes on)"
		}
		fmt.Fprintf(w, "%s\t%.1f\t%s\t%s\t%s\n", when(h.Received), float64(h.Size)/(1<<20), when(h.Until), h.Set, id)
	}
	return w.Flush()
}

// export makes the file with the rights of whoever runs this, and has it
// filled with those of the service: nothing in its directory is followed by
// root.
func export(cfg *Config, cfgPath, path string, w wanted, out io.Writer) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if err = errors.Join(err, f.Close()); err != nil {
			os.Remove(path)
		}
	}()
	cmd := exec.Command("/proc/self/exe", exportInto, "-config", cfgPath, "-before", w.before, "-stream", w.stream, "-to-damage="+strconv.FormatBool(w.toDamage), path)
	switch handed, err := become.Hand(cmd, cfg.Dir); {
	case err != nil:
		return err
	case !handed:
		return fill(f, cfg, path, w, out)
	}
	var said bytes.Buffer
	cmd.Stdout, cmd.Stderr, cmd.ExtraFiles = out, &said, []*os.File{f}
	if err := cmd.Run(); err != nil {
		if text := strings.TrimPrefix(strings.TrimSpace(said.String()), "dvc-recovery: "); text != "" {
			return errors.New(text)
		}
		return err
	}
	return nil
}

// exportInto is what export starts, for itself only: it fills the file that
// is open as number 3.
const exportInto = "export-into"

// wanted is what was asked for.
type wanted struct {
	before, stream string
	toDamage       bool
}

func fill(f *os.File, cfg *Config, path string, w wanted, out io.Writer) (err error) {
	p := depot.Pick{ToDamage: w.toDamage}
	if w.before != "" {
		if p.Until, err = parseTime(w.before); err != nil {
			return err
		}
	}
	if id := w.stream; id != "" {
		all, _, err := depot.Copies(cfg.Dir)
		if err != nil {
			return err
		}
		full := ""
		for _, h := range all {
			if strings.HasPrefix(h.Stream, id) {
				if full != "" && full != h.Stream {
					return fmt.Errorf("more than one stream begins with %q", id)
				}
				full = h.Stream
			}
		}
		if full == "" {
			return fmt.Errorf("no stream with a whole copy begins with %q", id)
		}
		p.Stream = full
	}
	x, err := depot.Export(f, cfg.Dir, p)
	if errors.Is(err, depot.ErrDamaged) {
		return fmt.Errorf("%w. With -to-damage, what came before that is given out", err)
	}
	if err = errors.Join(err, f.Sync()); err != nil {
		return err
	}
	last := x.Last
	if last.IsZero() {
		last = x.Received
	}
	fmt.Fprintf(out, `%s holds the key node as it was at %s:
the whole copy that came at %s, %d changes and %d entries of the
audit log after it. It opens with the key shares of the set %s.

Take it to the server that is to be the key node, and run

  kmsd restore %s
`, path, when(last), when(x.Received), x.Changes, x.Entries, x.Set, filepath.Base(path))
	if x.Damage != nil {
		fmt.Fprintf(out, "\ncareful: this is not everything. What came after that is damaged: %v\n", x.Damage)
	}
	if x.Newer != "" {
		fmt.Fprintf(out, "\ncareful: this is not the last that came. The key node began the stream %s after it,\nof which there is no whole copy yet, so that nothing can be restored from it. Compare\nwith the audit log of the key node, if there is anything left of that.\n", x.Newer[:min(8, len(x.Newer))])
	}
	return nil
}

// parseTime reads a time as people write it, by the clock of this server.
func parseTime(s string) (time.Time, error) {
	for _, form := range []string{"2006-01-02 15:04:05", "2006-01-02 15:04", "2006-01-02T15:04:05"} {
		if t, err := time.ParseInLocation(form, s, time.Local); err == nil {
			return t, nil
		}
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("%q is not a time such as \"2026-12-25 14:30\"", s)
}

func usage() {
	fmt.Fprint(os.Stderr, `dvc-recovery keeps what a key node of the DVC Gate KMS sends it, as it happens,
to put another key node together from.

  dvc-recovery server    take what the key node sends
  dvc-recovery check     read the configuration, and stop
  dvc-recovery pair      make a code to pair a key node with this server
  dvc-recovery status    show who sends, and what is here
  dvc-recovery export [-before TIME] [-stream ID] [-to-damage] FILE
                         write what "kmsd restore" puts a key node back from:
                         the last of everything, or what was here at a time
                         such as "2026-12-25 14:30". When something is damaged
                         nothing is written, unless -to-damage asks for what
                         came before that
  dvc-recovery verify    read everything that is here and check it
  dvc-recovery version

All take -config FILE. The default is `+defaultConfigPath+`.
`)
}

func run(cmd string, args []string, out io.Writer) error {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.Usage = usage
	cfgPath := fs.String("config", defaultConfigPath, "")
	var w wanted
	words := 0
	if cmd == "export" || cmd == exportInto {
		fs.StringVar(&w.before, "before", "", "")
		fs.StringVar(&w.stream, "stream", "", "")
		fs.BoolVar(&w.toDamage, "to-damage", false, "")
		words = 1
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != words {
		usage()
		return errors.New("wrong number of arguments")
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	switch cmd {
	case "server":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return serve(ctx, cfg, nil)
	case "check":
		fmt.Fprintf(out, "The configuration can be read. This is %s, on %s, keeping %d days in %s.\n", cfg.Name, cfg.Listen, *cfg.KeepDays, cfg.Dir)
		return nil
	case "export":
		return export(cfg, *cfgPath, fs.Arg(0), w, out)
	case exportInto:
		return fill(os.NewFile(3, fs.Arg(0)), cfg, fs.Arg(0), w, out)
	}
	// What these write belongs to the service.
	if err := become.Owner(cfg.Dir, false); err != nil {
		return err
	}
	switch cmd {
	case "pair":
		return pair(cfg, out)
	case "status":
		return status(cfg, out)
	default: // verify
		all, err := depot.Check(cfg.Dir)
		if e := list(out, all); e != nil {
			return e
		}
		if err != nil {
			return err
		}
		fmt.Fprintln(out, "\nEverything is as it came. Whether it opens shows only with the key shares:\n\"kmsd restore -check\" tries a file of \"dvc-recovery export\" without changing anything.")
		return nil
	}
}

func main() {
	log.SetFlags(log.LstdFlags | log.LUTC)
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch cmd := os.Args[1]; cmd {
	case "version":
		fmt.Println(version)
	case "server", "check", "pair", "status", "export", exportInto, "verify":
		err = run(cmd, os.Args[2:], os.Stdout)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "dvc-recovery:", err)
		os.Exit(1)
	}
}

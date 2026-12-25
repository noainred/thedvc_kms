// Package service is what the programs of a portal and a gate node have
// in common around their pages: reading a configuration file, serving
// over TLS, telling the service manager how they are, and telling the
// installer which version is running.
package service

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/keyclient"
	"github.com/noainred/thedvc_kms/internal/listen"
	"github.com/noainred/thedvc_kms/internal/localsock"
	"github.com/noainred/thedvc_kms/internal/web"
)

// TLS names the files of a certificate.
type TLS struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

// KeyAPI is the key node and a certificate for it.
type KeyAPI struct {
	Address string `json:"address"`
	// Identity is the file this node keeps the certificate in that the key
	// node issued to it. "enroll" makes it and the service renews it.
	Identity string `json:"identity,omitempty"`
	// CA, Cert and Key are in its place where the company's own CA
	// certifies the nodes.
	CA   string `json:"ca,omitempty"`
	Cert string `json:"cert,omitempty"`
	Key  string `json:"key,omitempty"`
}

// Check refuses settings that name no certificate, or two. name is what
// they are called in the file.
func (k KeyAPI) Check(name string) error {
	if k.Identity == "" {
		return Required(map[string]string{name + ".identity (or ca, cert and key)": k.Cert + k.Key + k.CA, name + ".ca": k.CA, name + ".cert": k.Cert, name + ".key": k.Key})
	}
	if k.CA+k.Cert+k.Key != "" {
		return fmt.Errorf("configuration: %s has either identity, for a certificate the key node issues, or ca, cert and key, for the company's own; not both", name)
	}
	return Local(name+".identity", k.Identity)
}

// Private refuses a private key that others on the server can read. The
// file of an identity is looked at when it is opened.
func (k KeyAPI) Private(name string) error {
	if k.Identity != "" {
		return nil
	}
	return Private(map[string]string{name + ".key": k.Key})
}

// Client makes the client that asks the key node.
func (k KeyAPI) Client() (*keyclient.Client, error) {
	return keyclient.New(keyclient.Config{Address: k.Address, Identity: k.Identity, CAFile: k.CA, CertFile: k.Cert, KeyFile: k.Key})
}

// Read reads a configuration file: one JSON value with no setting that
// cfg does not know, so that a typing mistake does not pass unseen.
func Read(path string, cfg any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(cfg); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if dec.More() {
		return fmt.Errorf("%s: more than one value", path)
	}
	return nil
}

func inOrder(m map[string]string) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Required refuses a setting that is empty.
func Required(settings map[string]string) error {
	for _, name := range inOrder(settings) {
		if strings.TrimSpace(settings[name]) == "" {
			return fmt.Errorf("configuration: %s is required", name)
		}
	}
	return nil
}

// Private refuses a private key that others on the server can read.
func Private(files map[string]string) error {
	for _, name := range inOrder(files) {
		st, err := os.Stat(files[name])
		if err != nil {
			return fmt.Errorf("configuration: %s: %w", name, err)
		}
		if st.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("configuration: %s (%s) can be read by others (mode %04o); make it 0600 or 0400", name, files[name], st.Mode().Perm())
		}
	}
	return nil
}

// Port returns the port of a listen address, which has to name one.
func Port(name, listen string) (string, error) {
	_, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" || port == "0" {
		return "", fmt.Errorf("configuration: %s must be [host]:port, not %q", name, listen)
	}
	return port, nil
}

// Local refuses a socket path that is not absolute. An empty one is no
// socket.
func Local(name, path string) error {
	if path != "" && !filepath.IsAbs(path) {
		return fmt.Errorf("configuration: %s must be an absolute path", name)
	}
	return nil
}

// Pages is one server of pages.
type Pages struct {
	Name    string // for the log
	Version string
	Listen  string
	Handler http.Handler
	TLS     *tls.Config
	// Admit, if there is one, is asked about the address of every new
	// connection. An error is a no: nothing is read from it.
	Admit func(ctx context.Context, from netip.Addr) error
	// Status is a local socket on which the installer asks which version
	// is running. Empty means none.
	Status string
	// Ready gets the address the server listens on once it does.
	Ready func(addr string)
}

// Serve runs the server until ctx is done.
func (p Pages) Serve(ctx context.Context) error {
	locked, noCore := web.Harden()
	if !locked {
		log.Print("warning: memory is not locked; a password in a request could reach swap. Give the service CAP_IPC_LOCK or raise its memlock limit")
	}
	if !noCore {
		log.Print("warning: core dumps are not disabled for this process")
	}
	raw, err := net.Listen("tcp", p.Listen)
	if err != nil {
		return err
	}
	// Who may connect is settled first, then TLS, then the pages.
	door := &listen.Door{Admit: p.Admit, Logf: func(f string, a ...any) { log.Printf(p.Name+": "+f, a...) }}
	ln := tls.NewListener(door.Wrap(raw), p.TLS)
	servers := map[*http.Server]net.Listener{{
		Handler:           p.Handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ConnContext:       listen.Context,
		// Handshake noise from scanners is not worth a line each; what
		// the pages serve, they log themselves.
		ErrorLog: log.New(io.Discard, "", 0),
	}: ln}
	if p.Status != "" {
		sock, err := localsock.Listen(p.Status)
		if err != nil {
			ln.Close()
			return err
		}
		servers[&http.Server{Handler: status(p.Version), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, MaxHeaderBytes: 4 << 10}] = sock
	}
	errc := make(chan error, len(servers))
	for srv, l := range servers {
		go func() { errc <- srv.Serve(l) }()
	}
	log.Printf("%s %s: serving on %s (TLS 1.3)", p.Name, p.Version, ln.Addr())
	Notify("READY=1")
	if p.Ready != nil {
		p.Ready(ln.Addr().String())
	}
	select {
	case err = <-errc:
	case <-ctx.Done():
	}
	Notify("STOPPING=1")
	stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for srv := range servers {
		if srv.Shutdown(stop) != nil {
			srv.Close()
		}
	}
	if err == nil {
		log.Printf("%s: stopped", p.Name)
	}
	return err
}

// status answers with the version, in the form the key node's own local
// socket has, and with nothing else.
func status(version string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/sys/status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"version": version})
	})
	return mux
}

// Notify tells systemd how the service is ("READY=1", "WATCHDOG=1"). Run
// without systemd it does nothing. A message that does not arrive is not
// worth stopping for: systemd acts on what it does not hear.
func Notify(state string) {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return
	}
	if path[0] == '@' {
		path = "\x00" + path[1:]
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return
	}
	defer conn.Close()
	conn.Write([]byte(state))
}

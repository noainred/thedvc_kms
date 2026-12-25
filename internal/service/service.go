// Package service is what the programs of a portal and a gate node have
// in common around their pages: the key node they ask, and serving over TLS.
package service

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/daemon"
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
	Address string `json:"address,omitempty"`
	// Addresses are in its place where several key nodes work as one.
	Addresses []string `json:"addresses,omitempty"`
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
	if (k.Address == "") == (len(k.Addresses) == 0) {
		return fmt.Errorf("configuration: %s has either address, or addresses where several key nodes work as one", name)
	}
	if k.Identity == "" {
		return daemon.Required(map[string]string{name + ".identity (or ca, cert and key)": k.Cert + k.Key + k.CA, name + ".ca": k.CA, name + ".cert": k.Cert, name + ".key": k.Key})
	}
	if k.CA+k.Cert+k.Key != "" {
		return fmt.Errorf("configuration: %s has either identity, for a certificate the key node issues, or ca, cert and key, for the company's own; not both", name)
	}
	return daemon.Local(name+".identity", k.Identity)
}

// Where says where the key node is, for the log.
func (k KeyAPI) Where() string {
	return strings.Join(k.all(), ", ")
}

func (k KeyAPI) all() []string {
	if k.Address != "" {
		return []string{k.Address}
	}
	return k.Addresses
}

// Private refuses a private key that others on the server can read. The
// file of an identity is looked at when it is opened.
func (k KeyAPI) Private(name string) error {
	if k.Identity != "" {
		return nil
	}
	return daemon.Private(map[string]string{name + ".key": k.Key})
}

// Client makes the client that asks the key node.
func (k KeyAPI) Client() (*keyclient.Client, error) {
	return keyclient.New(keyclient.Config{Address: k.Address, Addresses: k.Addresses, Identity: k.Identity, CAFile: k.CA, CertFile: k.Cert, KeyFile: k.Key})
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
		servers[&http.Server{Handler: daemon.VersionStatus(p.Version), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, MaxHeaderBytes: 4 << 10}] = sock
	}
	errc := make(chan error, len(servers))
	for srv, l := range servers {
		go func() { errc <- srv.Serve(l) }()
	}
	log.Printf("%s %s: serving on %s (TLS 1.3)", p.Name, p.Version, ln.Addr())
	daemon.Notify("READY=1")
	if p.Ready != nil {
		p.Ready(ln.Addr().String())
	}
	select {
	case err = <-errc:
	case <-ctx.Done():
	}
	daemon.Notify("STOPPING=1")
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

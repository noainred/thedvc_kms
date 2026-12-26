package kmstest

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/identity"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/nodes"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// StartIssuing is Start for a key node that certifies its callers itself.
// Its node CA is installed; no node is enrolled.
func StartIssuing(t *testing.T, clients ...api.Client) *Node {
	t.Helper()
	return start(t, true, clients)
}

// issuing makes the directory of the nodes. It goes by the time it is: the
// certificates are checked by programs that know no other.
func (n *Node) issuing(store *storage.Store, log *audit.Log, clients []api.Client) {
	n.t.Helper()
	var err error
	n.Nodes, err = nodes.New(nodes.Config{Store: store, Audit: log, Keys: n.Core, Names: []string{"127.0.0.1"}, Logf: n.t.Logf,
		Listed: func(name string) bool {
			for _, c := range clients {
				if c.Name == name {
					return true
				}
			}
			return false
		},
		Tell: func(a kms.Actor, e nodes.Notice) {
			go n.Directory.NodeEvent(a, account.NodeNotice{What: e.What, Node: e.Node, Reason: e.Reason, By: e.By, At: e.At, Until: e.Until})
		}})
	if err != nil {
		n.t.Fatal(err)
	}
	req, _, err := n.Nodes.Request(Admin, false)
	if err != nil {
		n.t.Fatal(err)
	}
	root, err := os.ReadFile(n.CAFile)
	if err != nil {
		n.t.Fatal(err)
	}
	if _, err := n.Nodes.Install(Admin, n.SignCA(req), root, false, ""); err != nil {
		n.t.Fatal(err)
	}
}

// SignCA signs a request of the node CA with the CA of this key node.
func (n *Node) SignCA(request []byte) []byte {
	n.t.Helper()
	b, _ := pem.Decode(request)
	req, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		n.t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	if err != nil {
		n.t.Fatal(err)
	}
	// Each is newer than the one before, however fast they come: a node
	// takes the certificate of its CA only from a newer one.
	n.signed++
	from := time.Now().Add(-time.Hour + time.Duration(n.signed)*time.Minute)
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: req.Subject, NotBefore: from, NotAfter: time.Now().AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, n.caCert, req.PublicKey, n.caKey)
	if err != nil {
		n.t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// Enroll makes the file of a node's certificate in a new directory, as
// the enroll command of its program does, and returns its path.
func (n *Node) Enroll(name string) string {
	n.t.Helper()
	path := filepath.Join(n.t.TempDir(), "node.pem")
	n.EnrollAt(name, path)
	return path
}

// EnrollAt is Enroll for a given path.
func (n *Node) EnrollAt(name, path string) {
	n.t.Helper()
	code, _, err := n.Nodes.NewCode(Admin, name, "test", "")
	if err != nil {
		n.t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	if _, _, err := (identity.Enrolment{Addresses: []string{n.Addr}, Code: code.String(), Path: path}).Do(ctx); err != nil {
		n.t.Fatal(err)
	}
}

// Local is what the key node's own terminal reaches.
func (n *Node) Local() http.Handler { return n.srv.LocalHandler() }

package depot

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/noainred/thedvc_kms/internal/identity"
	"github.com/noainred/thedvc_kms/internal/stream"
)

// PairFor is how long a code to pair with is good. An assumed value.
const PairFor = time.Hour

const (
	fileOwn     = "server.pem"   // the key of this server and the certificate that carries it
	filePeer    = "peer.json"    // the key node
	filePairing = "pairing.json" // a code that waits to be used
)

// Own is who a recovery server is.
type Own struct {
	Cert tls.Certificate
	Pin  [32]byte
}

// LoadOwn reads it, or makes it when it is not there yet.
func LoadOwn(dir, name string) (Own, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Own{}, err
	}
	path := filepath.Join(dir, fileOwn)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		cert, key, err := stream.NewCert(name)
		if err != nil {
			return Own{}, err
		}
		defer clear(key)
		raw = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
		raw = append(raw, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})...)
		// Under a name of its own first, and never over one that is there:
		// two commands at one time come to the same key.
		tmp := path + "." + stream.NewID()
		if err := os.WriteFile(tmp, raw, 0o600); err != nil {
			return Own{}, err
		}
		err = os.Link(tmp, path)
		os.Remove(tmp)
		if err != nil && !errors.Is(err, os.ErrExist) {
			return Own{}, err
		}
		if err := syncDir(dir); err != nil {
			return Own{}, err
		}
		if raw, err = os.ReadFile(path); err != nil {
			return Own{}, err
		}
	} else if err != nil {
		return Own{}, err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return Own{}, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return Own{}, fmt.Errorf("%s can be read by others (mode %04o); make it 0600", path, fi.Mode().Perm())
	}
	c, err := tls.X509KeyPair(raw, raw)
	if err != nil {
		return Own{}, fmt.Errorf("%s: %w", path, err)
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		return Own{}, fmt.Errorf("%s: %w", path, err)
	}
	return Own{Cert: c, Pin: stream.Pin(leaf)}, nil
}

// Peer is the key node this server takes things from.
type Peer struct {
	Key    string    `json:"key"` // SHA-256 of its public key
	Name   string    `json:"name"`
	Paired time.Time `json:"paired"`
	From   string    `json:"from"` // its address then
}

type pairing struct {
	Secret string    `json:"secret_sha256"`
	Until  time.Time `json:"until"`
}

// NewPairing makes a code. Of the secret in it only the SHA-256 is kept,
// and the code before it is void.
func NewPairing(dir string, own Own, now time.Time) (identity.PairCode, time.Time, error) {
	c := identity.PairCode{Key: own.Pin}
	if _, err := rand.Read(c.Secret[:]); err != nil {
		return c, now, err
	}
	sum := sha256.Sum256(c.Secret[:])
	until := now.UTC().Add(PairFor)
	return c, until, writeJSON(filepath.Join(dir, filePairing), pairing{hex.EncodeToString(sum[:]), until})
}

// ReadPeer returns the key node this server was paired with, or nil.
func ReadPeer(dir string) (*Peer, error) {
	var p Peer
	switch err := readJSON(filepath.Join(dir, filePeer), &p); {
	case errors.Is(err, os.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, err
	}
	if b, err := hex.DecodeString(p.Key); err != nil || len(b) != sha256.Size {
		return nil, fmt.Errorf("%s: the key in it cannot be read", filePeer)
	}
	return &p, nil
}

// door knows who may come in.
type door struct {
	dir string
	now func() time.Time

	mu   sync.Mutex
	peer *Peer
}

func (d *door) current() *Peer {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.peer
}

func (d *door) isPeer(pin [32]byte) bool {
	p := d.current()
	return p != nil && subtle.ConstantTimeCompare([]byte(p.Key), []byte(stream.PinText(pin))) == 1
}

func (d *door) open() (pairing, bool) {
	var p pairing
	if err := readJSON(filepath.Join(d.dir, filePairing), &p); err != nil {
		return p, false
	}
	now := d.now()
	return p, now.Before(p.Until) && !now.Add(PairFor).Before(p.Until)
}

// known lets the key node in, and while a code waits to be used, whoever
// may have it. What they can then do is use it.
func (d *door) known(pin [32]byte) error {
	if d.isPeer(pin) {
		return nil
	}
	if _, ok := d.open(); ok {
		return nil
	}
	return stream.ErrPeer
}

var errCode = errors.New("the code is not the one that was made last, was used already, or has run out")

// pair takes the one who has the code as the key node, in the place of the
// one before.
func (d *door) pair(pin [32]byte, secret []byte, name, from string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	p, ok := d.open()
	sum := sha256.Sum256(secret)
	if !ok || subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(p.Secret)) != 1 {
		return errCode
	}
	// Good once: it is gone before it does anything.
	if err := errors.Join(os.Remove(filepath.Join(d.dir, filePairing)), syncDir(d.dir)); err != nil {
		return err
	}
	peer := &Peer{Key: stream.PinText(pin), Name: name, Paired: d.now().UTC(), From: from}
	if err := writeJSON(filepath.Join(d.dir, filePeer), peer); err != nil {
		return err
	}
	d.peer = peer
	return nil
}

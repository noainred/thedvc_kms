package stream

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"time"
)

// The key node and the recovery server know each other by their public
// keys, exchanged once with a code, and by nothing else. There is no CA
// between them: the recovery server is for the day the key node and its CA
// are gone. A certificate is only what TLS carries the key in.

// Paths of the recovery server. The key node connects, never the other way
// round. There is nothing to read back but State, and nothing to delete.
const (
	PathPair    = "/v1/pair"             // POST PairRequest: PairAnswer
	PathState   = "/v1/state"            // GET: State
	PathStreams = "/v1/streams"          // POST Begin: State
	PathFrames  = "/v1/frames"           // POST ?stream=ID, frames: State
	PathCopies  = "/v1/copies"           // POST ?stream=ID: CopyBegun; PUT ?stream=ID&copy=ID&offset=N, bytes
	PathCopied  = "/v1/copies/completed" // POST ?stream=ID&copy=ID, Copy: State
)

// Piece is how much of a whole copy goes in one request.
const Piece = 4 << 20

// PairRequest is what the key node says first, with the secret of the code.
// It has shown its own key by then, in the handshake.
type PairRequest struct {
	Secret []byte `json:"secret"`
	Name   string `json:"name"` // the region of the key node, for people
}

// PairAnswer is what it gets back.
type PairAnswer struct {
	Name string `json:"name"` // of the recovery server
}

// Begin begins a stream in the place of the one that goes on. After says
// which one the key node takes that to be: if it is another one, somebody
// else began it.
type Begin struct {
	Opening Opening `json:"opening"`
	After   string  `json:"after"`
}

// CopyBegun names a whole copy that is about to be sent.
type CopyBegun struct {
	Copy string `json:"copy"`
}

// Refusal is the answer to what is not taken.
type Refusal struct {
	Error string `json:"error"`
	// State says how far the stream is, if that is why.
	State *State `json:"state,omitempty"`
}

// NewCert makes a key and the certificate that carries it.
func NewCert(name string) (cert, key []byte, err error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial := make([]byte, 16)
	if _, err := rand.Read(serial); err != nil {
		return nil, nil, err
	}
	serial[0] = serial[0]&0x7f | 0x40
	tmpl := &x509.Certificate{SerialNumber: new(big.Int).SetBytes(serial), Subject: pkix.Name{CommonName: name},
		// It ends when somebody pairs the two anew. The last date is the one
		// RFC 5280 gives to certificates without an end.
		NotBefore: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	if cert, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k); err != nil {
		return nil, nil, err
	}
	key, err = x509.MarshalPKCS8PrivateKey(k)
	return cert, key, err
}

// Pair joins the two for TLS.
func Pair(cert, key []byte) (tls.Certificate, error) {
	c, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	if err != nil {
		return c, errors.New("stream: the key and the certificate do not belong together, or are damaged")
	}
	return c, nil
}

// Pin is the SHA-256 of the public key in a certificate.
func Pin(c *x509.Certificate) [32]byte { return sha256.Sum256(c.RawSubjectPublicKeyInfo) }

// PinText is how a pin is shown.
func PinText(p [32]byte) string { return hex.EncodeToString(p[:]) }

// ErrPeer reports a peer with another key than the one that is known.
var ErrPeer = errors.New("stream: it is not the one this was paired with")

// TLS returns the settings both sides use. known is asked about the key of
// the peer once it has shown that it has it.
func TLS(own tls.Certificate, known func(pin [32]byte) error) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{own},
		// Checked below, by the key, in both roles. There is no name and no
		// CA to go by.
		InsecureSkipVerify:     true,
		ClientAuth:             tls.RequireAnyClientCert,
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return ErrPeer
			}
			return known(Pin(cs.PeerCertificates[0]))
		},
	}
}

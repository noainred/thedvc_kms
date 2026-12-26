package kms

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"strconv"
)

// The node CA signs the certificates the nodes prove themselves with. Its
// private key is a purpose key like the others: in memory while the key
// node is unsealed, encrypted with the root key on disk, and never given
// out. What may be signed with it, for whom and for how long is decided in
// package nodes; here is only the signing.

// NodeCAPublic returns the public key of every version of the node CA key
// that can still sign, in PKIX form.
func (c *Core) NodeCAPublic() (map[int][]byte, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	k, err := c.findKey(NodeCAKey, TypeP256, nil)
	if err != nil {
		return nil, err
	}
	out := map[int][]byte{}
	for _, v := range k.Versions {
		if !v.retired() {
			out[v.Version] = append([]byte(nil), v.Public...)
		}
	}
	return out, nil
}

// nodeCASigner returns the private key of a version. The caller holds a
// lock and wipes nothing: the key's parts are the library's.
func (c *Core) nodeCASigner(version int) (*ecdsa.PrivateKey, []byte, error) {
	k, err := c.useKey(NodeCAKey, TypeP256, nil)
	if err != nil {
		return nil, nil, err
	}
	v := k.version(version)
	if v == nil || v.retired() {
		return nil, nil, fmt.Errorf("%w: version %d of key %q", ErrNotFound, version, NodeCAKey)
	}
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), v.Material)
	if err != nil {
		return nil, nil, fmt.Errorf("kms: the node CA key is unreadable: %w", err)
	}
	return priv, v.Public, nil
}

// NodeCARequest returns a request (PKCS #10) for a certificate of a
// version of the node CA key, for the CA above it to sign.
func (c *Core) NodeCARequest(a Actor, version int, subject string) ([]byte, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	priv, _, err := c.nodeCASigner(version)
	var der []byte
	if err == nil {
		der, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: subject}, SignatureAlgorithm: x509.ECDSAWithSHA256}, priv)
	}
	if err := c.finish(a, "key.sign", NodeCAKey, map[string]string{"version": strconv.Itoa(version), "what": "certificate request"}, err); err != nil {
		return nil, err
	}
	return der, nil
}

// SignNodeCert signs the certificate of a node with a version of the node
// CA key. The issuer is the certificate of that version. It never signs a
// CA.
func (c *Core) SignNodeCert(a Actor, version int, tmpl, issuer *x509.Certificate, pub *ecdsa.PublicKey) ([]byte, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	der, err := c.signNodeCert(version, tmpl, issuer, pub)
	detail := map[string]string{"version": strconv.Itoa(version), "what": "node certificate", "name": tmpl.Subject.CommonName}
	if tmpl.SerialNumber != nil {
		detail["serial"] = fmt.Sprintf("%x", tmpl.SerialNumber)
	}
	if err := c.finish(a, "key.sign", NodeCAKey, detail, err); err != nil {
		return nil, err
	}
	return der, nil
}

func (c *Core) signNodeCert(version int, tmpl, issuer *x509.Certificate, pub *ecdsa.PublicKey) ([]byte, error) {
	if tmpl.IsCA || tmpl.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 {
		return nil, invalid("the node CA signs certificates of nodes, not of another CA")
	}
	priv, public, err := c.nodeCASigner(version)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(issuer.RawSubjectPublicKeyInfo, public) {
		return nil, invalid("the certificate of the node CA is not that of version %d of its key", version)
	}
	// CreateCertificate would write IsCA=false only when told to.
	t := *tmpl
	t.BasicConstraintsValid = true
	t.SignatureAlgorithm = x509.ECDSAWithSHA256
	return x509.CreateCertificate(rand.Reader, &t, issuer, pub, priv)
}

// RetireNodeCA destroys the private keys of every version of the node CA
// key before the given one: they have been replaced.
func (c *Core) RetireNodeCA(a Actor, before int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().UTC()
	k, err := c.findKey(NodeCAKey, TypeP256, nil)
	if err != nil {
		return err
	}
	due := false
	for _, v := range k.Versions {
		due = due || v.Version < before && !v.retired()
	}
	if !due {
		return nil
	}
	_, err = c.changeKey(a, "key.version.retire", NodeCAKey, map[string]string{"before": strconv.Itoa(before)}, func(k *keyEntry) error {
		for _, v := range k.Versions {
			if v.Version < before && v != k.latest() && !v.retired() {
				v.retire(now)
			}
		}
		return nil
	})
	return err
}

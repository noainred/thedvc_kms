package nodes

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/identity"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// ErrTooSoon is the answer to a node that asks for certificates without
// end. The one it has stays good.
var ErrTooSoon = errors.New("nodes: this node renews its certificate too often; look at its clock")

func newCert(line int, c *x509.Certificate) cert {
	return cert{Line: line, Serial: serialOf(c), Print: printOf(c.Raw), From: c.NotBefore, Until: c.NotAfter}
}

func (n *node) line() int {
	line := 0
	if n.Cert != nil {
		line = n.Cert.Line
	}
	for _, c := range append(append([]cert{}, n.Fresh...), n.Past...) {
		line = max(line, c.Line)
	}
	return line
}

// often reports whether the node got more certificates lately than it can
// need, used or not. Those dated ahead of now are from before the clock
// was put back; how long ago that was, nobody knows.
func (n *node) often(now time.Time) bool {
	count, close := 0, false
	all := append(append([]cert{}, n.Fresh...), n.Past...)
	if n.Cert != nil {
		all = append(all, *n.Cert)
	}
	for _, c := range all {
		if age := now.Sub(c.From.Add(backdate)); c.Line == n.line() && age >= 0 && age < renewSpan {
			count++
			close = close || age < renewGap
		}
	}
	// The first one is that of the enrolment. A node may renew it at once.
	return count > renewMost || close && count > 1
}

// replace moves every certificate the node has to the past.
func (n *node) replace(now time.Time) {
	if n.Cert != nil {
		n.Fresh = append(n.Fresh, *n.Cert)
		n.Cert = nil
	}
	for _, c := range n.Fresh {
		c.Replaced = now
		n.Past = append(n.Past, c)
	}
	n.Fresh = nil
	n.prune(now)
}

func (n *node) prune(now time.Time) {
	kept := n.Past[:0]
	for _, c := range n.Past {
		if now.Before(c.Until.Add(pastFor)) {
			kept = append(kept, c)
		}
	}
	n.Past = kept[max(0, len(kept)-pastKept):]
}

// NewCode makes an enrolment code for a node: a new one, one whose
// certificate ended, or one that was shut out. A certificate the node has
// stays good until the code is used. A code made before is void. by is who
// approved it.
func (d *Directory) NewCode(a kms.Actor, name, reason, by string) (identity.Code, time.Time, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var c identity.Code
	name, ca, err := d.canEnroll(name)
	if err != nil {
		return c, time.Time{}, err
	}
	if _, err := rand.Read(c.Secret[:]); err != nil {
		return c, time.Time{}, err
	}
	c.CAs = identity.PrintCAs(ca.Cert, ca.Anchor)
	now := d.now().UTC()
	until := now.Add(CodeFor)
	err = d.change(a, func(tx *storage.Tx) (outcome, error) {
		n, err := get[node](tx, keyNode+name)
		if errors.Is(err, ErrNotFound) {
			n, err = &node{Name: name, Added: now}, nil
		}
		if err != nil {
			return outcome{}, err
		}
		n.Code = &code{Key: secretKey(c.Secret[:]), Until: until, By: by}
		detail := map[string]string{"until": until.Format(time.RFC3339), "reason": reason}
		if by != "" {
			detail["approved_by"] = by
		}
		return outcome{action: "node.code", target: name, detail: detail,
			notice: &Notice{What: NoticeCode, Node: name, Reason: reason, By: by, At: now, Until: until}}, put(tx, keyNode+name, n)
	})
	if err != nil {
		return identity.Code{}, time.Time{}, err
	}
	d.wrong = 0
	return c, until, nil
}

// CanEnroll says why a code for a node could not be made, if so.
func (d *Directory) CanEnroll(name string) error {
	_, _, err := d.canEnroll(name)
	return err
}

func (d *Directory) canEnroll(name string) (string, *authority, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !nameRE.MatchString(name) {
		return "", nil, invalid("%q is not the name of a node", name)
	}
	if !d.listed(name) {
		return "", nil, invalid("%q is not a caller in this key node's configuration (clients); a certificate would open nothing", name)
	}
	if err := d.ready(); err != nil {
		return "", nil, err
	}
	ca, err := d.authority()
	return name, ca, err
}

func secretKey(secret []byte) string {
	sum := sha256.Sum256(append([]byte("dvc-kms/enrolment/v1\x00"), secret...))
	return hex.EncodeToString(sum[:])
}

// enroll gives a node its first certificate for a code. The code is used
// up with it, whatever becomes of the answer.
func (d *Directory) enroll(a kms.Actor, secret, csr []byte) (identity.Issued, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	none := identity.Issued{}
	now := d.now().UTC()
	key, name := secretKey(secret), ""
	err := d.store.View(func(tx *storage.Tx) error {
		return each(tx, keyNode, func(n *node) error {
			if n.Code != nil && now.Before(n.Code.Until) && subtle.ConstantTimeCompare([]byte(n.Code.Key), []byte(key)) == 1 {
				name = n.Name
			}
			return nil
		})
	})
	if err != nil {
		return none, err
	}
	if name == "" {
		// A secret of 128 bits is not found by trying. What the records are
		// for is that somebody is trying at all; they must not fill the log.
		if d.wrong++; d.wrong > wrongCodes {
			return none, ErrCode
		}
		detail := map[string]string{"reason": "wrong code"}
		if d.wrong == wrongCodes {
			detail["more"] = "further wrong codes are not recorded until another code is made"
		}
		return none, d.change(a, func(*storage.Tx) (outcome, error) {
			return outcome{action: "node.enroll", detail: detail, result: ErrCode}, nil
		})
	}
	a.Name = name
	if !d.listed(name) {
		return none, invalid("%q is no longer a caller in the key node's configuration", name)
	}
	pub, err := requested(csr)
	if err != nil {
		return none, err
	}
	ca, err := d.authority()
	if err != nil {
		return none, err
	}
	leaf, err := d.issue(a, ca, name, pub, false)
	if err != nil {
		return none, err
	}
	err = d.change(a, func(tx *storage.Tx) (outcome, error) {
		n, err := get[node](tx, keyNode+name)
		if err != nil {
			return outcome{}, err
		}
		if n.Code == nil || n.Code.Key != key {
			return outcome{}, ErrCode
		}
		by, line := n.Code.By, n.line()+1
		n.replace(now)
		n.Code, n.Revoked, n.Warned = nil, nil, ""
		c := newCert(line, leaf)
		n.Cert = &c
		return outcome{action: "node.enroll", target: name, detail: map[string]string{"serial": c.Serial, "until": c.Until.Format(time.RFC3339)},
			notice: &Notice{What: NoticeEnrolled, Node: name, From: a.Source, By: by, At: now, Until: c.Until}}, put(tx, keyNode+name, n)
	})
	if err != nil {
		return none, err
	}
	for key := range d.strays.told {
		if strings.HasPrefix(key, name+"\x00") {
			delete(d.strays.told, key)
		}
	}
	return identity.Issued{Name: name, Cert: leaf.Raw, CA: ca.Cert, Anchor: ca.Anchor}, nil
}

// Who is a node that showed a certificate that is good.
type Who struct {
	Name  string
	print string
	// RenewOnly is set for a certificate that ended while the key node was
	// away. It is good for getting the next one and for nothing else.
	RenewOnly bool
}

// Check says which node a request is from. The connection has shown that
// it holds the certificate's private key, and signed has passed it. Only
// the certificate on record as the node's own is good.
func (d *Directory) Check(a kms.Actor, c *x509.Certificate) (Who, error) {
	name, print := c.Subject.CommonName, printOf(c.Raw)
	w := Who{Name: name, print: print}
	now := d.now().UTC()
	n, err := d.find(name)
	if err != nil {
		return Who{}, err
	}
	if n != nil && n.Revoked == nil && n.Cert != nil && n.Cert.Print == print && !now.After(n.Cert.Until) && !n.Cert.Used.IsZero() {
		return w, nil // as nearly always
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.look(a, c, w, now)
}

func (d *Directory) find(name string) (*node, error) {
	if !nameRE.MatchString(name) {
		return nil, nil
	}
	var n *node
	err := d.store.View(func(tx *storage.Tx) (err error) {
		if n, err = get[node](tx, keyNode+name); errors.Is(err, ErrNotFound) {
			n, err = nil, nil
		}
		return err
	})
	return n, err
}

// look is Check with the lock held: it looks again, and does what follows
// from what it finds.
func (d *Directory) look(a kms.Actor, c *x509.Certificate, w Who, now time.Time) (Who, error) {
	n, err := d.find(w.Name)
	if err != nil {
		return Who{}, err
	}
	a.Name = w.Name
	if n == nil {
		return Who{}, d.stray(a, c, "the key node has no node of this name", true, now)
	}
	if n.Revoked != nil {
		return Who{}, d.stray(a, c, "revoked", false, now)
	}
	if n.Cert != nil && n.Cert.Print == w.print {
		switch {
		case !now.After(n.Cert.Until):
			if n.Cert.Used.IsZero() {
				return w, d.use(a, w, now)
			}
			return w, nil
		case d.back.covers(n.Cert.Until, now):
			w.RenewOnly = true
			return w, nil
		}
		return Who{}, d.stray(a, c, "ended", false, now)
	}
	for _, f := range n.Fresh {
		if f.Print == w.print && !now.After(f.Until) {
			return w, d.use(a, w, now)
		}
	}
	for _, p := range n.Past {
		if p.Print != w.print {
			continue
		}
		if n.Cert != nil && p.Line == n.Cert.Line {
			switch since := now.Sub(p.Replaced); {
			case since >= overlap:
				return Who{}, d.copied(a, w, now)
			case since > -overlap:
				// Under way when the node took up the next one. It is not
				// good for renewing: see Renew.
				return w, nil
			}
			// The clock was put back since, and how long ago it was
			// replaced cannot be told. It is not good, but the node is not
			// shut out for it.
			return Who{}, d.stray(a, c, "replaced, at a time that is still to come: the key node's clock was put back", false, now)
		}
		// An enrolment ends all that was before it, with no overlap: it can
		// be there because the one before was in other hands.
		return Who{}, d.stray(a, c, "replaced by a new enrolment", false, now)
	}
	return Who{}, d.stray(a, c, "not on record", !now.After(c.NotAfter), now)
}

// use puts a certificate into use at its first request, in place of the
// one before it.
func (d *Directory) use(a kms.Actor, w Who, now time.Time) error {
	return d.change(a, func(tx *storage.Tx) (outcome, error) {
		n, err := get[node](tx, keyNode+w.Name)
		if err != nil {
			return outcome{}, err
		}
		var c *cert
		if n.Cert != nil && n.Cert.Print == w.print {
			c, n.Cert = n.Cert, nil
		}
		for i := range n.Fresh {
			if n.Fresh[i].Print == w.print {
				f := n.Fresh[i]
				c = &f
				n.Fresh = append(n.Fresh[:i:i], n.Fresh[i+1:]...)
				break
			}
		}
		if c == nil {
			return outcome{}, ErrRefused
		}
		n.replace(now)
		c.Used, n.Cert, n.Warned = now, c, ""
		return outcome{action: "node.cert.use", target: w.Name, detail: map[string]string{"serial": c.Serial, "until": c.Until.UTC().Format(time.RFC3339)}},
			put(tx, keyNode+w.Name, n)
	})
}

// copied shuts a node out: a certificate that was replaced is in use.
func (d *Directory) copied(a kms.Actor, w Who, now time.Time) error {
	const why = "a certificate that had been replaced was used again: the node's key was copied, or its disk was put back to an earlier state"
	return d.change(a, func(tx *storage.Tx) (outcome, error) {
		n, err := get[node](tx, keyNode+w.Name)
		if err != nil {
			return outcome{}, err
		}
		n.shut(now, "the key node", why)
		return outcome{action: "node.copied", target: w.Name, detail: map[string]string{"reason": why, "serial": n.Revoked.Serial}, result: ErrRefused,
			notice: &Notice{What: NoticeCopied, Node: w.Name, From: a.Source, At: now}}, put(tx, keyNode+w.Name, n)
	})
}

func (n *node) shut(now time.Time, by, reason string) {
	r := &revoked{At: now, By: by, Reason: reason}
	if n.Cert != nil {
		r.Serial = n.Cert.Serial
	}
	n.replace(now)
	n.Code, n.Revoked = nil, r
}

// stray refuses a certificate and puts it on record, once an hour for each
// node and reason. alarm is for one that the node CA signed and the key
// node knows nothing of: nobody should have it. Those are counted on their
// own, so that nothing harmless keeps one from being told.
func (d *Directory) stray(a kms.Actor, c *x509.Certificate, why string, alarm bool, now time.Time) error {
	s, name := &d.strays, c.Subject.CommonName
	if age := now.Sub(s.since); s.told == nil || age >= time.Hour || age < 0 {
		*s = strays{since: now, told: map[string]bool{}}
	}
	count, most := &s.others, strayOthers
	if alarm {
		count, most = &s.alarms, strayAlarms
	}
	key := name + "\x00" + why
	if s.told[key] || *count >= most {
		return ErrRefused
	}
	err := d.change(a, func(*storage.Tx) (outcome, error) {
		out := outcome{action: "node.refused", target: name, detail: map[string]string{"reason": why, "serial": serialOf(c)}, result: ErrRefused}
		if *count+1 == most {
			out.detail["more"] = "further ones are not recorded before " + s.since.Add(time.Hour).Format(time.RFC3339)
		}
		if alarm {
			out.notice = &Notice{What: NoticeUnknown, Node: name, From: a.Source, Reason: why, At: now}
		}
		return out, nil
	})
	if errors.Is(err, ErrRefused) {
		s.told[key] = true
		*count++
	}
	return err
}

// Renew issues the next certificate to a node that Check passed. Until the
// node uses it, the one it has stays good, so that an answer that is lost
// does no harm.
func (d *Directory) Renew(a kms.Actor, w Who, csr []byte) (identity.Issued, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	none := identity.Issued{}
	now := d.now().UTC()
	pub, err := requested(csr)
	if err != nil {
		return none, err
	}
	n, err := d.find(w.Name)
	if err != nil {
		return none, err
	}
	switch {
	case n == nil || n.Revoked != nil || n.Cert == nil || n.Cert.Print != w.print:
		return none, ErrRefused
	case !d.listed(w.Name):
		return none, invalid("%q is no longer a caller in the key node's configuration", w.Name)
	}
	if n.often(now) {
		return none, ErrTooSoon
	}
	ca, err := d.authority()
	if err != nil {
		return none, err
	}
	leaf, err := d.issue(a, ca, w.Name, pub, false)
	if err != nil {
		return none, err
	}
	c := newCert(n.Cert.Line, leaf)
	err = d.change(a, func(tx *storage.Tx) (outcome, error) {
		n.prune(now)
		n.Fresh = append(n.Fresh, c)
		for len(n.Fresh) > freshKept {
			old := n.Fresh[0]
			old.Replaced = now
			n.Past, n.Fresh = append(n.Past, old), n.Fresh[1:]
		}
		detail := map[string]string{"serial": c.Serial, "until": c.Until.Format(time.RFC3339), "after": n.Cert.Serial}
		if w.RenewOnly {
			detail["ended"] = "the one before ended while the key node was away"
		}
		return outcome{action: "node.cert.renew", target: w.Name, detail: detail}, put(tx, keyNode+w.Name, n)
	})
	if err != nil {
		return none, err
	}
	return identity.Issued{Name: w.Name, Cert: leaf.Raw, CA: ca.Cert, Anchor: ca.Anchor}, nil
}

// Revoke shuts a node out at once: its certificate, and a code for it. by
// is who did it, as far as it is known.
func (d *Directory) Revoke(a kms.Actor, name, reason, by string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	name = strings.ToLower(strings.TrimSpace(name))
	if reason = strings.TrimSpace(reason); reason == "" || len(reason) > 600 {
		return invalid("a reason is required, of 200 letters at most")
	}
	if by == "" {
		by = a.Name
	}
	now := d.now().UTC()
	return d.change(a, func(tx *storage.Tx) (outcome, error) {
		n, err := get[node](tx, keyNode+name)
		if errors.Is(err, ErrNotFound) {
			return outcome{}, fmt.Errorf("%w: node %q", ErrNotFound, name)
		}
		if err != nil {
			return outcome{}, err
		}
		if n.Revoked != nil && n.Code == nil {
			return outcome{}, invalid("%q is shut out already, since %s", name, n.Revoked.At.UTC().Format(time.DateTime))
		}
		n.shut(now, by, reason)
		return outcome{action: "node.revoke", target: name, detail: map[string]string{"reason": reason, "by": by, "serial": n.Revoked.Serial},
			notice: &Notice{What: NoticeRevoked, Node: name, Reason: reason, By: by, At: now}}, put(tx, keyNode+name, n)
	})
}

// States of a node.
const (
	StateGood    = "good"
	StateEnding  = "ending"  // it should have renewed its certificate long ago
	StateEnded   = "ended"   // its certificate ended
	StateWaiting = "waiting" // there is a code, and no certificate yet
	StateRevoked = "revoked"
	StateNone    = "none" // neither a certificate nor a code
)

// Info describes a node.
type Info struct {
	Name   string    `json:"name"`
	State  string    `json:"state"`
	Serial string    `json:"serial,omitempty"`
	From   time.Time `json:"from,omitzero"`
	Until  time.Time `json:"until,omitzero"`
	// Code is until when an enrolment code is good.
	Code   time.Time `json:"code,omitzero"`
	At     time.Time `json:"at,omitzero"` // of the revocation
	By     string    `json:"by,omitempty"`
	Reason string    `json:"reason,omitempty"`
	// Listed is false for a node that is no longer in the configuration.
	Listed bool `json:"listed"`
}

// Overview is what there is to see of the certificates.
type Overview struct {
	Names []string   `json:"names"`          // of the key node
	Until time.Time  `json:"until,omitzero"` // of its own certificate
	CA    *Authority `json:"ca,omitempty"`
	Nodes []Info     `json:"nodes"`
}

// List describes the node CA and every node.
func (d *Directory) List() (Overview, error) {
	out := Overview{Names: d.names, Nodes: []Info{}}
	all, err := d.authorities()
	if err != nil {
		return out, err
	}
	if len(all) > 0 {
		out.CA = all[0].info()
	}
	d.mu.Lock()
	if d.self.leaf != nil {
		out.Until = d.self.leaf.NotAfter
	}
	d.mu.Unlock()
	now := d.now().UTC()
	err = d.store.View(func(tx *storage.Tx) error {
		return each(tx, keyNode, func(n *node) error {
			i := Info{Name: n.Name, State: StateNone, Listed: d.listed(n.Name)}
			if n.Cert != nil {
				i.Serial, i.From, i.Until = n.Cert.Serial, n.Cert.From.Add(backdate), n.Cert.Until
				switch left := n.Cert.Until.Sub(now); {
				case left <= 0:
					i.State = StateEnded
				case left < warnNode:
					i.State = StateEnding
				default:
					i.State = StateGood
				}
			}
			if r := n.Revoked; r != nil {
				i.State, i.Serial, i.At, i.By, i.Reason = StateRevoked, r.Serial, r.At, r.By, r.Reason
			}
			if n.Code != nil && now.Before(n.Code.Until) {
				i.Code = n.Code.Until
				if i.State == StateNone {
					i.State = StateWaiting
				}
			}
			out.Nodes = append(out.Nodes, i)
			return nil
		})
	})
	sort.Slice(out.Nodes, func(i, j int) bool { return out.Nodes[i].Name < out.Nodes[j].Name })
	return out, err
}

// Tick does what time brings about. It is called every few seconds. up is
// how the caller remembers, from one call to the next, whether the key
// node could give out certificates.
func (d *Directory) Tick(up bool) bool {
	now := d.now().UTC()
	if d.ready() != nil {
		return false
	}
	ca, err := d.authority()
	if err != nil {
		if up {
			d.logf("nodes: no certificates can be issued: %v", err)
		}
		return false
	}
	var last time.Time
	err = d.store.View(func(tx *storage.Tx) error {
		t, err := get[time.Time](tx, keyAlive)
		if err == nil {
			last = *t
		}
		return nil
	})
	// Sealed, not running, or halted together with the machine it runs on:
	// that shows in the time since it last wrote that it was there.
	if away := now.Sub(last); err == nil && (!up || away >= pause) {
		d.mu.Lock()
		d.back = absence{from: last, until: now.Add(backFor)}
		d.mu.Unlock()
	}
	if away := now.Sub(last); away >= time.Minute || away < 0 {
		if err := d.store.Update(func(tx *storage.Tx) error { return put(tx, keyAlive, now) }); err != nil {
			d.logf("nodes: %v", err)
		}
	}
	if _, err := d.own(); err != nil {
		d.logf("nodes: the key node's own certificate: %v", err)
	}
	d.retire(ca, now)
	d.warn(ca, now)
	return true
}

// retire destroys the keys the node CA had before the one in use, if that
// could not be done when it was replaced.
func (d *Directory) retire(ca *authority, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if since := now.Sub(d.retired); since >= 0 && since < retryStep {
		return
	}
	if err := d.keys.RetireNodeCA(kms.System, ca.Version); err != nil {
		d.retired = now
		d.logf("nodes: a replaced key of the node CA could not be destroyed yet: %v", err)
	}
}

// warn tells people of a certificate that is about to end, once for each.
func (d *Directory) warn(ca *authority, now time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var ending []string
	err := d.store.View(func(tx *storage.Tx) error {
		return each(tx, keyNode, func(n *node) error {
			if n.Cert != nil && n.Warned != n.Cert.Serial && d.listed(n.Name) && now.After(n.Cert.Until.Add(-warnNode)) {
				ending = append(ending, n.Name)
			}
			return nil
		})
	})
	if err != nil {
		d.logf("nodes: %v", err)
		return
	}
	for _, name := range ending {
		err := d.change(kms.System, func(tx *storage.Tx) (outcome, error) {
			n, err := get[node](tx, keyNode+name)
			if err != nil {
				return outcome{}, err
			}
			n.Warned = n.Cert.Serial
			return outcome{action: "node.ending", target: name, detail: map[string]string{"until": n.Cert.Until.UTC().Format(time.RFC3339)},
				notice: &Notice{What: NoticeEnding, Node: name, At: now, Until: n.Cert.Until}}, put(tx, keyNode+name, n)
		})
		if err != nil {
			d.logf("nodes: %v", err)
		}
	}
	key := fmt.Sprintf("%s%06d", keyCA, ca.Version)
	if ca.Warned || now.Before(ca.cert.NotAfter.Add(-warnCA)) {
		return
	}
	err = d.change(kms.System, func(tx *storage.Tx) (outcome, error) {
		v, err := get[authority](tx, key)
		if err != nil {
			return outcome{}, err
		}
		v.Warned = true
		return outcome{action: "node.ca.ending", target: ca.cert.Subject.String(),
			detail: map[string]string{"until": ca.cert.NotAfter.UTC().Format(time.RFC3339), "days": strconv.Itoa(int(ca.cert.NotAfter.Sub(now).Hours() / 24))},
			notice: &Notice{What: NoticeCAEnding, At: now, Until: ca.cert.NotAfter}}, put(tx, key, v)
	})
	if err != nil {
		d.logf("nodes: %v", err)
	}
}

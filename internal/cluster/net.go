package cluster

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/raft"
	bolt "go.etcd.io/bbolt"

	"github.com/noainred/thedvc_kms/internal/listen"
	"github.com/noainred/thedvc_kms/internal/stream"
)

// The members talk to each other on one port, over TLS 1.3, and know each
// other by their public keys. There is no CA between them: that of the
// nodes is behind the seal, and after a power failure all members are
// sealed and have to find each other first.
//
// A member's public key is a part of its address in the list of members,
// which is an entry of the replicated log like any other. So who belongs to
// the cluster and how to tell is one thing and changes in one step.

const (
	protoRaft = "dvc-raft/1"    // the library's own
	protoAsk  = "dvc-cluster/1" // HTTP: joining, status, records of what happened at a member

	fileOwn = "cluster.pem" // the key of this member and the certificate that carries it

	conns    = 64 // assumed values
	connsPer = 24
	shake    = 5 * time.Second
	maxAsked = 256 << 10
)

// Member is one key node of a cluster.
type Member struct {
	Name    string `json:"name"`
	Address string `json:"address"` // host:port
	Pin     string `json:"pin"`     // SHA-256 of its public key
	// Standby is set for one in another place, which has everything and has
	// no say in what is decided: it is given entries and can give none.
	Standby bool `json:"standby,omitempty"`
	// Voter is set once it counts for the majority.
	Voter bool `json:"voter,omitempty"`
}

var nameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)

// CheckName says what is wrong with the name of a member.
func CheckName(name string) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("cluster: %q is not a name for a key node: up to 32 lower-case letters, digits and \"-\"", name)
	}
	return nil
}

// CheckAddress says what is wrong with the address of a member.
func CheckAddress(address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || strings.ContainsAny(host, "|/@?# ") || len(address) > 200 {
		return fmt.Errorf("cluster: %q is not an address such as 10.10.40.11:8201", address)
	}
	if ip, err := netip.ParseAddr(host); err == nil && (ip.IsUnspecified() || ip.IsMulticast()) {
		return fmt.Errorf("cluster: %q is no address at which the others can reach this one", address)
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return fmt.Errorf("cluster: %q has no port", address)
	}
	return nil
}

func (m Member) check() error {
	if b, err := hex.DecodeString(m.Pin); err != nil || len(b) != 32 {
		return fmt.Errorf("cluster: the key of %q cannot be read", m.Name)
	}
	return errors.Join(CheckName(m.Name), CheckAddress(m.Address))
}

// target is a member's address in the list of members.
func (m Member) target() raft.ServerAddress {
	role := "member"
	if m.Standby {
		role = "standby"
	}
	return raft.ServerAddress(m.Address + "|" + m.Pin + "|" + role)
}

// id is who a member is to the library that does the consensus. The key is
// in it: a key node that comes back has a new one and nothing of what it
// said and promised before, and so it is somebody else. By its name alone
// it could take itself for the one that an older list names, and with that
// for the only one there is.
func (m Member) id() raft.ServerID { return raft.ServerID(m.Name + "|" + m.Pin) }

// nameIn is the name in an id.
func nameIn(id raft.ServerID) string {
	name, _, _ := strings.Cut(string(id), "|")
	return name
}

func parseTarget(a raft.ServerAddress) (m Member, err error) {
	p := strings.Split(string(a), "|")
	if len(p) != 3 {
		return m, fmt.Errorf("cluster: %q is not the address of a member", a)
	}
	return Member{Address: p[0], Pin: p[1], Standby: p[2] == "standby"}, nil
}

func members(c raft.Configuration) (list []Member) {
	for _, s := range c.Servers {
		m, err := parseTarget(s.Address)
		if err != nil {
			continue
		}
		m.Name, m.Voter = nameIn(s.ID), s.Suffrage == raft.Voter
		list = append(list, m)
	}
	slices.SortFunc(list, func(a, b Member) int { return strings.Compare(a.Name, b.Name) })
	return list
}

// Own is the key a member shows.
type Own struct {
	Cert tls.Certificate
	Pin  string
}

// LoadOwn reads the key of this member, or makes it.
func LoadOwn(dir, name string) (Own, error) {
	path := filepath.Join(dir, fileOwn)
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if _, err := newOwn(dir, name); err != nil {
			return Own{}, err
		}
		if err := takeNew(dir); err != nil {
			return Own{}, err
		}
	}
	return readOwn(path)
}

// newOwn makes a key and puts it next to the one there may be. It is the
// key of this member once takeNew was called.
func newOwn(dir, name string) (Own, error) {
	cert, key, err := stream.NewCert(name)
	if err != nil {
		return Own{}, err
	}
	defer clear(key)
	raw := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert})
	raw = append(raw, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})...)
	defer clear(raw)
	path := filepath.Join(dir, fileOwn+".new")
	if err := discard(path); err != nil {
		return Own{}, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return Own{}, fmt.Errorf("cluster: %w", err)
	}
	_, err = f.Write(raw)
	if err := errors.Join(err, f.Sync(), f.Close(), syncDir(dir)); err != nil {
		return Own{}, fmt.Errorf("cluster: %w", err)
	}
	return readOwn(path)
}

// takeNew puts the key newOwn made in its place. The one of before, which
// may lie in a copy of this disk too, is of no use to anybody then.
func takeNew(dir string) error {
	path := filepath.Join(dir, fileOwn)
	old, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("cluster: %w", err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		return fmt.Errorf("cluster: %w", err)
	}
	if err := syncDir(dir); err != nil || old == nil {
		return err
	}
	return errors.Join(zero(old), old.Close())
}

func readOwn(path string) (Own, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Own{}, fmt.Errorf("cluster: %w", err)
	}
	defer clear(raw)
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
	return Own{Cert: c, Pin: stream.PinText(stream.Pin(leaf))}, nil
}

// ownOf reads the key of a member whose replicated log this is. A key node
// that joins gets a new one each time, and a crash may have come between
// the log, which says which key it is, and the key taking its place.
func ownOf(dir string, log *logFile) (Own, error) {
	var want string
	if err := log.view(func(tx *bolt.Tx) error { want = string(tx.Bucket(bucketMeta).Get(keyOwn)); return nil }); err != nil {
		return Own{}, err
	}
	path := filepath.Join(dir, fileOwn)
	own, err := readOwn(path)
	if err == nil && (own.Pin == want || want == "") {
		return own, discard(path + ".new")
	}
	if next, err2 := readOwn(path + ".new"); err2 == nil && next.Pin == want {
		return next, takeNew(dir)
	}
	if err == nil {
		err = fmt.Errorf("cluster: the key in %s is not the one the others know this key node by", path)
	}
	return Own{}, err
}

// peers knows who is a member. That is what the list in the replicated log
// says.
//
// That list may be older than the cluster: this node was off when another
// one joined, and that one now leads and is the only one who could tell.
// Only then, while there is no leader this node knows of, the members it
// does know are asked, and the word of one of them counts until there is
// one. It is not kept any longer, and it is never kept on the disk: a
// member that was taken out, because it is somebody else's by now, must not
// go on having its say through what it said before.
type peers struct {
	own  Own
	log  *logFile
	logf func(string, ...any)
	net  func(ctx context.Context, network, address string) (net.Conn, error) // nil: the usual
	// heard is told that a member vouched for one this node did not know.
	heard func(from, of Member)

	mu    sync.Mutex
	given roll                            // what the leader said when this one joined; until the log has that list or a later one
	told  *roll                           // what a member said
	leads func() (pin string, known bool) // whom this node takes for the leader; nil: it cannot tell yet
	last  *inquiry
}

// inquiry is one round of questions. Everybody who is not known waits for
// the same one: strangers cannot keep a member from being asked about.
type inquiry struct {
	done chan struct{} // closed when the answers are there
	at   time.Time     // when they were
	said []saying
}

type saying struct {
	from Member
	list roll
}

func newPeers(own Own, log *logFile, logf func(string, ...any)) (*peers, error) {
	p := &peers{own: own, log: log, logf: logf, heard: func(Member, Member) {}}
	var list *roll
	if err := log.view(func(tx *bolt.Tx) error { return readMeta(tx, keyMembers, &list) }); err != nil {
		return nil, err
	}
	if list != nil {
		p.given = *list
	}
	return p, nil
}

func byPin(list []Member, pin string) (Member, bool) {
	i := slices.IndexFunc(list, func(m Member) bool { return m.Pin == pin })
	if i < 0 {
		return Member{}, false
	}
	return list[i], true
}

// sees sets how this node tells who leads.
func (p *peers) sees(leads func() (string, bool)) {
	p.mu.Lock()
	p.leads = leads
	p.mu.Unlock()
}

// list is the list of members this node goes by. Without one it knows
// nobody.
func (p *peers) list() roll {
	here := p.here()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.told == nil {
		return here
	}
	if p.told.Index <= here.Index || p.settled(here) {
		p.told = nil
		return here
	}
	return *p.told
}

// here is the list in the log.
func (p *peers) here() roll {
	r, err := p.log.roll()
	if err != nil {
		p.logf("%v", err)
		return roll{}
	}
	if r.Index < p.given.Index {
		// A copy brings the list of when it was made. This one is not in it.
		return p.given
	}
	return r
}

// settled reports whether somebody leads whom the list in the log names,
// this node included. Then that one says who is a member, and nobody else.
// The caller holds mu.
func (p *peers) settled(here roll) bool {
	if p.leads == nil {
		return true
	}
	pin, known := p.leads()
	if !known {
		return false
	}
	_, ok := byPin(here.Members, pin)
	return ok
}

// find says who has the key, if it is a member's.
func (p *peers) find(pin string) (Member, bool) { return byPin(p.list().Members, pin) }

const (
	askAgain = 2 * time.Second // for new answers
	askFor   = 2 * time.Second // and no longer than that
)

// inquire asks the members this node knows whether they know the key.
func (p *peers) inquire(pin string) bool {
	here := p.here()
	p.mu.Lock()
	if p.settled(here) {
		p.mu.Unlock()
		return false
	}
	q := p.last
	if q != nil {
		select {
		case <-q.done:
			if time.Since(q.at) >= askAgain {
				q = nil
			}
		default:
		}
	}
	if q == nil {
		q = &inquiry{done: make(chan struct{})}
		p.last = q
		go p.round(q, here)
	}
	p.mu.Unlock()
	<-q.done
	for _, s := range q.said {
		if m, ok := byPin(s.list.Members, pin); ok && s.list.Index > here.Index {
			p.mu.Lock()
			if p.settled(here) {
				p.mu.Unlock()
				return false
			}
			p.told = &s.list
			p.mu.Unlock()
			p.logf("cluster: %s is a member this key node had not heard of; %s says so", m.Name, s.from.Name)
			p.heard(s.from, m)
			return true
		}
	}
	return false
}

// round asks all of them at once. A standby is not asked: it has no say.
func (p *peers) round(q *inquiry, here roll) {
	ctx, stop := context.WithTimeout(context.Background(), askFor)
	defer stop()
	var mu sync.Mutex
	var all sync.WaitGroup
	for _, m := range here.Members {
		if m.Pin == p.own.Pin || m.Standby {
			continue
		}
		all.Go(func() {
			var a roll
			if err := p.ask(ctx, m, http.MethodGet, "/v1/members", nil, &a); err != nil || slices.ContainsFunc(a.Members, func(m Member) bool { return m.check() != nil }) {
				return
			}
			mu.Lock()
			q.said = append(q.said, saying{m, a})
			mu.Unlock()
		})
	}
	all.Wait()
	q.at = time.Now()
	close(q.done)
}

// dial connects to a member and to nobody else.
func (p *peers) dial(ctx context.Context, address, pin, proto string) (*tls.Conn, error) {
	c := stream.TLS(p.own.Cert, func(got [32]byte) error {
		if stream.PinText(got) != pin {
			return stream.ErrPeer
		}
		return nil
	})
	c.NextProtos = []string{proto}
	ctx, stop := context.WithTimeout(ctx, shake)
	defer stop()
	dial := p.net
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	raw, err := dial(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, c)
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}

// refused is an answer that is not what was asked for.
type refused struct {
	code int
	text string
}

func (r *refused) Error() string { return r.text }

// errUnsent wraps an error from before anything was sent.
var errUnsent = errors.New("cluster: the member cannot be reached")

// ask sends one request to a member.
func (p *peers) ask(ctx context.Context, m Member, method, path string, in, out any) error {
	conn, err := p.dial(ctx, m.Address, m.Pin, protoAsk)
	if err != nil {
		return fmt.Errorf("%w: %w", errUnsent, err)
	}
	defer conn.Close()
	return exchange(ctx, conn, m.Address, method, path, in, out)
}

// Around is what a member can see of the others from where it is, by their
// names.
type Around struct {
	// There can be reached: whoever holds the key of one at its address is
	// there, whatever else it says or does not say.
	There []string
	// Refuse are those of There that do not let this one in: it was taken
	// out.
	Refuse []string
	// Anew are those at whose address somebody has another key. A key node
	// that was built anew has one, and is in a cluster by it.
	Anew []string
}

// around asks all of them.
func (p *peers) around(ctx context.Context) (a Around) {
	ctx, stop := context.WithTimeout(ctx, shake)
	defer stop()
	var mu sync.Mutex
	var all sync.WaitGroup
	for _, m := range p.list().Members {
		if m.Pin == p.own.Pin {
			continue
		}
		all.Go(func() {
			err := p.ask(ctx, m, http.MethodGet, "/v1/status", nil, nil)
			mu.Lock()
			defer mu.Unlock()
			if errors.Is(err, stream.ErrPeer) {
				a.Anew = append(a.Anew, m.Name)
				return
			}
			if errors.Is(err, errUnsent) {
				return
			}
			a.There = append(a.There, m.Name)
			var alert *net.OpError
			var no *refused
			if errors.As(err, &alert) && alert.Op == "remote error" || errors.As(err, &no) && no.code == http.StatusForbidden {
				a.Refuse = append(a.Refuse, m.Name)
			}
		})
	}
	all.Wait()
	slices.Sort(a.There)
	slices.Sort(a.Refuse)
	slices.Sort(a.Anew)
	return a
}

func exchange(ctx context.Context, conn net.Conn, address, method, path string, in, out any) error {
	defer context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })()
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	r, err := http.NewRequestWithContext(ctx, method, "https://"+address+path, body)
	if err != nil {
		return err
	}
	r.Close = true
	t := &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil }, DisableKeepAlives: true}
	a, err := t.RoundTrip(r)
	if err != nil {
		return err
	}
	defer a.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(a.Body, maxAsked))
	if err != nil {
		return err
	}
	if a.StatusCode != http.StatusOK {
		var no struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &no) != nil || no.Error == "" {
			no.Error = a.Status
		}
		return &refused{a.StatusCode, no.Error}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// port is the one listener of a member. It hands each connection to the
// library or to the HTTP server.
type port struct {
	ln    net.Listener
	peers *peers
	// guest reports whether somebody who is not a member may have a code.
	guest func() bool
	// apart is set if the library must neither hear anybody nor be heard.
	apart bool
	logf  func(string, ...any)

	raft, ask *side
	once      sync.Once

	mu   sync.Mutex
	open map[*caller]bool
}

// side is one of the two, as a listener.
type side struct {
	p    *port
	addr net.Addr
	c    chan net.Conn
	gone chan struct{}
	once sync.Once
}

func (s *side) Accept() (net.Conn, error) {
	select {
	case c := <-s.c:
		return c, nil
	case <-s.gone:
		return nil, net.ErrClosed
	}
}

func (s *side) Close() error {
	s.once.Do(func() { close(s.gone) })
	return nil
}

func (s *side) Addr() net.Addr { return s.addr }

// Dial makes it a raft.StreamLayer.
func (s *side) Dial(a raft.ServerAddress, timeout time.Duration) (net.Conn, error) {
	if s.p.apart {
		return nil, errors.New("cluster: this key node does not follow the others")
	}
	m, err := parseTarget(a)
	if err != nil {
		return nil, err
	}
	ctx, stop := context.WithTimeout(context.Background(), min(timeout, shake))
	defer stop()
	return s.p.peers.dial(ctx, m.Address, m.Pin, protoRaft)
}

type address string

func (address) Network() string { return "tcp" }

func (a address) String() string { return string(a) }

func newPort(ln net.Listener, own Member, peers *peers, guest func() bool, apart bool, logf func(string, ...any)) *port {
	door := &listen.Door{Total: conns, PerAddr: connsPer, Logf: func(f string, a ...any) { logf("cluster: "+f, a...) }}
	p := &port{ln: door.Wrap(ln), peers: peers, guest: guest, apart: apart, logf: logf, open: map[*caller]bool{}}
	p.raft = &side{p: p, addr: address(own.target()), c: make(chan net.Conn), gone: make(chan struct{})}
	p.ask = &side{p: p, addr: ln.Addr(), c: make(chan net.Conn), gone: make(chan struct{})}
	go p.serve()
	return p
}

func (p *port) close() {
	p.once.Do(func() {
		p.ln.Close()
		p.raft.Close()
		p.ask.Close()
	})
}

// caller is a connection of which it is known whose it is.
type caller struct {
	net.Conn
	p      *port
	pin    string
	member bool
}

func (c *caller) Close() error {
	c.p.mu.Lock()
	delete(c.p.open, c)
	c.p.mu.Unlock()
	return c.Conn.Close()
}

// prune closes the connections of those who are no longer members.
func (p *port) prune() {
	p.mu.Lock()
	var out []*caller
	for c := range p.open {
		if _, ok := p.peers.find(c.pin); c.member && !ok {
			out = append(out, c)
		}
	}
	p.mu.Unlock()
	for _, c := range out {
		c.Close()
	}
}

func (p *port) serve() {
	quiet := listen.Quiet(func(f string, a ...any) { p.logf("cluster: "+f, a...) })
	for {
		raw, err := p.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go func() {
			var pin, name string
			cfg := stream.TLS(p.peers.own.Cert, nil)
			cfg.NextProtos = []string{protoRaft, protoAsk}
			cfg.VerifyConnection = func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return stream.ErrPeer
				}
				pin = stream.PinText(stream.Pin(cs.PeerCertificates[0]))
				m, ok := p.peers.find(pin)
				if !ok && cs.NegotiatedProtocol == protoAsk && p.guest() {
					return nil
				}
				if !ok && p.peers.inquire(pin) {
					m, ok = p.peers.find(pin)
				}
				// The library speaks as the one who leads or wants to. A
				// standby is never either.
				if !ok || (m.Standby || p.apart) && cs.NegotiatedProtocol != protoAsk {
					return stream.ErrPeer
				}
				name = m.Name
				return nil
			}
			c := tls.Server(raw, cfg)
			ctx, stop := context.WithTimeout(context.Background(), shake)
			defer stop()
			if err := c.HandshakeContext(ctx); err != nil {
				raw.Close()
				quiet.Printf("a connection from %s was refused: %v", raw.RemoteAddr(), err)
				return
			}
			s := p.ask
			switch c.ConnectionState().NegotiatedProtocol {
			case protoRaft:
				s = p.raft
			case protoAsk:
			default:
				c.Close()
				return
			}
			if name != "" {
				// Members do not lose their place to strangers.
				listen.Vouch(listen.Context(context.Background(), raw))
			}
			in := &caller{Conn: c, p: p, pin: pin, member: name != ""}
			p.mu.Lock()
			p.open[in] = true
			p.mu.Unlock()
			select {
			case s.c <- in:
			case <-s.gone:
				in.Close()
			}
		}()
	}
}

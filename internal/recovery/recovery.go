// Package recovery is the key node's side of a recovery server: it hands
// over every change of the store and every entry of the audit log as it
// happens, and a whole copy of the key node every day. When the key node is
// gone with its disk, another one is put together from that, up to the last
// moment (see "kmsd restore").
//
// What leaves is encrypted with a key that takes the key shares to get at
// (see package stream). The key node connects, never the other way round,
// and cannot take back what it sent.
//
// A new key is made only once the recovery server has it. A key that is
// lost with the disk takes with it whatever was encrypted with it. Other
// changes do not wait: they follow within a moment, and if the recovery
// server is away, when it is back.
//
// Locks. A confirmed change (Take) runs inside a transaction of the store
// and mostly under the lock of the core as well. It waits for line. So
// whoever holds line must use neither the store nor the core.
//
// Not reviewed by an independent party yet.
package recovery

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/identity"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
	"github.com/noainred/thedvc_kms/internal/stream"
)

// Assumed values.
const (
	confirmIn = 3 * time.Second // a new key waits this long for the recovery server
	slowAfter = time.Second     // without an answer, and no new key waits for it any more
	lastFor   = 3 * time.Second // to send what happened last, when the key node stops or is sealed
	batch     = 4 << 20         // how much goes in one request
	noteEvery = 10 * time.Second
	copyEvery = 24 * time.Hour

	tellAfter = 30 * time.Second // of trouble, and people are told
	tellGap   = time.Hour        // between two such mails when it comes and goes
	tellAgain = 24 * time.Hour   // while it stays
)

// pace is how long the link waits, for what.
type pace struct {
	beat      time.Duration // something is said at least this often
	first     time.Duration // after a failure, doubling
	most      time.Duration
	copyRetry time.Duration
}

// renewAfter is how many frames one stream has at most. The nonce of each
// is random, and far below 2^32 of them no two are the same.
var renewAfter uint64 = 1 << 30

var usual = pace{time.Minute, 2 * time.Second, 30 * time.Second, 5 * time.Minute}

// Kinds of trouble, for what people are told.
const (
	TroubleAway    = "away"    // it cannot be reached
	TroubleRefused = "refused" // it does not know this key node, or is another one
	TroubleFull    = "full"    // it has no room
	TroubleForeign = "foreign" // another key node sends to it as this one
	TroubleCopy    = "copy"    // whole copies fail
	TroubleOther   = "other"
)

// What a Notice tells.
const (
	NoticeSet    = "set"    // a recovery server was set
	NoticeOff    = "off"    // it was taken out of use
	NoticeLost   = "lost"   // nothing gets there; Reason is one of the kinds of trouble
	NoticeBack   = "back"   // it does again
	NoticeBehind = "behind" // it has something this key node has not: that was put back to an earlier state
	NoticeLess   = "less"   // it has less than it said it had
)

// Notice is something people are to hear of.
type Notice struct {
	What   string
	Reason string
	Server string // the name of the recovery server
	Why    string // as whoever set it, or took it out of use, said
	By     string
	At     time.Time
	Since  time.Time
}

var (
	// ErrOff is returned where a recovery server is needed and none is set.
	ErrOff = errors.New("no recovery server is set")
	// ErrUnconfirmed reports a change that was not made because the
	// recovery server could not take it.
	ErrUnconfirmed = errors.New("the recovery server cannot take it now, and a new key that is nowhere else would be lost with this disk; nothing was changed")
)

// Config is what New needs.
type Config struct {
	Store   *storage.Store
	Audit   *audit.Log
	Core    *kms.Core
	Version string
	// Mark changes when something that is in a whole copy and in no change
	// does: the configuration file.
	Mark string
	// Anew, if not empty, is why a stream that went on before does not go
	// on now: another key node of the cluster sent it, and what waited to
	// be sent was there.
	Anew string
	Work string // a directory on the key node for the whole copy being made
	// Whole makes one at path.
	Whole func(path string) (Whole, error)
	// Tell passes a notice on. It may be nil and must not block.
	Tell func(kms.Actor, Notice)
	Logf func(format string, args ...any)
	Now  func() time.Time // nil means time.Now
}

// Whole says what a whole copy is: a backup.
type Whole struct {
	Made time.Time
	Set  string // the key shares that open it
	Seq  uint64 // the last entry of the audit log in it
	// Stream is the one that went on in the store when it was made.
	Stream string
}

// Link is the way to the recovery server.
type Link struct {
	cfg   Config
	pace  pace
	print string // of the configuration and the version: another one is in no copy yet

	woken chan struct{}
	soon  chan struct{} // a whole copy may be due

	line    chan struct{} // held by whoever uses what follows
	now     *going
	offered *offer // the last change that was handed over, unless it was made here

	anew  bool            // what is stored of the stream is from now on. For Run only
	own   tls.Certificate // of this key node, there; empty while it is sealed. For Run only
	ownOf string          // what it was made of

	mu     sync.Mutex // of what is shown
	shown  Status
	ready  error // why no change can be confirmed now; nil: it can
	copied error
}

// going is a stream that goes on.
type going struct {
	w             *wire
	id            string
	key           *stream.Key
	tail          *audit.Tail
	change, audit stream.Head
	noted         time.Time // when the position was stored
	saved         uint64    // up to which change it was then
	unsettled     bool      // a change was taken there and is not made here yet
	broken        string    // why it cannot go on
}

// offer is a change that was handed over before it was made here. It
// outlives the connection, and does not depend on a disk that may just have
// failed: without it, a change that is there and not here looks the same as
// a key node that was put back.
type offer struct {
	stream string
	head   stream.Head // of the stream, if it arrived
}

// link is what is stored of the recovery server.
type link struct {
	Address string    `json:"address"`
	Name    string    `json:"name"` // of the recovery server
	Pin     string    `json:"pin"`  // SHA-256 of its key
	Cert    []byte    `json:"cert"` // of this key node, there
	Key     string    `json:"key"`  // of that, encrypted
	Set     time.Time `json:"set"`
	// Takeover says that whatever stream goes on there may be replaced:
	// this key node has just been paired with it, or restored.
	Takeover bool `json:"takeover,omitempty"`
}

// begun is what is stored of the stream.
type begun struct {
	stream.Opening
	After string `json:"after"`           // the one before it
	There bool   `json:"there,omitempty"` // it is known to have begun
	Void  string `json:"void,omitempty"`  // why it does not go on
	Log   string `json:"log"`             // the hash of the last entry before it in the audit log
}

// position is how far the recovery server is known to be. Log is the hash
// of the entry Audit stands for, in the audit log here: whoever takes
// entries out of that, or puts others in, comes to another one.
type position struct {
	Change stream.Head `json:"change"`
	Audit  stream.Head `json:"audit"`
	Log    string      `json:"log"`
}

func (b *begun) start() *position {
	return &position{stream.Head{Number: b.Change}, stream.Head{Number: b.Audit}, b.Log}
}

// copied is what is stored of the last whole copy.
type copied struct {
	Stream string    `json:"stream"`
	At     time.Time `json:"at"`
	Size   int64     `json:"size"`
	Print  string    `json:"print"`
	Seq    uint64    `json:"seq"`
}

// word is what people were told of a trouble.
type word struct {
	Since  time.Time `json:"since"`
	Reason string    `json:"reason"`
	Told   time.Time `json:"told"`
	Over   bool      `json:"over,omitempty"`
}

const (
	keyLink   = storage.KeyLink
	keyStream = "stream"
	keyAt     = "position"
	keyCopy   = "copy"
	keyWord   = "word"
	fileWork  = "recovery.tmp"
)

var self = kms.Actor{Name: "system", Source: "recovery"}

// New returns the link. It does nothing before Run.
func New(cfg Config) (*Link, error) {
	if cfg.Store == nil || cfg.Audit == nil || cfg.Core == nil || cfg.Work == "" || cfg.Whole == nil {
		return nil, errors.New("recovery: a store, an audit log, a core, a work directory and a way to make a whole copy are required")
	}
	if cfg.Tell == nil {
		cfg.Tell = func(kms.Actor, Notice) {}
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	sum := sha256.Sum256([]byte(cfg.Version + "\x00" + cfg.Mark))
	l := &Link{cfg: cfg, pace: usual, print: hex.EncodeToString(sum[:8]), woken: make(chan struct{}, 1), soon: make(chan struct{}, 1), line: make(chan struct{}, 1), ready: errStarting}
	cfg.Store.SetConfirmer(l)
	cfg.Store.SetNotify(l.wake)
	cfg.Audit.SetNotify(l.wake)
	return l, nil
}

var errStarting = errors.New("the key node has just started")

func (l *Link) wake() { poke(l.woken) }

func poke(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

func load[T any](tx *storage.Tx, key string) (*T, error) {
	raw := tx.Get(storage.BucketRecovery, key)
	if raw == nil {
		return nil, nil
	}
	v := new(T)
	if err := json.Unmarshal(raw, v); err != nil {
		return nil, fmt.Errorf("recovery: stored %s is unreadable: %w", key, err)
	}
	return v, nil
}

func save(tx *storage.Tx, key string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return tx.Put(storage.BucketRecovery, key, raw)
}

// change stores something together with its record: without the record it
// is not stored.
func (l *Link) change(a kms.Actor, action, target string, detail map[string]string, result string, fn func(*storage.Tx) error) error {
	ev := audit.Event{Actor: a.Name, Source: a.Source, Action: action, Target: target, Outcome: audit.OutcomeOK, Detail: detail}
	if result != "" {
		ev.Outcome = result
	}
	recorded := false
	err := l.cfg.Store.Update(func(tx *storage.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		if _, err := l.cfg.Audit.Append(ev); err != nil {
			return fmt.Errorf("%w: %v", kms.ErrAudit, err)
		}
		recorded = true
		return nil
	})
	if err != nil && recorded {
		ev.Action, ev.Outcome, ev.Detail = storage.Undone(action, err), audit.OutcomeError, map[string]string{"error": err.Error()}
		l.cfg.Audit.Append(ev)
	}
	return err
}

// Set pairs the key node with a recovery server, in the place of the one
// before, with the code that was made there. by is the approver.
func (l *Link) Set(ctx context.Context, a kms.Actor, address, code, reason, by string) (name string, err error) {
	if name, err = l.pair(ctx, a, address, code, reason, by); err != nil {
		if e := l.cfg.Core.Report(a, "recovery.link.set", clip(address), nil, err); errors.Is(e, kms.ErrAudit) {
			return "", e
		}
		return "", err
	}
	l.cfg.Tell(a, Notice{What: NoticeSet, Server: name, Why: reason, By: by, At: l.cfg.Now().UTC()})
	l.reset()
	return name, nil
}

func clip(s string) string { return s[:min(len(s), 200)] }

// CheckAddress says what is wrong with an address.
func CheckAddress(address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || strings.ContainsAny(host, "/@?# ") || len(address) > 200 {
		return fmt.Errorf("%w: %q is not an address such as recovery.example.com:8300", kms.ErrInvalid, address)
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return fmt.Errorf("%w: %q has no port", kms.ErrInvalid, address)
	}
	return nil
}

func (l *Link) pair(ctx context.Context, a kms.Actor, address, code, reason, by string) (string, error) {
	c, err := identity.ParsePairCode(code)
	if err != nil {
		return "", fmt.Errorf("%w: %v", kms.ErrInvalid, err)
	}
	if err := CheckAddress(address); err != nil {
		return "", err
	}
	next := link{Address: address, Pin: stream.PinText(c.Key), Set: l.cfg.Now().UTC(), Takeover: true}
	cert, key, err := stream.NewCert("dvc-kms-" + l.cfg.Core.Region())
	if err != nil {
		return "", err
	}
	defer clear(key)
	next.Cert = cert
	// First, because a sealed key node cannot do it.
	if next.Key, err = l.cfg.Core.Encrypt(self, kms.RecoveryKey, key, next.bound()); err != nil {
		return "", err
	}
	own, err := stream.Pair(cert, key)
	if err != nil {
		return "", err
	}
	w := newWire(address, own, pinned(c.Key))
	defer w.close()
	if next.Name, err = w.pair(ctx, c.Secret[:], l.cfg.Core.Region()); err != nil {
		return "", err
	}
	detail := map[string]string{"server": next.Name, "key": next.Pin, "reason": reason}
	if by != "" {
		detail["approver"] = by
	}
	return next.Name, l.change(a, "recovery.link.set", address, detail, "", func(tx *storage.Tx) error {
		return errors.Join(save(tx, keyLink, next), tx.Delete(storage.BucketRecovery, keyStream), tx.Delete(storage.BucketRecovery, keyAt),
			tx.Delete(storage.BucketRecovery, keyCopy), tx.Delete(storage.BucketRecovery, keyWord))
	})
}

func pinned(want [32]byte) func([32]byte) error {
	return func(pin [32]byte) error {
		if pin != want {
			return stream.ErrPeer
		}
		return nil
	}
}

// bound ties the encrypted key to where it is for.
func (k link) bound() map[string]string {
	return map[string]string{"use": "recovery-server", "server": k.Pin}
}

// Off takes the recovery server out of use. What it has stays there.
func (l *Link) Off(a kms.Actor, reason, by string) error {
	var was *link
	detail := map[string]string{"reason": reason}
	if by != "" {
		detail["approver"] = by
	}
	err := l.change(a, "recovery.link.off", "", detail, "", func(tx *storage.Tx) (err error) {
		if was, err = load[link](tx, keyLink); err != nil {
			return err
		}
		if was == nil {
			return fmt.Errorf("%w: %v", kms.ErrInvalid, ErrOff)
		}
		detail["server"] = was.Name
		_, err = tx.KeepJournal(false)
		for _, key := range []string{keyLink, keyStream, keyAt, keyCopy, keyWord} {
			err = errors.Join(err, tx.Delete(storage.BucketRecovery, key))
		}
		return err
	})
	if err != nil {
		return err
	}
	l.cfg.Tell(a, Notice{What: NoticeOff, Server: was.Name, Why: reason, By: by, At: l.cfg.Now().UTC()})
	l.reset()
	return nil
}

// reset makes the link look at everything anew.
func (l *Link) reset() {
	l.quit()
	l.wake()
}

func (l *Link) quit() {
	l.line <- struct{}{}
	l.leave()
	<-l.line
}

// leave forgets the stream that goes on. The caller holds line.
func (l *Link) leave() {
	if g := l.now; g != nil {
		g.key.Wipe()
		if g.tail != nil {
			g.tail.Close()
		}
		g.w.close()
		l.now = nil
	}
	l.mu.Lock()
	if l.ready == nil {
		l.ready = errors.New("there is no connection")
	}
	l.mu.Unlock()
}

// AfterRestore prepares what is stored for a key node that was restored:
// it goes on sending to the same recovery server, in a stream of its own.
func AfterRestore(s *storage.Store) (linked bool, err error) {
	err = s.Update(func(tx *storage.Tx) error {
		k, err := load[link](tx, keyLink)
		if err != nil || k == nil {
			return err
		}
		linked, k.Takeover = true, true
		return errors.Join(save(tx, keyLink, k), tx.Delete(storage.BucketRecovery, keyStream), tx.Delete(storage.BucketRecovery, keyAt),
			tx.Delete(storage.BucketRecovery, keyCopy), tx.Delete(storage.BucketRecovery, keyWord))
	})
	return linked, err
}

// StreamIn is the ID of the stream that goes on in a store, for a restore
// to see that a whole copy and what came after it belong together.
func StreamIn(tx *storage.Tx) (string, error) {
	b, err := load[begun](tx, keyStream)
	if err != nil || b == nil {
		return "", err
	}
	return b.ID, nil
}

// Ready says whether a change can be confirmed now.
func (l *Link) Ready() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ready != nil {
		return fmt.Errorf("%w (%v)", ErrUnconfirmed, l.ready)
	}
	return nil
}

// Take hands a change over before it is made. See storage.Confirmer.
func (l *Link) Take(tx *storage.Tx, e storage.Entry) error {
	ctx, stop := context.WithTimeout(context.Background(), confirmIn)
	defer stop()
	// Everybody who needs a key waits as long as this does. So it does not
	// wait for a recovery server that is known not to answer.
	look := time.NewTicker(20 * time.Millisecond)
	defer look.Stop()
	for held := false; !held; {
		select {
		case l.line <- struct{}{}:
			held = true
		case <-look.C:
			if err := l.Ready(); err != nil {
				return err
			}
		case <-ctx.Done():
			l.mu.Lock()
			l.ready = cmp.Or(l.ready, errSlow)
			l.mu.Unlock()
			return l.Ready()
		}
	}
	defer func() { <-l.line }()
	g := l.now
	if g == nil || g.unsettled || g.broken != "" {
		return fmt.Errorf("%w (there is no connection)", ErrUnconfirmed)
	}
	before, err := tx.Waiting(g.change.Number, batch)
	if err != nil {
		return fmt.Errorf("%w (%v)", ErrUnconfirmed, err)
	}
	next := g.change.Number + 1
	if n := len(before); n > 0 {
		next = before[n-1].Number + 1
	}
	if next != e.Number {
		return fmt.Errorf("%w (too much waits to be sent before it)", ErrUnconfirmed)
	}
	o := &offer{g.id, g.change}
	for _, e := range append(before, e) {
		o.head = g.key.Follow(stream.Change, o.head, e.Raw)
	}
	l.offered = o
	if err := l.send(ctx, g, append(before, e)); err != nil {
		// Whether it arrived is not known. The next look at what is there
		// finds out.
		l.leave()
		l.wake()
		return fmt.Errorf("%w (%v)", ErrUnconfirmed, err)
	}
	g.unsettled = true
	return nil
}

// Settled says what became of a change that was taken.
func (l *Link) Settled(kept bool) {
	l.line <- struct{}{}
	if g := l.now; g != nil {
		g.unsettled = false
		if !kept {
			g.broken = notMade
		}
	}
	if kept {
		l.offered = nil
	}
	<-l.line
	l.wake()
}

const notMade = "a change arrived there that was then not made here"

// send sends all entries of the audit log that are there, then the
// changes: a change is never there without its record. The caller holds
// line.
func (l *Link) send(ctx context.Context, g *going, changes []storage.Entry) error {
	for {
		first, lines, err := g.tail.Next(batch)
		if err != nil {
			return err
		}
		if len(lines) == 0 {
			break
		}
		if first != g.audit.Number+1 {
			return fmt.Errorf("the audit log goes on with entry %d, not %d", first, g.audit.Number+1)
		}
		if err := l.frames(ctx, g, stream.Audit, &g.audit, lines); err != nil {
			return err
		}
	}
	var raws [][]byte
	for _, e := range changes {
		if e.Number > g.change.Number { // the others went with a confirmed change
			raws = append(raws, e.Raw)
		}
	}
	if len(raws) == 0 {
		return nil
	}
	return l.frames(ctx, g, stream.Change, &g.change, raws)
}

func (l *Link) frames(ctx context.Context, g *going, kind byte, h *stream.Head, plain [][]byte) error {
	at, other := *h, g.audit
	if kind == stream.Audit {
		other = g.change
	}
	var b []byte
	for _, p := range plain {
		f, err := g.key.Seal(kind, at, other, p)
		if err != nil {
			return err
		}
		b, at = f.Append(b), f.Head
	}
	over := l.slow()
	st, err := g.w.frames(ctx, 10*time.Second+time.Duration(len(b)>>20)*time.Second, g.id, b)
	over()
	if err != nil {
		return err
	}
	got := st.Change
	if kind == stream.Audit {
		got = st.Audit
	}
	if st.Stream != g.id || got != at {
		return errors.New("the recovery server says it has something else than it was sent")
	}
	*h = at
	l.mu.Lock()
	l.shown.Sent, l.shown.Free = l.cfg.Now().UTC(), st.Free
	l.mu.Unlock()
	return nil
}

var errSlow = errors.New("it is slow to answer")

// slow is called before something is sent, and what it returns when that
// is done. In between, after a while, no change can be confirmed.
func (l *Link) slow() (over func()) {
	done := false
	t := time.AfterFunc(slowAfter, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if !done && l.ready == nil {
			l.ready = errSlow
		}
	})
	return func() {
		t.Stop()
		l.mu.Lock()
		defer l.mu.Unlock()
		if done = true; l.ready == errSlow {
			l.ready = nil
		}
	}
}

// finish sends what is left and lets go of the stream. What is in memory
// for it is enough for that, on a key node that was just sealed too.
func (l *Link) finish(ctx context.Context) {
	l.line <- struct{}{}
	g := l.now
	<-l.line
	if g != nil {
		ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), lastFor)
		defer stop()
		if err := l.ship(ctx, g); err != nil {
			l.cfg.Logf("recovery: what happened last is not there yet: %v", err)
		}
	}
	l.quit()
	l.own, l.ownOf = tls.Certificate{}, ""
}

// Run keeps the recovery server up to date until ctx is done. The last
// that it sends is what happened until then.
func (l *Link) Run(ctx context.Context) {
	os.Remove(filepath.Join(l.cfg.Work, fileWork)) // of before a crash
	done := make(chan struct{})
	go func() { defer close(done); l.copies(ctx) }()
	defer func() {
		<-done
		l.finish(ctx)
	}()
	wait := l.pace.first
	for turns := 0; ; {
		more, err := l.step(ctx)
		if ctx.Err() != nil {
			return
		}
		if turns++; more && turns < 10 {
			continue // it is not known yet how it goes
		} else if more {
			err = errors.New("the stream begins over and over")
		}
		turns = 0
		pause := l.pace.beat
		l.judge(err)
		switch {
		case err != nil:
			l.quit()
			pause, wait = wait, min(2*wait, l.pace.most)
		default:
			wait = l.pace.first
			poke(l.soon)
		}
		// After a failure nothing is tried again before its time, however
		// much there is to send.
		woken := l.woken
		if err != nil {
			woken = nil
		}
		t := time.NewTimer(pause)
		select {
		case <-woken:
		case <-t.C:
		case <-ctx.Done():
		}
		t.Stop()
		if ctx.Err() != nil {
			return
		}
	}
}

var (
	errSealed  = errors.New("the key node is sealed")
	errForeign = errors.New("another key node sends to this recovery server as if it were this one")
)

// step brings the recovery server up to date once. more says that there is
// more to do at once.
func (l *Link) step(ctx context.Context) (more bool, err error) {
	var k *link
	var b *begun
	var at *position
	err = l.cfg.Store.View(func(tx *storage.Tx) (err error) {
		if k, err = load[link](tx, keyLink); err != nil {
			return err
		}
		if b, err = load[begun](tx, keyStream); err != nil {
			return err
		}
		at, err = load[position](tx, keyAt)
		return err
	})
	if err != nil {
		return false, err
	}
	l.mu.Lock()
	if k == nil {
		l.shown = Status{}
	} else {
		l.shown.On, l.shown.Address, l.shown.Name, l.shown.Set = true, k.Address, k.Name, k.Set
	}
	l.mu.Unlock()
	if l.cfg.Anew != "" && !l.anew {
		if err := l.void(b, l.cfg.Anew); err != nil {
			return false, err
		}
		l.anew = true
	}
	set := l.cfg.Core.KeySet()
	if k == nil || set == "" {
		l.finish(ctx)
		if k == nil {
			l.cannot(ErrOff)
		} else {
			l.cannot(errSealed)
		}
		return false, nil
	}

	l.line <- struct{}{}
	g := l.now
	broken := ""
	if g != nil {
		broken = g.broken
		if b != nil && broken == "" && g.change.Number-b.Change+g.audit.Number-b.Audit >= renewAfter {
			broken = "it is long enough"
		}
	}
	<-l.line
	if g != nil && (b == nil || b.ID != g.id) {
		l.quit() // another recovery server was set meanwhile
		return true, nil
	}
	if broken != "" || b != nil && b.Void == "" && b.Set != set {
		if broken == "" {
			broken = "the root key was changed"
		}
		if err := l.void(b, broken); err != nil {
			return false, err
		}
		l.quit()
		return true, nil
	}
	if g == nil {
		if err := l.join(ctx, *k, b, at, set); err != nil {
			return false, err
		}
		return true, nil
	}
	// What is on its way when the key node stops is not broken off: then it
	// would not be known whether it arrived, and nothing could follow it.
	ctx, stop := grace(ctx)
	defer stop()
	return false, l.ship(ctx, g)
}

// grace returns a context that ends a while after ctx does.
func grace(ctx context.Context) (context.Context, func()) {
	later, end := context.WithCancel(context.WithoutCancel(ctx))
	quit := context.AfterFunc(ctx, func() {
		select {
		case <-time.After(lastFor):
			end()
		case <-later.Done():
		}
	})
	return later, func() { quit(); end() }
}

// void writes down that a stream does not go on.
func (l *Link) void(b *begun, why string) error {
	if b == nil || b.Void != "" {
		return nil
	}
	b.Void = why
	return l.cfg.Store.Update(func(tx *storage.Tx) error { return save(tx, keyStream, b) })
}

// ship sends what is there.
func (l *Link) ship(ctx context.Context, g *going) error {
	for {
		l.line <- struct{}{}
		if l.now != g || g.unsettled || g.broken != "" {
			<-l.line
			return nil // somebody else will wake this
		}
		after := g.change.Number
		<-l.line

		var list []storage.Entry
		if err := l.cfg.Store.View(func(tx *storage.Tx) (err error) { list, err = tx.Waiting(after, batch); return err }); errors.Is(err, storage.ErrOverrun) {
			l.line <- struct{}{}
			g.broken = "too much waited, or the root key was changed"
			<-l.line
			l.wake()
			return nil
		} else if err != nil {
			return err
		}

		l.line <- struct{}{}
		if l.now != g || g.unsettled || g.broken != "" {
			<-l.line
			return nil
		}
		err := l.send(ctx, g, list)
		at, note := position{g.change, g.audit, g.tail.Hash()}, false
		now := l.cfg.Now()
		if err == nil && (g.noted.IsZero() || g.change.Number != g.saved || now.Sub(g.noted) >= noteEvery || now.Before(g.noted)) {
			note, g.noted, g.saved = true, now, g.change.Number
		}
		<-l.line
		if err != nil {
			return err
		}
		if note {
			if err := l.cfg.Store.Update(func(tx *storage.Tx) error {
				// A stream that was replaced meanwhile has another position.
				if id, err := StreamIn(tx); err != nil || id != g.id {
					return err
				}
				return errors.Join(save(tx, keyAt, at), tx.Taken(at.Change.Number))
			}); err != nil {
				return err
			}
		}
		l.able(g)
		if len(list) == 0 {
			break
		}
	}
	// Is it still what it was, and still there?
	l.mu.Lock()
	quiet := l.cfg.Now().Sub(l.shown.Sent) >= l.pace.beat/2
	l.mu.Unlock()
	if !quiet {
		return nil
	}
	st, err := g.w.state(ctx)
	if err != nil {
		return err
	}
	l.line <- struct{}{}
	defer func() { <-l.line }()
	if l.now == g && !g.unsettled && (st.Stream != g.id || st.Change != g.change || st.Audit != g.audit) {
		return errors.New("the recovery server is not where it was left") // joined anew
	}
	l.mu.Lock()
	l.shown.Sent, l.shown.Free = l.cfg.Now().UTC(), st.Free
	l.mu.Unlock()
	return nil
}

// cannot says why no change can be confirmed.
func (l *Link) cannot(why error) {
	l.mu.Lock()
	l.ready = why
	l.shown.Linked = false
	l.mu.Unlock()
}

// able says that one can, if a whole copy of this stream is there.
func (l *Link) able(g *going) {
	var c *copied
	err := l.cfg.Store.View(func(tx *storage.Tx) (err error) { c, err = load[copied](tx, keyCopy); return err })
	if err == nil && (c == nil || c.Stream != g.id) {
		err = errors.New("the first whole copy is still on its way")
	}
	l.mu.Lock()
	l.ready = err
	l.shown.Linked = true
	l.mu.Unlock()
}

// join finds out how far the recovery server is and goes on from there, or
// begins another stream.
func (l *Link) join(ctx context.Context, k link, b *begun, at *position, set string) error {
	own, err := l.identity(k, set)
	if err != nil {
		return err
	}
	pin, err := hex.DecodeString(k.Pin)
	if err != nil || len(pin) != 32 {
		return errors.New("recovery: the stored key of the recovery server is unreadable")
	}
	w := newWire(k.Address, own, pinned([32]byte(pin)))
	st, err := w.state(ctx)
	if err != nil {
		w.close()
		return err
	}
	why, sign := "", ""
	switch {
	case b == nil:
		why = "the first to this recovery server"
	case b.Void != "":
		why = b.Void
	case st.Stream != b.ID && !b.There && (st.Stream == b.After || k.Takeover):
		// It was about to begin.
	case st.Stream != b.ID && (st.Stream == "" || k.Takeover):
		why = "the recovery server does not have the one before any more"
		if b.There && !k.Takeover {
			sign = NoticeLess
		}
	case st.Stream != b.ID:
		w.close()
		return errForeign
	default:
		if at == nil {
			at = b.start()
		}
		if why, sign, err = l.fits(b, at, st); err != nil {
			w.close()
			return err
		}
	}
	known := k.Takeover || st.Stream == "" || b != nil && (st.Stream == b.ID || st.Stream == b.After)
	if why != "" {
		if !known {
			w.close()
			return errForeign
		}
		if sign != "" {
			l.odd(k, st, sign, why)
		}
		if b, err = l.begin(st.Stream, why); err != nil {
			w.close()
			return err
		}
		at = nil
	}
	if at == nil {
		at = b.start()
	}
	if st.Stream != b.ID {
		if st, err = w.begin(ctx, stream.Begin{Opening: b.Opening, After: st.Stream}); err != nil {
			w.close()
			return err
		}
	}
	if !b.There || k.Takeover {
		b.There, k.Takeover = true, false
		if err := l.cfg.Store.Update(func(tx *storage.Tx) error {
			cur, err := load[link](tx, keyLink)
			if err != nil || cur == nil || cur.Pin != k.Pin {
				return errors.Join(err, errors.New("the recovery server was changed meanwhile"))
			}
			return errors.Join(save(tx, keyLink, k), save(tx, keyStream, b))
		}); err != nil {
			w.close()
			return err
		}
	}
	return l.open(w, b, at)
}

// identity is what this key node shows to the recovery server. The key in it
// is decrypted once and then stays in memory until the key node is sealed,
// as it does in the connection: each time it is decrypted is on record, and
// a server that is away for a day would fill the log.
func (l *Link) identity(k link, set string) (tls.Certificate, error) {
	of := set + " " + k.Key
	if l.ownOf == of {
		return l.own, nil
	}
	key, err := l.cfg.Core.Decrypt(self, kms.RecoveryKey, k.Key, k.bound())
	if err != nil {
		return tls.Certificate{}, err
	}
	defer clear(key)
	own, err := stream.Pair(k.Cert, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	l.own, l.ownOf = own, of
	return own, nil
}

// open takes up a stream at a position.
func (l *Link) open(w *wire, b *begun, at *position) error {
	bk, err := l.cfg.Core.BackupKey()
	if err != nil {
		w.close()
		return err
	}
	defer bk.Wipe()
	raw, err := bk.UnwrapStream(b.Key)
	if err != nil {
		w.close()
		return fmt.Errorf("the key of the stream does not open: %w", err)
	}
	defer clear(raw)
	key, err := stream.NewKey(raw, b.ID)
	if err != nil {
		w.close()
		return err
	}
	tail, err := l.cfg.Audit.Tail(at.Audit.Number)
	if err != nil {
		w.close()
		return err
	}
	l.line <- struct{}{}
	l.leave()
	l.now = &going{w: w, id: b.ID, key: key, tail: tail, change: at.Change, audit: at.Audit}
	<-l.line
	l.mu.Lock()
	l.shown.Stream, l.shown.Began = b.ID, b.Created
	l.shown.Sent = l.cfg.Now().UTC()
	l.mu.Unlock()
	return nil
}

// fits compares how far the recovery server is with what this key node
// has, and moves at there. why says why the stream cannot go on, and sign
// what that is a sign of: one of NoticeBehind and NoticeLess, or nothing.
//
// The audit log comes first, and always. It is what somebody who did
// something here would want to be shorter.
func (l *Link) fits(b *begun, at *position, st stream.State) (why, sign string, err error) {
	last := l.last()
	if last < at.Audit.Number {
		return "the audit log here is shorter than what was sent of it", NoticeBehind, nil
	}
	tail, err := l.cfg.Audit.Tail(at.Audit.Number)
	if err != nil {
		return "", "", err
	}
	defer tail.Close()
	if tail.Hash() != at.Log {
		return "the audit log here is not the one that was sent", NoticeBehind, nil
	}
	if st.Change == at.Change && st.Audit == at.Audit {
		return "", "", nil
	}
	if st.Change.Number < at.Change.Number || st.Audit.Number < at.Audit.Number {
		return "the recovery server has less than it had", NoticeLess, nil
	}
	bk, err := l.cfg.Core.BackupKey()
	if err != nil {
		return "", "", err
	}
	defer bk.Wipe()
	raw, err := bk.UnwrapStream(b.Key)
	if err != nil {
		return "its key does not open", "", nil
	}
	defer clear(raw)
	key, err := stream.NewKey(raw, b.ID)
	if err != nil {
		return "", "", err
	}
	defer key.Wipe()

	if st.Audit.Number > last {
		return "it has more of the audit log than this key node", NoticeBehind, nil
	}
	h := at.Audit
	for h.Number < st.Audit.Number {
		_, lines, err := tail.Next(batch)
		if err != nil || len(lines) == 0 {
			return "", "", errors.Join(err, io.ErrUnexpectedEOF)
		}
		for _, line := range lines {
			if h.Number < st.Audit.Number {
				h = key.Follow(stream.Audit, h, line)
			}
		}
	}
	if h != st.Audit {
		return "it has other entries of the audit log than this key node", NoticeBehind, nil
	}
	at.Audit = h

	var list []storage.Entry
	var head uint64
	err = l.cfg.Store.View(func(tx *storage.Tx) (err error) {
		head, _ = tx.Journal()
		list, err = tx.Waiting(at.Change.Number, 1<<40)
		return err
	})
	if err != nil && !errors.Is(err, storage.ErrOverrun) {
		return "", "", err
	}
	// One change can be there although nothing is wrong: it was to be
	// confirmed, and then it was not made. If the key node stopped in
	// between, that looks the same as a store that was put back by one
	// change, so people are told.
	l.line <- struct{}{}
	o := l.offered
	<-l.line
	differs := func(why string) (string, string, error) {
		if o != nil && o.stream == b.ID && o.head == st.Change {
			return notMade, "", nil
		}
		return why, NoticeBehind, nil
	}
	if st.Change.Number > head {
		return differs("it has a change that this key node has not")
	}
	if err != nil {
		return "too much waited, or something else wrote to the store", "", nil
	}
	h = at.Change
	for _, e := range list {
		if h.Number == st.Change.Number {
			break
		}
		h = key.Follow(stream.Change, h, e.Raw)
	}
	if h != st.Change {
		return differs("it has another change than this key node")
	}
	at.Change = h
	return "", "", nil
}

func (l *Link) last() uint64 {
	seq, _ := l.cfg.Audit.Head()
	return seq
}

// odd puts on record, and tells people, that the two do not agree: this
// key node lacks something the recovery server was sent, because its disk
// was put back to an earlier state or a part of its audit log is gone; or
// the recovery server lacks something it said it had.
func (l *Link) odd(k link, st stream.State, sign, why string) {
	now := l.cfg.Now().UTC()
	l.cfg.Logf("warning: this key node and the recovery server do not agree: %s", why)
	if _, err := l.cfg.Audit.Append(audit.Event{Actor: self.Name, Source: self.Source, Action: "recovery." + sign, Target: k.Address, Outcome: audit.OutcomeError,
		Detail: map[string]string{"why": why, "stream": st.Stream, "there_audit": strconv.FormatUint(st.Audit.Number, 10), "there_change": strconv.FormatUint(st.Change.Number, 10)}}); err != nil {
		l.cfg.Logf("recovery: %v", err)
	}
	l.cfg.Tell(self, Notice{What: sign, Server: k.Name, At: now})
}

// begin writes down another stream. It is sent after that.
func (l *Link) begin(after, why string) (*begun, error) {
	bk, err := l.cfg.Core.BackupKey()
	if err != nil {
		return nil, err
	}
	defer bk.Wipe()
	raw := make([]byte, stream.KeySize)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	defer clear(raw)
	b := &begun{After: after, Opening: stream.Opening{Format: stream.Format, ID: stream.NewID(), Created: l.cfg.Now().UTC(), Version: l.cfg.Version,
		Region: l.cfg.Core.Region(), Set: bk.Set(), Threshold: bk.Threshold()}}
	if b.Key, err = bk.WrapStream(raw); err != nil {
		return nil, err
	}
	l.cfg.Logf("recovery: another stream begins: %s", why)
	detail := map[string]string{"stream": b.ID, "why": why}
	return b, l.change(self, "recovery.stream.begin", "", detail, "", func(tx *storage.Tx) error {
		if k, err := load[link](tx, keyLink); err != nil || k == nil {
			return errors.Join(err, ErrOff)
		}
		// From here on everything is sent. A whole copy, made after this,
		// has what was before. The entry this makes in the log is sent too.
		var err error
		if b.Change, err = tx.KeepJournal(true); err != nil {
			return err
		}
		b.Audit, b.Log = l.cfg.Audit.Head()
		return errors.Join(save(tx, keyStream, b), tx.Delete(storage.BucketRecovery, keyAt))
	})
}

// copies sends a whole copy when one is due.
func (l *Link) copies(ctx context.Context) {
	for {
		select {
		case <-l.soon:
		case <-ctx.Done():
			return
		}
		err := l.copyDue(ctx)
		if ctx.Err() != nil {
			return
		}
		l.mu.Lock()
		l.copied = err
		l.mu.Unlock()
		if err == nil {
			continue
		}
		l.cfg.Logf("recovery: a whole copy could not be sent: %v", err)
		l.wake()
		select {
		case <-time.After(l.pace.copyRetry):
		case <-ctx.Done():
			return
		}
	}
}

func (l *Link) copyDue(ctx context.Context) error {
	l.line <- struct{}{}
	g := l.now
	<-l.line
	if g == nil {
		return nil
	}
	var last *copied
	var b *begun
	if err := l.cfg.Store.View(func(tx *storage.Tx) (err error) {
		if last, err = load[copied](tx, keyCopy); err != nil {
			return err
		}
		b, err = load[begun](tx, keyStream)
		return err
	}); err != nil {
		return err
	}
	now := l.cfg.Now()
	if b == nil || b.ID != g.id || b.Void != "" {
		return nil
	}
	if last != nil && last.Stream == g.id && last.Print == l.print && now.Sub(last.At) < copyEvery && !now.Before(last.At) {
		return nil
	}
	// What comes from here on is in the same part as the copy, there. So
	// first this, and then the copy.
	id, err := g.w.beginCopy(ctx, g.id)
	if err != nil {
		return err
	}
	path := filepath.Join(l.cfg.Work, fileWork)
	defer os.Remove(path)
	m, err := l.cfg.Whole(path)
	if err != nil {
		return err
	}
	if m.Set != b.Set || m.Stream != g.id {
		return nil // another stream is about to begin, and this copy belongs to that
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sum, size := sha256.New(), int64(0)
	buf := make([]byte, stream.Piece)
	for {
		n, err := io.ReadFull(f, buf)
		if err == io.EOF {
			break
		}
		if err != nil && err != io.ErrUnexpectedEOF {
			return err
		}
		if err := g.w.piece(ctx, g.id, id, size, buf[:n]); err != nil {
			return err
		}
		sum.Write(buf[:n])
		size += int64(n)
	}
	if _, err := g.w.endCopy(ctx, g.id, stream.Copy{ID: id, Size: size, Sum: hex.EncodeToString(sum.Sum(nil))}); err != nil {
		return err
	}
	detail := map[string]string{"stream": g.id, "copy": id, "size": strconv.FormatInt(size, 10), "audit_seq": strconv.FormatUint(m.Seq, 10)}
	err = l.change(self, "recovery.copy", "", detail, "", func(tx *storage.Tx) error {
		if now, err := StreamIn(tx); err != nil || now != g.id {
			return errors.Join(err, errors.New("another stream began meanwhile"))
		}
		return save(tx, keyCopy, copied{g.id, m.Made, size, l.print, m.Seq})
	})
	l.wake()
	return err
}

// judge tells people when nothing gets to the recovery server, and when it
// does again.
func (l *Link) judge(err error) {
	now := l.cfg.Now().UTC()
	l.mu.Lock()
	kind, text := TroubleOther, ""
	if err != nil {
		kind, text = trouble(err), err.Error()
		if text != l.shown.Problem {
			defer l.cfg.Logf("recovery: %s", text)
		}
	} else if l.shown.On && l.copied != nil {
		kind, text = TroubleCopy, "a whole copy could not be sent: "+l.copied.Error()
	}
	l.shown.Problem, l.shown.Trouble = text, kind
	if text == "" {
		l.shown.Since, l.shown.Trouble = time.Time{}, ""
	} else if l.shown.Since.IsZero() {
		l.shown.Since = now
	}
	since := l.shown.Since
	name, address := l.shown.Name, l.shown.Address
	l.mu.Unlock()
	if err != nil {
		l.cannot(err)
	}

	var said *word
	if e := l.cfg.Store.View(func(tx *storage.Tx) (err error) { said, err = load[word](tx, keyWord); return err }); e != nil {
		l.cfg.Logf("%v", e)
	}
	tell := func(action, result string, n Notice, w word) {
		detail := map[string]string{}
		if text != "" {
			detail["reason"] = clip(text)
		}
		if err := l.change(self, action, address, detail, result, func(tx *storage.Tx) error { return save(tx, keyWord, w) }); err != nil {
			l.cfg.Logf("recovery: %v", err)
			return
		}
		n.At, n.Server = now, name
		l.cfg.Tell(self, n)
	}
	switch {
	case text == "":
		if said != nil && !said.Over && l.linked() {
			w := *said
			w.Over = true
			tell("recovery.back", "", Notice{What: NoticeBack, Since: said.Since}, w)
		}
	case now.Sub(since) < tellAfter && kind != TroubleForeign:
	case said != nil && !said.Over && now.Sub(said.Told) < tellAgain && said.Reason == kind:
	case said != nil && now.Sub(said.Told) < tellGap && !now.Before(said.Told):
	default:
		if said != nil && !said.Over {
			since = said.Since
		}
		tell("recovery.lost", audit.OutcomeError, Notice{What: NoticeLost, Reason: kind, Since: since}, word{Since: since, Reason: kind, Told: now})
	}
}

func (l *Link) linked() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.shown.Linked
}

func trouble(err error) string {
	var no *refused
	switch {
	case errors.Is(err, errForeign):
		return TroubleForeign
	case errors.Is(err, stream.ErrPeer):
		return TroubleRefused
	case errors.As(err, &no):
		switch no.code {
		case http.StatusInsufficientStorage:
			return TroubleFull
		case http.StatusForbidden:
			return TroubleRefused
		}
		return TroubleOther
	case strings.Contains(err.Error(), "bad certificate"): // what it says to a key it does not know
		return TroubleRefused
	case strings.HasPrefix(err.Error(), "the recovery server"):
		return TroubleAway
	}
	return TroubleOther
}

// Status is what there is to see of the link.
type Status struct {
	On      bool      `json:"on"`
	Address string    `json:"address,omitempty"`
	Name    string    `json:"name,omitempty"`
	Set     time.Time `json:"set,omitzero"`
	Linked  bool      `json:"linked"` // it has everything, or all but what is on its way
	Problem string    `json:"problem,omitempty"`
	Trouble string    `json:"trouble,omitempty"` // what kind of problem it is
	Since   time.Time `json:"since,omitzero"`    // of the problem
	Stream  string    `json:"stream,omitempty"`
	Began   time.Time `json:"began,omitzero"`
	Sent    time.Time `json:"sent,omitzero"` // when it last said that it has everything
	Free    int64     `json:"free,omitempty"`
	// Waiting changes are only here. Without a whole copy of the stream
	// nothing there is of use yet.
	Waiting uint64    `json:"waiting"`
	Copy    time.Time `json:"copy,omitzero"`
	Size    int64     `json:"size,omitempty"`
	Confirm string    `json:"confirm,omitempty"` // why new keys cannot be made now
}

// Status returns it.
func (l *Link) Status() (Status, error) {
	l.mu.Lock()
	s := l.shown
	if l.ready != nil {
		s.Confirm = l.ready.Error()
	}
	l.mu.Unlock()
	err := l.cfg.Store.View(func(tx *storage.Tx) error {
		k, err := load[link](tx, keyLink)
		if err != nil {
			return err
		}
		if k == nil {
			s = Status{}
			return nil
		}
		s.On, s.Address, s.Name, s.Set = true, k.Address, k.Name, k.Set
		at, err := load[position](tx, keyAt)
		if err != nil {
			return err
		}
		b, err := load[begun](tx, keyStream)
		if err != nil {
			return err
		}
		if head, on := tx.Journal(); on && b != nil {
			from := b.Change
			if at != nil {
				from = at.Change.Number
			}
			s.Waiting = head - min(from, head)
		}
		if c, err := load[copied](tx, keyCopy); err != nil {
			return err
		} else if c != nil && b != nil && c.Stream == b.ID {
			s.Copy, s.Size = c.At, c.Size
		}
		return nil
	})
	return s, err
}

package kms

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/storage"
)

var tester = Actor{Name: "tester", Source: "test"}

// node is a key node on a temporary directory, with a clock the test moves.
type node struct {
	t      *testing.T
	dir    string
	store  *storage.Store
	log    *audit.Log
	core   *Core
	clock  time.Time
	shares [][]byte
}

func (n *node) now() time.Time { return n.clock }

func newNode(t *testing.T) *node {
	t.Helper()
	n := &node{t: t, dir: t.TempDir(), clock: time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)}
	n.open()
	t.Cleanup(n.close)
	return n
}

func (n *node) open() {
	n.t.Helper()
	var err error
	if n.store, err = storage.Open(filepath.Join(n.dir, "kms.db")); err != nil {
		n.t.Fatal(err)
	}
	if n.log, err = audit.Open(filepath.Join(n.dir, "audit.log")); err != nil {
		n.t.Fatal(err)
	}
	n.log.SetClock(n.now)
	if n.core, err = New(Config{Store: n.store, Audit: n.log, Region: "kr", Now: n.now}); err != nil {
		n.t.Fatal(err)
	}
}

func (n *node) close() {
	n.log.Close()
	n.store.Close()
}

// restart closes the node and opens it again from disk, as after a reboot.
func (n *node) restart() {
	n.t.Helper()
	n.close()
	n.open()
}

func (n *node) init() {
	n.t.Helper()
	shares, err := n.core.Init(tester, 5, 3)
	if err != nil {
		n.t.Fatal(err)
	}
	n.shares = shares
}

func (n *node) unseal(idx ...int) {
	n.t.Helper()
	for _, i := range idx {
		if _, err := n.core.Unseal(tester, n.shares[i]); err != nil {
			n.t.Fatal(err)
		}
	}
	if n.core.Status().Sealed {
		n.t.Fatal("still sealed")
	}
}

// ready returns an initialized, unsealed node.
func ready(t *testing.T) *node {
	t.Helper()
	n := newNode(t)
	n.init()
	n.unseal(0, 2, 4)
	return n
}

func (n *node) auditText() string {
	n.t.Helper()
	b, err := os.ReadFile(filepath.Join(n.dir, "audit.log"))
	if err != nil {
		n.t.Fatal(err)
	}
	return string(b)
}

func mustErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got error %v, want %v", err, want)
	}
}

func TestInitUnsealSeal(t *testing.T) {
	n := newNode(t)
	if s := n.core.Status(); s.Initialized || !s.Sealed {
		t.Fatalf("fresh node: %+v", s)
	}
	if _, err := n.core.Encrypt(tester, OTPSeedKey, []byte("x"), nil); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("encrypt before init: %v", err)
	}
	if _, err := n.core.Init(tester, 2, 3); !errors.Is(err, ErrInvalid) {
		t.Fatalf("init with fewer shares than the threshold: %v", err)
	}
	n.init()
	if len(n.shares) != 5 {
		t.Fatalf("%d shares", len(n.shares))
	}
	s := n.core.Status()
	if !s.Initialized || !s.Sealed || s.Shares != 5 || s.Threshold != 3 {
		t.Fatalf("after init: %+v", s)
	}
	if _, err := n.core.Init(tester, 5, 3); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("second init: %v", err)
	}
	if _, err := n.core.Encrypt(tester, OTPSeedKey, []byte("x"), nil); !errors.Is(err, ErrSealed) {
		t.Fatalf("encrypt while sealed: %v", err)
	}

	// Two shares are not enough; the same share twice counts once.
	for _, i := range []int{1, 1, 3} {
		st, err := n.core.Unseal(tester, n.shares[i])
		if err != nil {
			t.Fatal(err)
		}
		if !st.Sealed {
			t.Fatal("unsealed with two shares")
		}
	}
	if p := n.core.Status().Progress; p != 2 {
		t.Fatalf("progress %d, want 2", p)
	}
	st, err := n.core.Unseal(tester, n.shares[4])
	if err != nil || st.Sealed || st.Progress != 0 {
		t.Fatalf("third share: %+v %v", st, err)
	}
	keys, err := n.core.ListKeys()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, k := range keys {
		names = append(names, k.Name)
	}
	if got := strings.Join(names, ","); got != "audit-sign,mail-cred,node-ca,otp-seed,recovery,vault-cred-kr" {
		t.Fatalf("keys after init: %s", got)
	}

	if err := n.core.Seal(tester); err != nil {
		t.Fatal(err)
	}
	if !n.core.Status().Sealed {
		t.Fatal("not sealed after Seal")
	}
	if _, err := n.core.ListKeys(); !errors.Is(err, ErrSealed) {
		t.Fatalf("list keys while sealed: %v", err)
	}
}

func TestUnsealWithWrongShares(t *testing.T) {
	n := newNode(t)
	n.init()
	n.older() // nothing tells it a wrong share before all are entered
	other := newNode(t)
	other.init()

	// A share from another key node, mixed with two real ones.
	n.core.Unseal(tester, n.shares[0])
	n.core.Unseal(tester, n.shares[1])
	foreign := append([]byte{}, other.shares[2]...)
	st, err := n.core.Unseal(tester, foreign)
	mustErr(t, err, ErrUnsealFailed)
	if !st.Sealed || st.Progress != 0 {
		t.Fatalf("after a failed unseal: %+v", st)
	}
	// Malformed shares are refused without touching the progress.
	n.core.Unseal(tester, n.shares[0])
	for _, bad := range [][]byte{nil, {1, 2, 3}, append([]byte{0}, n.shares[0][1:]...), append([]byte{9}, n.shares[0][1:]...)} {
		if _, err := n.core.Unseal(tester, bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("malformed share %v: %v", bad, err)
		}
	}
	if p := n.core.Status().Progress; p != 1 {
		t.Fatalf("progress %d after malformed shares, want 1", p)
	}
	if st, err := n.core.ResetUnseal(tester); err != nil || st.Progress != 0 {
		t.Fatalf("reset: %+v %v", st, err)
	}
	// The real shares still work afterwards.
	n.unseal(4, 3, 2)
}

func TestQuorum(t *testing.T) {
	t.Run("now", func(t *testing.T) { testQuorum(t, false) })
	t.Run("initialized by an earlier version", func(t *testing.T) { testQuorum(t, true) })
}

func testQuorum(t *testing.T, older bool) {
	n := newNode(t)
	mustErr(t, n.core.Quorum(tester, "a test", nil), ErrNotInitialized)
	n.init()
	wrong := ErrInvalid // told by itself
	if older {
		n.older()
		wrong = ErrUnsealFailed // told when all are put together
	}
	mustErr(t, n.core.Quorum(tester, "a test", n.shares[:3]), ErrSealed)
	n.unseal(0, 1, 2)
	other := newNode(t)
	other.init()

	pick := func(idx ...int) (out [][]byte) {
		for _, i := range idx {
			out = append(out, append([]byte{}, n.shares[i]...))
		}
		return out
	}
	for _, good := range [][][]byte{pick(0, 1, 2), pick(4, 2, 3), pick(0, 1, 2, 3, 4)} {
		if err := n.core.Quorum(tester, "a test", good); err != nil {
			t.Fatal(err)
		}
	}
	bent := pick(0, 1, 2)
	bent[1][7] ^= 1
	for name, c := range map[string]struct {
		shares [][]byte
		err    error
	}{
		"none":                      {nil, ErrInvalid},
		"one short":                 {pick(0, 1), ErrInvalid},
		"the same twice":            {append(pick(0, 1), pick(1)...), ErrInvalid},
		"one of another key node":   {append(pick(0, 1), other.shares[2]), wrong},
		"all of another key node":   {other.shares[:3], wrong},
		"one bit off":               {bent, wrong},
		"a wrong one beyond enough": {append(pick(0, 1, 2), other.shares[3]), wrong},
		"not a share":               {append(pick(0, 1), []byte{1, 2, 3}), ErrInvalid},
		"number zero":               {append(pick(0, 1), append([]byte{0}, n.shares[2][1:]...)), ErrInvalid},
		"a number never given out":  {append(pick(0, 1), append([]byte{9}, n.shares[2][1:]...)), ErrInvalid},
	} {
		if err := n.core.Quorum(tester, "a test", c.shares); !errors.Is(err, c.err) {
			t.Errorf("%s: %v, want %v", name, err, c.err)
		}
	}
	// It leaves the key node as it was: unsealed, with no share entered.
	if st := n.core.Status(); st.Sealed || st.Progress != 0 {
		t.Fatalf("after asking: %+v", st)
	}
	raw, err := os.ReadFile(filepath.Join(n.dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"action":"sys.quorum","target":"a test","outcome":"ok","detail":{"shares":"5,3,4"}`, `"action":"sys.quorum","target":"a test","outcome":"error"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("the audit log lacks %s", want)
		}
	}
	for i, s := range n.shares {
		if strings.Contains(string(raw), hex.EncodeToString(s[1:])) {
			t.Errorf("the audit log holds share %d", i+1)
		}
	}
	// Without its record a quorum does not count.
	n.log.Close()
	mustErr(t, n.core.Quorum(tester, "a test", pick(0, 1, 2)), ErrAudit)
}

func TestStateSurvivesRestart(t *testing.T) {
	n := ready(t)
	ct, err := n.core.Encrypt(tester, OTPSeedKey, []byte("seed"), map[string]string{"user": "kim.storage"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.core.RotateKey(tester, OTPSeedKey); err != nil {
		t.Fatal(err)
	}
	n.restart()
	s := n.core.Status()
	if !s.Initialized || !s.Sealed {
		t.Fatalf("after restart: %+v", s)
	}
	n.unseal(1, 2, 3)
	k, err := n.core.Key(OTPSeedKey)
	if err != nil || k.Latest != 2 {
		t.Fatalf("key after restart: %+v %v", k, err)
	}
	pt, err := n.core.Decrypt(tester, OTPSeedKey, ct, map[string]string{"user": "kim.storage"})
	if err != nil || string(pt) != "seed" {
		t.Fatalf("decrypt after restart: %q %v", pt, err)
	}
}

func TestEncryptDecrypt(t *testing.T) {
	n := ready(t)
	ctx := map[string]string{"user": "kim.storage", "purpose": "otp"}
	for _, plain := range [][]byte{nil, []byte("a"), bytes.Repeat([]byte{0xAB}, MaxPlaintext)} {
		ct, err := n.core.Encrypt(tester, OTPSeedKey, plain, ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(ct, "dvck.v1.") {
			t.Fatalf("ciphertext %q", ct[:16])
		}
		got, err := n.core.Decrypt(tester, OTPSeedKey, ct, ctx)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("round trip of %d bytes: %v", len(plain), err)
		}
	}
	if _, err := n.core.Encrypt(tester, OTPSeedKey, make([]byte, MaxPlaintext+1), ctx); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized plaintext: %v", err)
	}
	if _, err := n.core.Encrypt(tester, "no-such-key", []byte("x"), ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown key: %v", err)
	}
	if _, err := n.core.Encrypt(tester, AuditKey, []byte("x"), ctx); !errors.Is(err, ErrInvalid) {
		t.Fatalf("encrypting with a signing key: %v", err)
	}

	// Two encryptions of the same value differ.
	a, _ := n.core.Encrypt(tester, OTPSeedKey, []byte("same"), ctx)
	b, _ := n.core.Encrypt(tester, OTPSeedKey, []byte("same"), ctx)
	if a == b {
		t.Fatal("two encryptions of the same value are identical")
	}
}

func TestDecryptRefusesWhatDoesNotFit(t *testing.T) {
	n := ready(t)
	if _, err := n.core.CreateKey(tester, "other", TypeAES); err != nil {
		t.Fatal(err)
	}
	ctx := map[string]string{"region": "kr", "device": "isilon-prod-01"}
	ct, err := n.core.Encrypt(tester, OTPSeedKey, []byte("secret"), ctx)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := parseEnvelope(ct)

	flip := func(mod func(*envelope)) string {
		c := *e
		c.wrapNonce = append([]byte{}, e.wrapNonce...)
		c.wrapped = append([]byte{}, e.wrapped...)
		c.dataNonce = append([]byte{}, e.dataNonce...)
		c.data = append([]byte{}, e.data...)
		mod(&c)
		return c.String()
	}
	cases := []struct {
		name, key, ct string
		ctx           map[string]string
	}{
		{"another context value", OTPSeedKey, ct, map[string]string{"region": "kr", "device": "isilon-dr-01"}},
		{"a missing context entry", OTPSeedKey, ct, map[string]string{"region": "kr"}},
		{"an extra context entry", OTPSeedKey, ct, map[string]string{"region": "kr", "device": "isilon-prod-01", "x": ""}},
		{"no context", OTPSeedKey, ct, nil},
		{"another key", "other", ct, ctx},
		{"a changed data byte", OTPSeedKey, flip(func(c *envelope) { c.data[0] ^= 1 }), ctx},
		{"a changed data nonce", OTPSeedKey, flip(func(c *envelope) { c.dataNonce[0] ^= 1 }), ctx},
		{"a changed wrapped key", OTPSeedKey, flip(func(c *envelope) { c.wrapped[0] ^= 1 }), ctx},
		{"a changed wrap nonce", OTPSeedKey, flip(func(c *envelope) { c.wrapNonce[0] ^= 1 }), ctx},
		{"a changed version", OTPSeedKey, flip(func(c *envelope) { c.version = 2 }), ctx},
		{"a truncated ciphertext", OTPSeedKey, ct[:len(ct)-8], ctx},
		{"not a ciphertext", OTPSeedKey, "hello", ctx},
		{"an empty ciphertext", OTPSeedKey, "", ctx},
	}
	for _, c := range cases {
		if pt, err := n.core.Decrypt(tester, c.key, c.ct, c.ctx); !errors.Is(err, ErrDecrypt) || pt != nil {
			t.Errorf("%s: got %q, %v", c.name, pt, err)
		}
	}
	// The untouched ciphertext still decrypts.
	if pt, err := n.core.Decrypt(tester, OTPSeedKey, ct, ctx); err != nil || string(pt) != "secret" {
		t.Fatalf("original: %q %v", pt, err)
	}
}

func TestContextEncodingIsUnambiguous(t *testing.T) {
	// Entries must not be able to slide into each other.
	a := aad("data", "k", 0, map[string]string{"ab": "c"})
	b := aad("data", "k", 0, map[string]string{"a": "bc"})
	c := aad("data", "k", 0, map[string]string{"a": "b", "c": ""})
	d := aad("data", "ka", 0, map[string]string{"b": "c"})
	all := [][]byte{a, b, c, d}
	for i := range all {
		for j := i + 1; j < len(all); j++ {
			if bytes.Equal(all[i], all[j]) {
				t.Fatalf("inputs %d and %d give the same associated data", i, j)
			}
		}
	}
	// Order of the map must not matter.
	x := aad("wrap", "k", 3, map[string]string{"a": "1", "b": "2", "c": "3"})
	for i := 0; i < 20; i++ {
		if !bytes.Equal(x, aad("wrap", "k", 3, map[string]string{"c": "3", "b": "2", "a": "1"})) {
			t.Fatal("associated data depends on map order")
		}
	}
}

func TestRotateRewrap(t *testing.T) {
	n := ready(t)
	ctx := map[string]string{"user": "oh.san"}
	old, err := n.core.Encrypt(tester, OTPSeedKey, []byte("v1 value"), ctx)
	if err != nil {
		t.Fatal(err)
	}
	k, err := n.core.RotateKey(tester, OTPSeedKey)
	if err != nil || k.Latest != 2 || len(k.Versions) != 2 {
		t.Fatalf("rotate: %+v %v", k, err)
	}
	if k.Versions[0].State != VersionDecryptOnly || k.Versions[1].State != VersionCurrent {
		t.Fatalf("version states after a rotation: %+v", k.Versions)
	}
	fresh, _ := n.core.Encrypt(tester, OTPSeedKey, []byte("v2 value"), ctx)
	if e, _ := parseEnvelope(fresh); e.version != 2 {
		t.Fatalf("new ciphertext uses version %d", e.version)
	}
	if pt, err := n.core.Decrypt(tester, OTPSeedKey, old, ctx); err != nil || string(pt) != "v1 value" {
		t.Fatalf("old ciphertext after rotation: %q %v", pt, err)
	}

	moved, err := n.core.Rewrap(tester, OTPSeedKey, old, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := parseEnvelope(moved); e.version != 2 {
		t.Fatalf("re-wrapped ciphertext uses version %d", e.version)
	}
	if pt, err := n.core.Decrypt(tester, OTPSeedKey, moved, ctx); err != nil || string(pt) != "v1 value" {
		t.Fatalf("re-wrapped ciphertext: %q %v", pt, err)
	}
	if _, err := n.core.Rewrap(tester, OTPSeedKey, old, map[string]string{"user": "someone-else"}); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("re-wrap with another context: %v", err)
	}
}

// Disabling stops a whole key at once, and enabling brings it back as it
// was.
func TestDisableKey(t *testing.T) {
	n := ready(t)
	ctx := map[string]string{"user": "oh.san"}
	ct, _ := n.core.Encrypt(tester, OTPSeedKey, []byte("seed"), ctx)
	n.core.RotateKey(tester, OTPSeedKey)
	n.core.PutSecret(tester, "isilon-prod-01", "svc-gate", KindPassword, []byte("pw-1"))

	k, err := n.core.DisableKey(tester, OTPSeedKey)
	if err != nil || k.State != StateDisabled {
		t.Fatalf("disable: %+v %v", k, err)
	}
	if _, err := n.core.Encrypt(tester, OTPSeedKey, []byte("x"), ctx); !errors.Is(err, ErrKeyState) {
		t.Fatalf("encrypt with a disabled key: %v", err)
	}
	if pt, err := n.core.Decrypt(tester, OTPSeedKey, ct, ctx); !errors.Is(err, ErrKeyState) || pt != nil {
		t.Fatalf("decrypt with a disabled key: %q %v", pt, err)
	}
	if _, err := n.core.Rewrap(tester, OTPSeedKey, ct, ctx); !errors.Is(err, ErrKeyState) {
		t.Fatalf("re-wrap with a disabled key: %v", err)
	}
	if _, err := n.core.RotateKey(tester, OTPSeedKey); !errors.Is(err, ErrKeyState) {
		t.Fatalf("rotating a disabled key: %v", err)
	}
	if _, err := n.core.DisableKey(tester, OTPSeedKey); !errors.Is(err, ErrKeyState) {
		t.Fatalf("disabling twice: %v", err)
	}
	// Other keys are not touched.
	if _, _, err := n.core.GetSecret(tester, "isilon-prod-01", "svc-gate", 0, ""); err != nil {
		t.Fatalf("the vault while another key is disabled: %v", err)
	}

	// The state is kept across a restart.
	n.restart()
	n.unseal(0, 1, 2)
	if _, err := n.core.Decrypt(tester, OTPSeedKey, ct, ctx); !errors.Is(err, ErrKeyState) {
		t.Fatalf("decrypt with a disabled key after a restart: %v", err)
	}
	if k, err := n.core.EnableKey(tester, OTPSeedKey); err != nil || k.State != StateActive {
		t.Fatalf("enable: %+v %v", k, err)
	}
	if pt, err := n.core.Decrypt(tester, OTPSeedKey, ct, ctx); err != nil || string(pt) != "seed" {
		t.Fatalf("decrypt after enabling again: %q %v", pt, err)
	}
	if _, err := n.core.EnableKey(tester, OTPSeedKey); !errors.Is(err, ErrInvalid) {
		t.Fatalf("enabling an active key: %v", err)
	}
	if _, err := n.core.DisableKey(tester, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown key: %v", err)
	}

	// With the vault key disabled, the vault neither gives nor takes.
	if _, err := n.core.DisableKey(tester, VaultKey("kr")); err != nil {
		t.Fatal(err)
	}
	if val, _, err := n.core.GetSecret(tester, "isilon-prod-01", "svc-gate", 0, ""); !errors.Is(err, ErrKeyState) || val != nil {
		t.Fatalf("reading the vault with its key disabled: %q %v", val, err)
	}
	if _, err := n.core.PutSecret(tester, "isilon-prod-01", "svc-gate", KindPassword, []byte("pw-2")); !errors.Is(err, ErrKeyState) {
		t.Fatalf("writing the vault with its key disabled: %v", err)
	}
	for _, want := range []string{`"action":"key.disable","target":"otp-seed","outcome":"ok"`, `"action":"key.enable","target":"otp-seed","outcome":"ok"`} {
		if !strings.Contains(n.auditText(), want) {
			t.Errorf("audit log lacks %s", want)
		}
	}
}

// The audit log keeps being signed while the audit key is disabled for
// callers.
func TestDisabledAuditKeyStillSignsTheLog(t *testing.T) {
	n := ready(t)
	if _, err := n.core.DisableKey(tester, AuditKey); err != nil {
		t.Fatal(err)
	}
	if _, err := n.core.Sign(tester, AuditKey, []byte("m")); !errors.Is(err, ErrKeyState) {
		t.Fatalf("a caller signing with the disabled audit key: %v", err)
	}
	n.core.Encrypt(tester, OTPSeedKey, []byte("x"), nil)
	pubs, err := n.core.PublicKeys(AuditKey)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[int]ed25519.PublicKey{}
	for v, p := range pubs {
		keys[v] = p
	}
	rep, err := audit.Verify(strings.NewReader(n.auditText()), keys)
	if err != nil {
		t.Fatal(err)
	}
	if rep.UnsignedTail() != 0 {
		t.Fatalf("%d entries at the end of the log are unsigned", rep.UnsignedTail())
	}
}

func TestKeyDeletion(t *testing.T) {
	n := ready(t)
	ctx := map[string]string{"device": "lab-01"}
	if _, err := n.core.CreateKey(tester, "vault-cred-lab", TypeAES); err != nil {
		t.Fatal(err)
	}
	ct, _ := n.core.Encrypt(tester, "vault-cred-lab", []byte("value"), ctx)

	// The keys the key node needs are never deleted.
	for _, name := range []string{AuditKey, OTPSeedKey, VaultKey("kr")} {
		n.core.DisableKey(tester, name)
		if _, err := n.core.ScheduleKeyDeletion(tester, name); !errors.Is(err, ErrInvalid) {
			t.Fatalf("scheduling the deletion of %s: %v", name, err)
		}
		if _, err := n.core.EnableKey(tester, name); err != nil {
			t.Fatal(err)
		}
	}
	// A key has to be disabled first.
	if _, err := n.core.ScheduleKeyDeletion(tester, "vault-cred-lab"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("scheduling the deletion of an active key: %v", err)
	}
	n.core.DisableKey(tester, "vault-cred-lab")
	k, err := n.core.ScheduleKeyDeletion(tester, "vault-cred-lab")
	if err != nil {
		t.Fatal(err)
	}
	want := n.clock.Add(DeletionGraceDays * 24 * time.Hour)
	if k.State != StatePendingDeletion || k.DeleteAfter == nil || !k.DeleteAfter.Equal(want) || k.System {
		t.Fatalf("scheduled key: %+v", k)
	}
	if _, err := n.core.Decrypt(tester, "vault-cred-lab", ct, ctx); !errors.Is(err, ErrKeyState) {
		t.Fatalf("decrypt with a key pending deletion: %v", err)
	}
	if _, err := n.core.EnableKey(tester, "vault-cred-lab"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("enabling a key pending deletion without cancelling: %v", err)
	}

	// Cancel, and nothing is lost.
	if k, err := n.core.CancelKeyDeletion(tester, "vault-cred-lab"); err != nil || k.State != StateDisabled || k.DeleteAfter != nil {
		t.Fatalf("cancel: %+v %v", k, err)
	}
	n.core.EnableKey(tester, "vault-cred-lab")
	if pt, err := n.core.Decrypt(tester, "vault-cred-lab", ct, ctx); err != nil || string(pt) != "value" {
		t.Fatalf("decrypt after cancelling the deletion: %q %v", pt, err)
	}
	if _, err := n.core.CancelKeyDeletion(tester, "vault-cred-lab"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cancelling when nothing is scheduled: %v", err)
	}

	// Schedule again and let the time pass.
	n.core.DisableKey(tester, "vault-cred-lab")
	if _, err := n.core.ScheduleKeyDeletion(tester, "vault-cred-lab"); err != nil {
		t.Fatal(err)
	}
	n.clock = n.clock.Add(DeletionGraceDays*24*time.Hour - time.Second)
	if done, err := n.core.PurgeDue(System); err != nil || done != 0 {
		t.Fatalf("purge one second early: %d %v", done, err)
	}
	n.clock = n.clock.Add(time.Second)
	if done, err := n.core.PurgeDue(System); err != nil || done != 1 {
		t.Fatalf("purge when due: %d %v", done, err)
	}
	k, _ = n.core.Key("vault-cred-lab")
	if k.State != StateDestroyed || k.Versions[0].State != VersionRetired || k.Versions[0].Retired == nil {
		t.Fatalf("after purge: %+v", k)
	}
	for name, call := range map[string]func() error{
		"cancel": func() error { _, err := n.core.CancelKeyDeletion(tester, "vault-cred-lab"); return err },
		"enable": func() error { _, err := n.core.EnableKey(tester, "vault-cred-lab"); return err },
	} {
		if err := call(); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s on a destroyed key: %v", name, err)
		}
	}
	if _, err := n.core.RotateKey(tester, "vault-cred-lab"); !errors.Is(err, ErrKeyState) {
		t.Fatalf("rotating a destroyed key: %v", err)
	}
	if _, err := n.core.CreateKey(tester, "vault-cred-lab", TypeAES); !errors.Is(err, ErrExists) {
		t.Fatalf("reusing the name of a destroyed key: %v", err)
	}
	// The key material is gone from disk too, not only from memory.
	n.restart()
	n.unseal(0, 1, 2)
	if _, err := n.core.Decrypt(tester, "vault-cred-lab", ct, ctx); !errors.Is(err, ErrKeyState) {
		t.Fatalf("decrypt with a destroyed key: %v", err)
	}
	n.core.mu.RLock()
	gone := len(n.core.ring.Keys["vault-cred-lab"].Versions[0].Material) == 0
	n.core.mu.RUnlock()
	if !gone {
		t.Fatal("destroyed key still has key material after a restart")
	}
	if done, err := n.core.PurgeDue(System); err != nil || done != 0 {
		t.Fatalf("second purge: %d %v", done, err)
	}
}

func TestRetireVersion(t *testing.T) {
	n := ready(t)
	// A signing key: the old version's signatures still verify.
	n.core.CreateKey(tester, "recording-sign", TypeEd25519)
	msg := []byte("sha256 of a session recording")
	sig, _ := n.core.Sign(tester, "recording-sign", msg)
	if _, err := n.core.RetireVersion(tester, "recording-sign", 1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("retiring the current version: %v", err)
	}
	n.core.RotateKey(tester, "recording-sign")
	k, err := n.core.RetireVersion(tester, "recording-sign", 1)
	if err != nil || k.Versions[0].State != VersionRetired || k.Versions[1].State != VersionCurrent {
		t.Fatalf("retire: %+v %v", k, err)
	}
	if ok, err := n.core.Verify("recording-sign", msg, sig); err != nil || !ok {
		t.Fatalf("a signature of a retired version: %v %v", ok, err)
	}
	if _, err := n.core.RetireVersion(tester, "recording-sign", 1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("retiring twice: %v", err)
	}
	if _, err := n.core.RetireVersion(tester, "recording-sign", 9); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown version: %v", err)
	}

	// A key whose values callers keep: the key node cannot tell whether
	// the version is still needed, so it does not destroy it.
	ctx := map[string]string{"user": "oh.san"}
	ct, _ := n.core.Encrypt(tester, OTPSeedKey, []byte("seed"), ctx)
	n.core.RotateKey(tester, OTPSeedKey)
	if _, err := n.core.RetireVersion(tester, OTPSeedKey, 1); !errors.Is(err, ErrInvalid) {
		t.Fatalf("retiring a version of a key whose values the key node does not hold: %v", err)
	}
	if pt, err := n.core.Decrypt(tester, OTPSeedKey, ct, ctx); err != nil || string(pt) != "seed" {
		t.Fatalf("decrypt after the refused retirement: %q %v", pt, err)
	}
}

func TestSignVerify(t *testing.T) {
	n := ready(t)
	if _, err := n.core.CreateKey(tester, "recording-sign", TypeEd25519); err != nil {
		t.Fatal(err)
	}
	msg := []byte("sha256 of a session recording")
	sig, err := n.core.Sign(tester, "recording-sign", msg)
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, m []byte, s string, want bool) {
		t.Helper()
		ok, err := n.core.Verify(name, m, s)
		if err != nil || ok != want {
			t.Fatalf("verify: %v %v, want %v", ok, err, want)
		}
	}
	check("recording-sign", msg, sig, true)
	check("recording-sign", []byte("another message"), sig, false)
	check("recording-sign", msg, "dvcs.v1.AAAA", false)
	check("recording-sign", msg, "garbage", false)
	check(AuditKey, msg, sig, false)
	if _, err := n.core.Sign(tester, OTPSeedKey, msg); !errors.Is(err, ErrInvalid) {
		t.Fatalf("signing with an encryption key: %v", err)
	}

	// After a rotation the old signature still verifies, and it can be
	// checked outside the key node with the exported public keys.
	n.core.RotateKey(tester, "recording-sign")
	check("recording-sign", msg, sig, true)
	n.core.DisableKey(tester, "recording-sign")
	if ok, err := n.core.Verify("recording-sign", msg, sig); !errors.Is(err, ErrKeyState) || ok {
		t.Fatalf("verify with a disabled key: %v %v", ok, err)
	}
	pubs, err := n.core.PublicKeys("recording-sign")
	if err != nil || len(pubs) != 2 || len(pubs[1]) != ed25519.PublicKeySize {
		t.Fatalf("public keys: %v %v", pubs, err)
	}
}

func TestKeyNames(t *testing.T) {
	n := ready(t)
	for _, bad := range []string{"", "Upper", "has space", "-leading", "a/b", strings.Repeat("a", 64)} {
		if _, err := n.core.CreateKey(tester, bad, TypeAES); !errors.Is(err, ErrInvalid) {
			t.Errorf("key name %q: %v", bad, err)
		}
	}
	if _, err := n.core.CreateKey(tester, "good-name-1", "rsa"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown type: %v", err)
	}
	if _, err := n.core.CreateKey(tester, OTPSeedKey, TypeAES); !errors.Is(err, ErrExists) {
		t.Fatalf("existing name: %v", err)
	}
}

func TestVault(t *testing.T) {
	n := ready(t)
	info, err := n.core.PutSecret(tester, "isilon-prod-01", "svc-gate", KindPassword, []byte("pw-1"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Version != 1 || info.Region != "kr" || info.Kind != KindPassword {
		t.Fatalf("first put: %+v", info)
	}
	n.clock = n.clock.Add(time.Hour)
	info, _ = n.core.PutSecret(tester, "isilon-prod-01", "svc-gate", KindPassword, []byte("pw-2"))
	if info.Version != 2 || !info.Updated.Equal(n.clock) || info.Updated.Equal(info.Created) {
		t.Fatalf("second put: %+v", info)
	}
	val, got, err := n.core.GetSecret(tester, "isilon-prod-01", "svc-gate", 0, "session S-1")
	if err != nil || string(val) != "pw-2" || got.Version != 2 {
		t.Fatalf("get latest: %q %+v %v", val, got, err)
	}
	val, _, err = n.core.GetSecret(tester, "isilon-prod-01", "svc-gate", 1, "")
	if err != nil || string(val) != "pw-1" {
		t.Fatalf("get version 1: %q %v", val, err)
	}
	if _, _, err := n.core.GetSecret(tester, "isilon-prod-01", "svc-gate", 9, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get unknown version: %v", err)
	}
	if _, _, err := n.core.GetSecret(tester, "isilon-prod-01", "nobody", 0, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get unknown secret: %v", err)
	}

	// Only the newest versions are kept.
	for i := 3; i <= KeepSecretVersions+3; i++ {
		if _, err := n.core.PutSecret(tester, "isilon-prod-01", "svc-gate", KindPassword, []byte("pw")); err != nil {
			t.Fatal(err)
		}
	}
	_, got, _ = n.core.GetSecret(tester, "isilon-prod-01", "svc-gate", 0, "")
	if got.Version != KeepSecretVersions+3 || len(got.Versions) != KeepSecretVersions || got.Versions[0] != 4 {
		t.Fatalf("after many puts: %+v", got)
	}

	n.core.PutSecret(tester, "san-sw-core-a", "admin", KindSSHKey, []byte("-----BEGIN OPENSSH PRIVATE KEY-----"))
	list, err := n.core.ListSecrets()
	if err != nil || len(list) != 2 || list[0].Device != "isilon-prod-01" || list[1].Kind != KindSSHKey {
		t.Fatalf("list: %+v %v", list, err)
	}

	for _, bad := range [][2]string{{"", "a"}, {"a", ""}, {"a/b", "c"}, {"a", "b c"}, {"../x", "a"}} {
		if _, err := n.core.PutSecret(tester, bad[0], bad[1], KindPassword, []byte("x")); !errors.Is(err, ErrInvalid) {
			t.Errorf("names %q: %v", bad, err)
		}
	}
	if _, err := n.core.PutSecret(tester, "d", "a", "token", []byte("x")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown kind: %v", err)
	}
	if _, err := n.core.PutSecret(tester, "d", "a", KindPassword, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty secret: %v", err)
	}

	if err := n.core.DeleteSecret(tester, "san-sw-core-a", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := n.core.DeleteSecret(tester, "san-sw-core-a", "admin"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}

	n.core.Seal(tester)
	if _, _, err := n.core.GetSecret(tester, "isilon-prod-01", "svc-gate", 0, ""); !errors.Is(err, ErrSealed) {
		t.Fatalf("get while sealed: %v", err)
	}
	if _, err := n.core.PutSecret(tester, "isilon-prod-01", "svc-gate", KindPassword, []byte("x")); !errors.Is(err, ErrSealed) {
		t.Fatalf("put while sealed: %v", err)
	}
}

func TestVaultCiphertextIsBoundToItsEntry(t *testing.T) {
	n := ready(t)
	n.core.PutSecret(tester, "isilon-prod-01", "root", KindPassword, []byte("root password"))
	n.core.PutSecret(tester, "isilon-prod-01", "svc-gate", KindPassword, []byte("service password"))

	// Someone with write access to the store copies the root account's
	// ciphertext onto the service account's entry.
	err := n.store.Update(func(tx *storage.Tx) error {
		var root, svc secretRecord
		json.Unmarshal(tx.Get(storage.BucketVault, "isilon-prod-01/root"), &root)
		json.Unmarshal(tx.Get(storage.BucketVault, "isilon-prod-01/svc-gate"), &svc)
		svc.Versions[0].Cipher = root.Versions[0].Cipher
		raw, _ := json.Marshal(&svc)
		return tx.Put(storage.BucketVault, "isilon-prod-01/svc-gate", raw)
	})
	if err != nil {
		t.Fatal(err)
	}
	if val, _, err := n.core.GetSecret(tester, "isilon-prod-01", "svc-gate", 0, ""); !errors.Is(err, ErrDecrypt) || val != nil {
		t.Fatalf("a ciphertext copied from another account was accepted: %q %v", val, err)
	}
}

func TestVaultKeyRotation(t *testing.T) {
	n := ready(t)
	n.core.PutSecret(tester, "isilon-prod-01", "svc-gate", KindPassword, []byte("pw-1"))
	n.core.PutSecret(tester, "san-array-01", "svc-gate", KindPassword, []byte("pw-a"))
	if _, err := n.core.RotateKey(tester, VaultKey("kr")); err != nil {
		t.Fatal(err)
	}
	n.core.PutSecret(tester, "isilon-prod-01", "svc-gate", KindPassword, []byte("pw-2"))

	// Version 1 of the vault key still wraps two stored secret versions.
	wrapped := func() (int, int) {
		t.Helper()
		k, err := n.core.Key(VaultKey("kr"))
		if err != nil || k.Versions[0].Wrapped == nil || k.Versions[1].Wrapped == nil {
			t.Fatalf("vault key: %+v %v", k, err)
		}
		return *k.Versions[0].Wrapped, *k.Versions[1].Wrapped
	}
	if v1, v2 := wrapped(); v1 != 2 || v2 != 1 {
		t.Fatalf("values wrapped per version: %d and %d", v1, v2)
	}
	if _, err := n.core.RetireVersion(tester, VaultKey("kr"), 1); !errors.Is(err, ErrInUse) {
		t.Fatalf("retiring a vault key version that is in use: %v", err)
	}
	res, err := n.core.RewrapSecrets(tester)
	if err != nil || res.Rewrapped != 2 || res.Current != 1 || res.Failed != 0 {
		t.Fatalf("rewrap: %+v %v", res, err)
	}
	if res, _ := n.core.RewrapSecrets(tester); res.Rewrapped != 0 || res.Current != 3 {
		t.Fatalf("second rewrap: %+v", res)
	}
	if v1, v2 := wrapped(); v1 != 0 || v2 != 3 {
		t.Fatalf("values wrapped per version after the re-wrap: %d and %d", v1, v2)
	}
	if k, err := n.core.RetireVersion(tester, VaultKey("kr"), 1); err != nil || k.Versions[0].State != VersionRetired {
		t.Fatalf("retiring the old vault key version after the re-wrap: %+v %v", k, err)
	}
	for dev, want := range map[string]string{"isilon-prod-01": "pw-2", "san-array-01": "pw-a"} {
		if val, _, err := n.core.GetSecret(tester, dev, "svc-gate", 0, ""); err != nil || string(val) != want {
			t.Fatalf("%s after the re-wrap: %q %v", dev, val, err)
		}
	}
	if val, _, err := n.core.GetSecret(tester, "isilon-prod-01", "svc-gate", 1, ""); err != nil || string(val) != "pw-1" {
		t.Fatalf("older secret version after the re-wrap: %q %v", val, err)
	}
}

func TestNoPlaintextOnDisk(t *testing.T) {
	n := ready(t)
	password := []byte("Corr3ct-Horse-Battery-Staple-7731")
	seed := []byte("JBSWY3DPEHPK3PXP-otp-seed-marker")
	n.core.PutSecret(tester, "isilon-prod-01", "svc-gate", KindPassword, password)
	ct, _ := n.core.Encrypt(tester, OTPSeedKey, seed, map[string]string{"user": "kim.storage"})
	n.core.Decrypt(tester, OTPSeedKey, ct, map[string]string{"user": "kim.storage"})
	n.core.GetSecret(tester, "isilon-prod-01", "svc-gate", 0, "session S-1")
	n.core.RotateKey(tester, OTPSeedKey)

	n.core.mu.RLock()
	root := append([]byte{}, n.core.root...)
	var materials [][]byte
	for _, k := range n.core.ring.Keys {
		for _, v := range k.Versions {
			materials = append(materials, append([]byte{}, v.Material...))
		}
	}
	n.core.mu.RUnlock()
	shares := n.shares
	n.close()
	defer n.open()

	files, _ := filepath.Glob(filepath.Join(n.dir, "*"))
	if len(files) < 2 {
		t.Fatalf("expected the store and the log, found %v", files)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		check := func(what string, needle []byte) {
			if len(needle) > 0 && bytes.Contains(data, needle) {
				t.Errorf("%s contains %s", filepath.Base(f), what)
			}
		}
		check("a vault password", password)
		check("an OTP seed", seed)
		check("the root key", root)
		for _, m := range materials {
			check("purpose key material", m)
		}
		for _, s := range shares {
			check("a key share", s[1:])
		}
	}
}

func TestAuditLogRecordsAndVerifies(t *testing.T) {
	n := ready(t)
	ctx := map[string]string{"user": "kim.storage"}
	ct, _ := n.core.Encrypt(tester, OTPSeedKey, []byte("seed"), ctx)
	n.core.Decrypt(tester, OTPSeedKey, ct, ctx)
	n.core.Decrypt(tester, OTPSeedKey, ct, nil) // fails
	n.core.PutSecret(tester, "isilon-prod-01", "svc-gate", KindPassword, []byte("pw"))
	n.core.GetSecret(tester, "isilon-prod-01", "svc-gate", 0, "session S-77")
	n.core.RotateKey(tester, AuditKey)
	n.core.RotateKey(tester, OTPSeedKey)
	pubs, err := n.core.PublicKeys(AuditKey)
	if err != nil {
		t.Fatal(err)
	}
	n.core.Seal(tester)
	n.core.Unseal(tester, n.shares[0]) // written while sealed: not signed

	text := n.auditText()
	for _, want := range []string{
		`"action":"sys.init"`, `"action":"sys.unseal.share"`, `"action":"sys.unseal"`,
		`"action":"key.encrypt"`, `"action":"key.decrypt"`, `"outcome":"error"`,
		`"action":"vault.put"`, `"action":"vault.get"`, `"reason":"session S-77"`,
		`"action":"key.rotate"`, `"action":"sys.seal"`, `"actor":"tester"`, `"ctx.user":"kim.storage"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("audit log lacks %s", want)
		}
	}

	keys := map[int]ed25519.PublicKey{}
	for v, p := range pubs {
		keys[v] = p
	}
	rep, err := audit.Verify(strings.NewReader(text), keys)
	if err != nil {
		t.Fatal(err)
	}
	// Unsigned: the init entry and the three share entries before the
	// first unseal, and the share entry after sealing.
	if rep.Signed == 0 || rep.Entries-rep.Signed != 4 || rep.UnsignedTail() != 1 {
		t.Fatalf("report: %+v", rep)
	}
	if !strings.Contains(text, `"key_ver":1`) || !strings.Contains(text, `"key_ver":2`) {
		t.Fatal("entries are not signed with both versions of the audit key")
	}
}

func TestNoAuditNoOperation(t *testing.T) {
	n := ready(t)
	ctx := map[string]string{"user": "kim.storage"}
	ct, _ := n.core.Encrypt(tester, OTPSeedKey, []byte("seed"), ctx)
	n.core.PutSecret(tester, "isilon-prod-01", "svc-gate", KindPassword, []byte("pw-1"))

	// The audit log stops accepting writes.
	n.log.Close()

	if pt, err := n.core.Decrypt(tester, OTPSeedKey, ct, ctx); !errors.Is(err, ErrAudit) || pt != nil {
		t.Fatalf("decrypt without an audit log: %q %v", pt, err)
	}
	if val, _, err := n.core.GetSecret(tester, "isilon-prod-01", "svc-gate", 0, ""); !errors.Is(err, ErrAudit) || val != nil {
		t.Fatalf("vault read without an audit log: %q %v", val, err)
	}
	if _, err := n.core.Encrypt(tester, OTPSeedKey, []byte("x"), ctx); !errors.Is(err, ErrAudit) {
		t.Fatalf("encrypt without an audit log: %v", err)
	}
	if _, err := n.core.RotateKey(tester, OTPSeedKey); !errors.Is(err, ErrAudit) {
		t.Fatalf("rotate without an audit log: %v", err)
	}
	if _, err := n.core.PutSecret(tester, "isilon-prod-01", "svc-gate", KindPassword, []byte("pw-2")); !errors.Is(err, ErrAudit) {
		t.Fatalf("vault write without an audit log: %v", err)
	}
	if err := n.core.DeleteSecret(tester, "isilon-prod-01", "svc-gate"); !errors.Is(err, ErrAudit) {
		t.Fatalf("vault delete without an audit log: %v", err)
	}
	if k, _ := n.core.Key(OTPSeedKey); k.Latest != 1 {
		t.Fatalf("the key was rotated in memory without an audit record: %+v", k)
	}

	// Nothing of that reached the disk either.
	n.store.Close()
	n.open()
	n.unseal(0, 1, 2)
	if k, _ := n.core.Key(OTPSeedKey); k.Latest != 1 {
		t.Fatalf("the key was rotated on disk without an audit record: %+v", k)
	}
	val, info, err := n.core.GetSecret(tester, "isilon-prod-01", "svc-gate", 0, "")
	if err != nil || string(val) != "pw-1" || info.Version != 1 {
		t.Fatalf("the vault changed without an audit record: %q %+v %v", val, info, err)
	}
}

func TestConcurrentUse(t *testing.T) {
	n := ready(t)
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			ctx := map[string]string{"worker": string(rune('a' + g))}
			for i := 0; i < 20; i++ {
				ct, err := n.core.Encrypt(tester, OTPSeedKey, []byte("value"), ctx)
				if err != nil {
					errs <- err
					return
				}
				pt, err := n.core.Decrypt(tester, OTPSeedKey, ct, ctx)
				if err != nil || string(pt) != "value" {
					errs <- errors.New("round trip failed under concurrency")
					return
				}
				if i%7 == 0 {
					if _, err := n.core.PutSecret(tester, "dev", "acct-"+ctx["worker"], KindPassword, []byte("pw")); err != nil {
						errs <- err
						return
					}
				}
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 5; i++ {
			if _, err := n.core.RotateKey(tester, OTPSeedKey); err != nil {
				errs <- err
				return
			}
		}
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	rep, err := audit.Verify(strings.NewReader(n.auditText()), nil)
	if err != nil {
		t.Fatalf("audit chain after concurrent use: %v (%+v)", err, rep)
	}
}

// A key node set up by a version that did not know a system key gets it
// at the next unseal, with a record, and it cannot be deleted either.
func TestAMissingSystemKeyIsMadeAtUnseal(t *testing.T) {
	n := ready(t)
	n.core.mu.Lock()
	err := n.core.mutateRing(tester, "test.drop", MailCredKey, nil, func(r *keyring) error {
		delete(r.Keys, MailCredKey)
		return nil
	})
	n.core.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := n.core.Key(MailCredKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the key is still there: %v", err)
	}
	n.restart()
	n.unseal(1, 2, 3)
	k, err := n.core.Key(MailCredKey)
	if err != nil || k.Type != TypeAES {
		t.Fatalf("after the unseal: %+v %v", k, err)
	}
	if !strings.Contains(n.auditText(), `"action":"key.create","target":"mail-cred"`) {
		t.Fatal("making the key was not recorded")
	}
	ct, err := n.core.Encrypt(tester, MailCredKey, []byte("x"), map[string]string{"use": "mail-server"})
	if err != nil {
		t.Fatal(err)
	}
	// The next unseal makes nothing new: what was encrypted still opens.
	n.restart()
	n.unseal(0, 1, 2)
	if pt, err := n.core.Decrypt(tester, MailCredKey, ct, map[string]string{"use": "mail-server"}); err != nil || string(pt) != "x" {
		t.Fatalf("after another unseal: %q %v", pt, err)
	}
	if _, err := n.core.ScheduleKeyDeletion(tester, MailCredKey); err == nil {
		t.Fatal("a system key was scheduled for deletion")
	}
	if !Internal(MailCredKey) || !Internal(OTPSeedKey) || Internal(AuditKey) || Internal(VaultKey("kr")) {
		t.Fatal("which keys only the key node uses")
	}
}

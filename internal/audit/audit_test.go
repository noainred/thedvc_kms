package audit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func openLog(t testing.TB) (*Log, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, path
}

func add(t testing.TB, l *Log, action string) Entry {
	t.Helper()
	e, err := l.Append(Event{Actor: "tester", Action: action, Target: "t", Outcome: OutcomeOK, Detail: map[string]string{"b": "2", "a": "1"}})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func signer(t testing.TB, version int) (Signer, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return func(d []byte) (int, []byte) { return version, ed25519.Sign(priv, d) }, pub
}

func TestAppendChainsAndReopens(t *testing.T) {
	l, path := openLog(t)
	first := add(t, l, "one")
	second := add(t, l, "two")
	if first.Seq != 1 || second.Seq != 2 || first.Prev != "" || second.Prev != first.Hash {
		t.Fatalf("chain fields are wrong: %+v %+v", first, second)
	}
	l.Close()

	l2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	if seq, head := l2.Head(); seq != 2 || head != second.Hash {
		t.Fatalf("reopened at %d %s", seq, head)
	}
	third := add(t, l2, "three")
	if third.Seq != 3 || third.Prev != second.Hash {
		t.Fatalf("entry after reopening does not continue the chain: %+v", third)
	}
	data, _ := os.ReadFile(path)
	rep, err := Verify(bytes.NewReader(data), nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Entries != 3 || rep.LastSeq != 3 || rep.Signed != 0 || rep.UnsignedTail() != 3 {
		t.Fatalf("report: %+v", rep)
	}
}

func TestSignaturesVerify(t *testing.T) {
	l, path := openLog(t)
	add(t, l, "while sealed")
	s1, pub1 := signer(t, 1)
	l.SetSigner(s1)
	add(t, l, "signed with version 1")
	s2, pub2 := signer(t, 2)
	l.SetSigner(s2)
	add(t, l, "signed with version 2")
	l.SetSigner(nil)
	add(t, l, "sealed again")

	data, _ := os.ReadFile(path)
	keys := map[int]ed25519.PublicKey{1: pub1, 2: pub2}
	rep, err := Verify(bytes.NewReader(data), keys)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Entries != 4 || rep.Signed != 2 || rep.LastSignedSeq != 3 || rep.UnsignedTail() != 1 {
		t.Fatalf("report: %+v", rep)
	}
	// A missing key version is an error, not a silent pass.
	if _, err := Verify(bytes.NewReader(data), map[int]ed25519.PublicKey{1: pub1}); err == nil {
		t.Fatal("a signature made with an unknown key version passed")
	}
	// The wrong public key must fail.
	if _, err := Verify(bytes.NewReader(data), map[int]ed25519.PublicKey{1: pub2, 2: pub2}); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("wrong key: %v", err)
	}
}

func TestTamperingIsDetected(t *testing.T) {
	l, path := openLog(t)
	s, pub := signer(t, 1)
	l.SetSigner(s)
	add(t, l, "one")
	add(t, l, "two")
	add(t, l, "three")
	l.Close()
	orig, _ := os.ReadFile(path)
	keys := map[int]ed25519.PublicKey{1: pub}
	lines := strings.SplitAfter(string(orig), "\n")

	cases := map[string]string{
		"changed field":  strings.Replace(string(orig), `"action":"two"`, `"action":"TWO"`, 1),
		"removed middle": lines[0] + lines[2],
		"swapped order":  lines[1] + lines[0] + lines[2],
		"removed first":  lines[1] + lines[2],
	}
	for name, data := range cases {
		if _, err := Verify(strings.NewReader(data), keys); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: Verify returned %v", name, err)
		}
		p := filepath.Join(t.TempDir(), "audit.log")
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if bad, err := Open(p); !errors.Is(err, ErrCorrupt) {
			if bad != nil {
				bad.Close()
			}
			t.Errorf("%s: Open returned %v", name, err)
		}
	}
}

func TestRewrittenEntryFailsItsSignature(t *testing.T) {
	// Someone who can write the file can recompute the hashes, but not the
	// signatures.
	l, path := openLog(t)
	s, pub := signer(t, 1)
	l.SetSigner(s)
	add(t, l, "one")
	l.Close()
	orig, _ := os.ReadFile(path)

	forged, forgedPath := openLog(t)
	if _, err := forged.Append(Event{Actor: "tester", Action: "forged", Target: "t", Outcome: OutcomeOK}); err != nil {
		t.Fatal(err)
	}
	forged.Close()
	forgedData, _ := os.ReadFile(forgedPath)
	// Give the forged entry the real entry's signature.
	sig := string(orig[bytes.Index(orig, []byte(`"key_ver"`)):])
	withSig := strings.TrimSuffix(string(forgedData), "}\n") + "," + sig
	if _, err := Verify(strings.NewReader(withSig), nil); err != nil {
		t.Fatalf("the forged log should still have a valid chain: %v", err)
	}
	if _, err := Verify(strings.NewReader(withSig), map[int]ed25519.PublicKey{1: pub}); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("forged entry with a copied signature: %v", err)
	}
}

func TestIncompleteLastLineIsSetAside(t *testing.T) {
	l, path := openLog(t)
	add(t, l, "one")
	l.Close()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(`{"seq":2,"time":"2026-`)
	f.Close()

	data, _ := os.ReadFile(path)
	if _, err := Verify(bytes.NewReader(data), nil); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Verify with an incomplete last line: %v", err)
	}

	l2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	if seq, _ := l2.Head(); seq != 2 {
		t.Fatalf("expected a recovery entry as entry 2, head is %d", seq)
	}
	data, _ = os.ReadFile(path)
	if !strings.Contains(string(data), `"action":"audit.recovered"`) {
		t.Fatal("no recovery entry was written")
	}
	if _, err := Verify(bytes.NewReader(data), nil); err != nil {
		t.Fatalf("log after recovery: %v", err)
	}
	torn, _ := filepath.Glob(path + ".torn-*")
	if len(torn) != 1 {
		t.Fatalf("expected one saved fragment, found %d", len(torn))
	}
	saved, _ := os.ReadFile(torn[0])
	if string(saved) != `{"seq":2,"time":"2026-` {
		t.Fatalf("saved fragment is %q", saved)
	}
}

func TestFilePermissions(t *testing.T) {
	_, path := openLog(t)
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("log file mode is %v", st.Mode().Perm())
	}
}

// Whatever a caller hands over, the log can be read again afterwards. One
// entry that cannot would keep the key node from ever starting again.
func TestWhateverIsRecordedReadsBack(t *testing.T) {
	l, path := openLog(t)
	bad := []string{"\xff", "ab\xe2\x82", "\xed\xa0\x80", "\x00\x1b[31m", "\u2028\u2029<&>", "한국어\xbb\xe7", strings.Repeat("가", 5000), strings.Repeat("\xff", 5000)}
	many := map[string]string{}
	for i := range 200 {
		many[fmt.Sprintf("key-%03d", i)] = "v"
	}
	for _, s := range bad {
		e, err := l.Append(Event{Actor: s, Source: s, Action: s, Target: s, Outcome: s, Detail: map[string]string{s: s, "reason": s}})
		if err != nil {
			t.Fatalf("%.20q: %v", s, err)
		}
		if len(e.Target) > maxField+40 || !utf8.ValidString(e.Target) {
			t.Errorf("%.20q is stored as %d bytes", s, len(e.Target))
		}
	}
	e, err := l.Append(Event{Action: "x", Outcome: OutcomeOK, Detail: many})
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Detail) != maxDetail+1 || e.Detail["left_out"] != "160" {
		t.Errorf("%d details, left out %q", len(e.Detail), e.Detail["left_out"])
	}
	l.Close()
	again, err := Open(path)
	if err != nil {
		t.Fatalf("the log no longer opens: %v", err)
	}
	defer again.Close()
	if seq, _ := again.Head(); seq != uint64(len(bad)+1) {
		t.Errorf("head is %d", seq)
	}
}

func FuzzAppend(f *testing.F) {
	for _, s := range []string{"", "plain", "\xff\xfe", "ab\xe2\x82", "가나다\u2028", `{"a":1}`} {
		f.Add(s, s)
	}
	l, _ := openLog(f)
	f.Fuzz(func(t *testing.T, a, b string) {
		if _, err := l.Append(Event{Actor: a, Action: b, Target: a, Outcome: OutcomeOK, Detail: map[string]string{b: a}}); err != nil {
			t.Fatal(err) // Append checks itself that the entry reads back
		}
	})
}

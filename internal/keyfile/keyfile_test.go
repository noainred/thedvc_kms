package keyfile

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
)

const format = "dvc-test-key/1"

func TestKeyFile(t *testing.T) {
	password := []byte("열두 글자보다 긴 비밀번호")
	public, secret := bytes.Repeat([]byte{7}, 32), []byte("0123456789abcdef0123456789abcdef")
	raw, err := Seal(rand.Reader, format, "id-1", public, secret, password)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, secret) || bytes.Contains(raw, password) {
		t.Fatal("a secret is in the file")
	}
	k, err := Read(raw, format, 32, 32)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := k.Open(password); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("%v", err)
	}
	for _, p := range [][]byte{nil, []byte("wrong"), bytes.Repeat([]byte("x"), maxPassword+1)} {
		if _, err := k.Open(p); !errors.Is(err, ErrPassword) {
			t.Errorf("a wrong password: %v", err)
		}
	}
	other, err := Seal(rand.Reader, format, "id-1", public, secret, password)
	if err != nil || bytes.Equal(raw, other) {
		t.Fatal("two files of one key are alike")
	}

	// Every field is bound to the key: what it is for, whose it is, and
	// how it is protected.
	for name, change := range map[string]func(*File){
		"another id":         func(k *File) { k.KeyID = "id-2" },
		"another public key": func(k *File) { k.PublicKey = bytes.Repeat([]byte{8}, 32) },
		"another salt":       func(k *File) { k.Salt[0] ^= 1 },
		"another nonce":      func(k *File) { k.Nonce[0] ^= 1 },
		"another key":        func(k *File) { k.Sealed[0] ^= 1 },
	} {
		var f File
		json.Unmarshal(raw, &f)
		change(&f)
		b, _ := json.Marshal(&f)
		k, err := Read(b, format, 32, 32)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := k.Open(password); !errors.Is(err, ErrPassword) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, change := range map[string]func(*File){
		"for something else":   func(k *File) { k.Format = "dvc-other-key/1" },
		"another derivation":   func(k *File) { k.KDF = "pbkdf2" },
		"a weak derivation":    func(k *File) { k.MemoryKiB = 8 },
		"one round":            func(k *File) { k.Time = 1 },
		"a costly derivation":  func(k *File) { k.MemoryKiB = 1 << 31 },
		"a short salt":         func(k *File) { k.Salt = k.Salt[:8] },
		"a short nonce":        func(k *File) { k.Nonce = nil },
		"a short public key":   func(k *File) { k.PublicKey = k.PublicKey[:31] },
		"a sealed key too few": func(k *File) { k.Sealed = k.Sealed[:20] },
	} {
		var f File
		json.Unmarshal(raw, &f)
		change(&f)
		b, _ := json.Marshal(&f)
		if _, err := Read(b, format, 32, 32); !errors.Is(err, ErrFile) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, b := range map[string][]byte{"nothing": nil, "noise": []byte("noise"), "two values": append(append([]byte{}, raw...), raw...),
		"a field more": []byte(`{"format":"` + format + `","password":"x"}`), "a huge file": bytes.Repeat([]byte(" "), maxFile+1)} {
		if _, err := Read(b, format, 32, 32); !errors.Is(err, ErrFile) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPasswordsAreLongEnough(t *testing.T) {
	for p, ok := range map[string]bool{"": false, "elevenchars": false, "twelve chars": true, "열두자가안되는비밀": false, "열두글자가넘는비밀번호입니다": true, "bad utf8 \xff\xff\xff\xff": false} {
		if err := CheckPassword([]byte(p)); (err == nil) != ok {
			t.Errorf("%q: %v", p, err)
		}
	}
	if _, err := Seal(rand.Reader, format, "id", nil, []byte("x"), []byte("short")); !errors.Is(err, ErrWeak) {
		t.Errorf("a weak password: %v", err)
	}
	if _, err := Seal(bytes.NewReader(nil), format, "id", nil, []byte("x"), []byte("a long enough one")); err == nil {
		t.Error("a file without randomness")
	}
}

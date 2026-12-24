package mailer

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

func TestPasswordIsKeptEncryptedAndBound(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(filepath.Join(dir, "kms.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	log, err := audit.Open(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	core, err := kms.New(kms.Config{Store: store, Audit: log, Region: "kr"})
	if err != nil {
		t.Fatal(err)
	}
	admin := kms.Actor{Name: "local-admin", Source: "admin socket"}
	shares, err := core.Init(admin, 5, 3)
	if err != nil {
		t.Fatal(err)
	}
	p := &Password{Store: store, Keys: core, Audit: log, Server: "mail.corp.example:587", Username: "dvc-gate"}
	const secret = "Mail-Server-Pass-1!"

	// Sealed: nothing is kept, nothing opens.
	if err := p.Set(admin, secret); !errors.Is(err, kms.ErrSealed) {
		t.Fatalf("set on a sealed key node: %v", err)
	}
	for _, i := range []int{0, 1, 2} {
		if _, err := core.Unseal(admin, shares[i]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.Get(); !errors.Is(err, ErrNoPassword) {
		t.Fatalf("before a password is set: %v", err)
	}
	for _, bad := range []string{"", "two\nlines", strings.Repeat("x", MaxPassword+1), "nul\x00"} {
		if err := p.Set(admin, bad); !errors.Is(err, kms.ErrInvalid) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if err := p.Set(admin, secret); err != nil {
		t.Fatal(err)
	}
	if got, err := p.Get(); err != nil || got != secret {
		t.Fatalf("get: %q %v", got, err)
	}
	if set, at, err := p.IsSet(); err != nil || !set || at.IsZero() {
		t.Fatalf("is set: %v %v %v", set, at, err)
	}

	// The stored password opens only for the server and the user it was
	// entered for: a changed configuration does not carry it elsewhere.
	for name, other := range map[string]*Password{
		"another server": {Store: store, Keys: core, Audit: log, Server: "mail.elsewhere.example:587", Username: "dvc-gate"},
		"another port":   {Store: store, Keys: core, Audit: log, Server: "mail.corp.example:25", Username: "dvc-gate"},
		"another user":   {Store: store, Keys: core, Audit: log, Server: "mail.corp.example:587", Username: "someone"},
	} {
		if got, err := other.Get(); err == nil {
			t.Errorf("%s: the password opened (%d characters)", name, len(got))
		}
	}

	// Neither file holds it, and the audit log has who entered it.
	for _, f := range []string{"kms.db", "audit.log"} {
		raw, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), secret) {
			t.Errorf("%s holds the mail server password", f)
		}
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "audit.log"))
	for _, want := range []string{`"actor":"local-admin"`, `"action":"mail.password.set"`, `"target":"mail.corp.example:587"`, `"action":"key.decrypt","target":"mail-cred"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("the audit log lacks %s", want)
		}
	}

	// Sealed again, it does not open; cleared, it is gone.
	if err := core.Seal(admin); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Get(); !errors.Is(err, kms.ErrSealed) {
		t.Fatalf("get on a sealed key node: %v", err)
	}
	if err := p.Clear(admin); err != nil {
		t.Fatal(err)
	}
	if set, _, _ := p.IsSet(); set {
		t.Fatal("still set after clear")
	}
	// Without the audit log nothing is kept.
	for _, i := range []int{2, 3, 4} {
		if _, err := core.Unseal(admin, shares[i]); err != nil {
			t.Fatal(err)
		}
	}
	log.Close()
	if err := p.Set(admin, secret); err == nil {
		t.Fatal("a password was kept without a record")
	}
	if set, _, _ := p.IsSet(); set {
		t.Fatal("a password was kept without a record")
	}
}

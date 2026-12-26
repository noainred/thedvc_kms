package mailer

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// MaxPassword is the longest mail server password that is kept.
const MaxPassword = 256

// ErrNoPassword is returned while no mail server password is kept.
var ErrNoPassword = errors.New("mail: no password for the mail server is kept; set it with \"kmsd mail-password\"")

// Keys is the part of the key node the password is kept with.
type Keys interface {
	Encrypt(a kms.Actor, name string, plaintext []byte, ctx map[string]string) (string, error)
	Decrypt(a kms.Actor, name, ciphertext string, ctx map[string]string) ([]byte, error)
}

// Password keeps the key node's password at the mail server. It is
// stored only as ciphertext under the mail-cred key, which no caller of
// the key API can use. The ciphertext is bound to the server and the user
// name: if either is changed in the configuration, the stored password
// no longer opens and has to be entered again, so an edited configuration
// cannot send it to another server.
type Password struct {
	Store    *storage.Store
	Keys     Keys
	Server   string // host:port, as in the mailer's configuration
	Username string
	Audit    *audit.Log
	Now      func() time.Time
}

const storeKeyPassword = "password"

type storedPassword struct {
	Ciphertext string    `json:"ciphertext"`
	Set        time.Time `json:"set"`
}

var mailActor = kms.Actor{Name: "system", Source: "mailer"}

func (p *Password) ctx() map[string]string {
	return map[string]string{"use": "mail-server", "server": strings.ToLower(p.Server), "user": p.Username}
}

// Set encrypts and stores the password, in place of an earlier one. The
// key node has to be unsealed.
func (p *Password) Set(a kms.Actor, password string) error {
	if password == "" || len(password) > MaxPassword || strings.ContainsAny(password, "\r\n\x00") {
		return fmt.Errorf("%w: the mail server password is empty, too long or has a line break", kms.ErrInvalid)
	}
	ct, err := p.Keys.Encrypt(a, kms.MailCredKey, []byte(password), p.ctx())
	if err != nil {
		return err
	}
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	raw, err := json.Marshal(storedPassword{Ciphertext: ct, Set: now().UTC()})
	if err != nil {
		return err
	}
	return p.change(a, "mail.password.set", func(tx *storage.Tx) error {
		if err := tx.Scrub(); err != nil { // of the one before
			return err
		}
		return tx.Put(storage.BucketMail, storeKeyPassword, raw)
	})
}

// Clear removes the stored password.
func (p *Password) Clear(a kms.Actor) error {
	return p.change(a, "mail.password.clear", func(tx *storage.Tx) error { return tx.Delete(storage.BucketMail, storeKeyPassword) })
}

// change stores a change and its audit record together: without the
// record nothing changes, and a change that could not be stored after
// its record was written gets a second record saying so.
func (p *Password) change(a kms.Actor, action string, fn func(tx *storage.Tx) error) error {
	ev := audit.Event{Actor: a.Name, Source: a.Source, Action: action, Target: strings.ToLower(p.Server),
		Outcome: audit.OutcomeOK, Detail: map[string]string{"user": p.Username}}
	recorded := false
	err := p.Store.Update(func(tx *storage.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		if _, err := p.Audit.Append(ev); err != nil {
			return fmt.Errorf("%w: %v", kms.ErrAudit, err)
		}
		recorded = true
		return nil
	})
	if err != nil && recorded {
		ev.Action, ev.Outcome, ev.Detail = storage.Undone(action, err), audit.OutcomeError, map[string]string{"error": err.Error()}
		p.Audit.Append(ev)
	}
	return err
}

// IsSet reports whether a password is stored and when it was.
func (p *Password) IsSet() (bool, time.Time, error) {
	var sp *storedPassword
	err := p.Store.View(func(tx *storage.Tx) error {
		raw := tx.Get(storage.BucketMail, storeKeyPassword)
		if raw == nil {
			return nil
		}
		sp = &storedPassword{}
		return json.Unmarshal(raw, sp)
	})
	if err != nil || sp == nil {
		return false, time.Time{}, err
	}
	return true, sp.Set, nil
}

// Get opens the stored password for one connection to the mail server.
func (p *Password) Get() (string, error) {
	var sp storedPassword
	found := false
	err := p.Store.View(func(tx *storage.Tx) error {
		raw := tx.Get(storage.BucketMail, storeKeyPassword)
		if raw == nil {
			return nil
		}
		found = true
		return json.Unmarshal(raw, &sp)
	})
	if err != nil {
		return "", err
	}
	if !found {
		return "", ErrNoPassword
	}
	pt, err := p.Keys.Decrypt(mailActor, kms.MailCredKey, sp.Ciphertext, p.ctx())
	if err != nil {
		return "", fmt.Errorf("mail: the stored mail server password does not open (was the server or the user name changed? enter it again with \"kmsd mail-password\"): %w", err)
	}
	defer func() {
		for i := range pt {
			pt[i] = 0
		}
	}()
	return string(pt), nil
}

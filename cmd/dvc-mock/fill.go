package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/mock"
)

// mockPrefix starts every made-up password, so that a value from the mock
// environment is recognized wherever it turns up.
const mockPrefix = "MOCK-"

// newSecret makes the secret of one account: a random password, or a new
// SSH private key. Nothing is derived from anything; two environments
// never share a value.
func newSecret(kind string) ([]byte, error) {
	if kind == mock.KindSSHKey {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		block, err := ssh.MarshalPrivateKey(priv, "dvc-mock, made up, not in use anywhere")
		if err != nil {
			return nil, err
		}
		return pem.EncodeToMemory(block), nil
	}
	text, err := randomText(24)
	if err != nil {
		return nil, err
	}
	return []byte(mockPrefix + text), nil
}

func vaultPath(device, account string) string {
	return "/v1/vault/" + url.PathEscape(device) + "/" + url.PathEscape(account)
}

type putIn struct {
	Kind  string `json:"kind"`
	Value []byte `json:"value"`
}

type getOut struct {
	Value []byte         `json:"value"`
	Info  kms.SecretInfo `json:"info"`
}

// fillVault stores a secret for every account of the inventory, as the
// gate node would: over the key API, with the gate node's certificate.
func (e *env) fillVault(inv *mock.Inventory, w io.Writer) error {
	gate, err := e.as(gateName)
	if err != nil {
		return err
	}
	type job struct{ device, account, kind string }
	total := inv.Accounts()
	jobs := make(chan job)
	var (
		done     atomic.Int64
		firstErr error
		once     sync.Once
		wg       sync.WaitGroup
		stop     = make(chan struct{})
	)
	fail := func(err error) {
		once.Do(func() {
			firstErr = err
			close(stop)
		})
	}
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				value, err := newSecret(j.kind)
				if err == nil {
					err = gate.call("PUT", vaultPath(j.device, j.account), putIn{Kind: j.kind, Value: value}, nil)
				}
				if err != nil {
					fail(fmt.Errorf("%s/%s: %w", j.device, j.account, err))
					continue
				}
				done.Add(1)
			}
		}()
	}
	quit, shown := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(shown)
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-tick.C:
				fmt.Fprintf(w, "      %s / %s\n", group(int(done.Load())), group(total))
			case <-quit:
				return
			}
		}
	}()
feed:
	for i := range inv.Devices {
		d := &inv.Devices[i]
		for _, a := range d.Accounts {
			select {
			case jobs <- job{d.Name, a.Name, a.Kind}:
			case <-stop:
				break feed
			}
		}
	}
	close(jobs)
	wg.Wait()
	close(quit)
	<-shown
	return firstErr
}

// listVault reads the vault's list, without values, over the admin socket.
// The gate node cannot: it has no permission to list.
func (e *env) listVault() ([]kms.SecretInfo, error) {
	var out struct {
		Secrets []kms.SecretInfo `json:"secrets"`
	}
	err := e.admin().call("GET", "/v1/vault", nil, &out)
	return out.Secrets, err
}

// compareVault checks the vault against the inventory: every account has
// exactly one entry, and the vault holds nothing else.
func compareVault(inv *mock.Inventory, vault []kms.SecretInfo) error {
	want := map[string]string{}
	for i := range inv.Devices {
		for _, a := range inv.Devices[i].Accounts {
			want[inv.Devices[i].Name+"/"+a.Name] = a.Kind
		}
	}
	for _, s := range vault {
		id := s.Device + "/" + s.Account
		kind, ok := want[id]
		if !ok {
			return fmt.Errorf("금고에 장비 목록에 없는 항목이 있습니다: %s", id)
		}
		if kind != s.Kind {
			return fmt.Errorf("금고의 %s 은(는) %s 인데 장비 목록은 %s 입니다", id, s.Kind, kind)
		}
		delete(want, id)
	}
	if len(want) > 0 {
		for id := range want {
			return fmt.Errorf("금고에 없는 계정이 %s건 있습니다 (예: %s)", group(len(want)), id)
		}
	}
	return nil
}

// group writes a number with thousands separators.
func group(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

package keyclient_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/keyclient"
	"github.com/noainred/thedvc_kms/internal/kmstest"
)

func start(t *testing.T) *kmstest.Node {
	return kmstest.Start(t,
		api.Client{Name: "portal-kr-01", Allow: []string{api.PermAccountsApply}},
		api.Client{Name: "gate-kr-01", Allow: []string{api.PermAccountsLogin}, Door: "console"},
		api.Client{Name: "gate-kr-02-fw", Allow: []string{api.PermAccountsIPs}},
		api.Client{Name: "gate-kr-02", Door: "console",
			Allow: []string{api.PermAccountsLogin, api.PermAccountsRead, api.PermAccountsSelf, api.PermAccountsDecide, api.PermAccountsManage}})
}

func client(t *testing.T, n *kmstest.Node, name string) *keyclient.Client {
	t.Helper()
	cert, key := n.ClientCert(name)
	c, err := keyclient.New(keyclient.Config{Address: n.Addr, CAFile: n.CAFile, CertFile: cert, KeyFile: key})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var han = keyclient.Application{Name: "한사용", Email: "han.user@" + kmstest.Domain, Dept: "스토리지운영팀", Phone: "02-555-0131",
	IP: "10.20.2.31", Role: "user", Reason: "스토리지 장비 점검"}

func TestAnApplicationThroughTheClient(t *testing.T) {
	n := start(t)
	n.Approvers()
	c := client(t, n, "portal-kr-01")
	ctx := context.Background()

	handle, err := c.Signup(ctx, han, "10.20.2.31")
	if err != nil {
		t.Fatal(err)
	}
	code := n.WaitMail(han.Email, `인증번호 · (\d{6})`)
	wrong := "000000"
	if code == wrong {
		wrong = "000001"
	}
	if _, err := c.SignupVerify(ctx, handle, wrong, "10.20.2.31"); !keyclient.Mismatch(err) {
		t.Fatalf("a wrong mail code: %v", err)
	}
	if err := c.SignupResend(ctx, handle, "10.20.2.31"); err != nil {
		t.Fatal(err)
	}
	code = n.WaitMail(han.Email, `인증번호 · (\d{6})`)
	rc, err := c.SignupVerify(ctx, handle, code, "10.20.2.31")
	if err != nil {
		t.Fatal(err)
	}
	if rc.ID != "R-0001" || rc.Need != 2 || len(rc.Approvers) != 3 || rc.IP != han.IP || rc.Expires.IsZero() || rc.Approvers[0].Email == "" {
		t.Fatalf("the receipt: %+v", rc)
	}

	// What the key node names as wrong reaches the caller by name.
	for reason, change := range map[string]func(*keyclient.Application){
		"email":           func(a *keyclient.Application) { a.Email = "not an address" },
		"email.domain":    func(a *keyclient.Application) { a.Email = "han.user@elsewhere.example" },
		"name.required":   func(a *keyclient.Application) { a.Name = " " },
		"phone":           func(a *keyclient.Application) { a.Phone = "전화" },
		"ip":              func(a *keyclient.Application) { a.IP = "10.20.2.0/24" },
		"department.long": func(a *keyclient.Application) { a.Dept = string(make([]byte, 81)) + "x" },
		"reason.required": func(a *keyclient.Application) { a.Reason = "" },
		"role":            func(a *keyclient.Application) { a.Role = "root" },
	} {
		app := han
		app.Email = "lee.new@" + kmstest.Domain
		change(&app)
		_, err := c.Signup(ctx, app, "10.20.2.31")
		if !keyclient.Invalid(err) || keyclient.Reason(err) != reason {
			t.Errorf("%s: %v (reason %q)", reason, err, keyclient.Reason(err))
		}
	}
	if _, err := c.ActivationStart(ctx, "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", "10.20.2.31"); !keyclient.Mismatch(err) {
		t.Errorf("an activation code that does not exist: %v", err)
	}
	if _, err := c.ActivationFinish(ctx, "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", "weak", "123456", "10.20.2.31"); !keyclient.Invalid(err) || keyclient.Reason(err) != "password" {
		t.Errorf("a weak password: %v", err)
	}
}

// Who may ask, and whom the client believes.
func TestWhoIsBelieved(t *testing.T) {
	n := start(t)
	ctx := context.Background()

	// A node with another right is refused, and that is not a mismatch.
	_, err := client(t, n, "gate-kr-01").Signup(ctx, han, "10.20.2.31")
	var ke *keyclient.Error
	if !errors.As(err, &ke) || ke.Status != http.StatusForbidden || keyclient.Mismatch(err) || keyclient.Unavailable(err) {
		t.Errorf("a node without the right: %v", err)
	}
	// A node the key node does not list.
	if _, err := client(t, n, "portal-kr-99").Signup(ctx, han, "10.20.2.31"); !errors.As(err, &ke) || keyclient.Mismatch(err) {
		t.Errorf("a node that is not listed: %v", err)
	}
	// A certificate of another CA does not get as far as a request.
	cert, key := n.OtherCA("portal-kr-01")
	c, err := keyclient.New(keyclient.Config{Address: n.Addr, CAFile: n.CAFile, CertFile: cert, KeyFile: key})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Signup(ctx, han, "10.20.2.31"); !keyclient.Unavailable(err) {
		t.Errorf("a certificate of another CA: %v", err)
	}
	// A key node whose certificate another CA signed is not believed.
	cert, key = n.ClientCert("portal-kr-01")
	otherCert, _ := n.OtherCA("someone")
	otherCA := filepath.Join(filepath.Dir(otherCert), "ca.pem")
	c, err = keyclient.New(keyclient.Config{Address: n.Addr, CAFile: otherCA, CertFile: cert, KeyFile: key})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Signup(ctx, han, "10.20.2.31"); !errors.Is(err, keyclient.ErrUnreachable) {
		t.Errorf("a key node of another CA: %v", err)
	}
	// Nor one reached under a name its certificate does not hold.
	_, port, _ := splitHostPort(n.Addr)
	c, err = keyclient.New(keyclient.Config{Address: "localhost:" + port, CAFile: n.CAFile, CertFile: cert, KeyFile: key})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Signup(ctx, han, "10.20.2.31"); !errors.Is(err, keyclient.ErrUnreachable) {
		t.Errorf("a key node under another name: %v", err)
	}
	// A sealed key node is one that cannot serve now.
	if err := n.Core.Seal(kmstest.Admin); err != nil {
		t.Fatal(err)
	}
	if _, err := client(t, n, "portal-kr-01").Signup(ctx, han, "10.20.2.31"); !keyclient.Unavailable(err) || keyclient.Mismatch(err) {
		t.Errorf("a sealed key node: %v", err)
	}
	// And one that is not there.
	c, err = keyclient.New(keyclient.Config{Address: "127.0.0.1:1", CAFile: n.CAFile, CertFile: cert, KeyFile: key})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Signup(ctx, han, "10.20.2.31"); !keyclient.Unavailable(err) {
		t.Errorf("no key node: %v", err)
	}
}

func splitHostPort(addr string) (host, port string, err error) {
	for i := len(addr) - 1; i >= 0; i-- {
		if addr[i] == ':' {
			return addr[:i], addr[i+1:], nil
		}
	}
	return "", "", errors.New("no port")
}

func TestConfigIsChecked(t *testing.T) {
	n := start(t)
	cert, key := n.ClientCert("portal-kr-01")
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, []byte("nothing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	good := keyclient.Config{Address: n.Addr, CAFile: n.CAFile, CertFile: cert, KeyFile: key}
	if _, err := keyclient.New(good); err != nil {
		t.Fatal(err)
	}
	for what, change := range map[string]func(*keyclient.Config){
		"an address without a port": func(c *keyclient.Config) { c.Address = "kms-kr-01" },
		"an address with a scheme":  func(c *keyclient.Config) { c.Address = "https://kms-kr-01:8200" },
		"no address":                func(c *keyclient.Config) { c.Address = "" },
		"no CA":                     func(c *keyclient.Config) { c.CAFile = filepath.Join(t.TempDir(), "none.pem") },
		"a CA file with nothing":    func(c *keyclient.Config) { c.CAFile = empty },
		"no certificate":            func(c *keyclient.Config) { c.CertFile = empty },
		"a key of another":          func(c *keyclient.Config) { _, c.KeyFile = n.ClientCert("another") },
	} {
		c := good
		change(&c)
		if _, err := keyclient.New(c); err == nil {
			t.Errorf("%s was accepted", what)
		}
	}
}

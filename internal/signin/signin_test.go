package signin

import (
	"net/http"
	"testing"

	"github.com/noainred/thedvc_kms/internal/keyclient"
	"github.com/noainred/thedvc_kms/internal/web"
)

// The login itself is tested where it is used, against a real key node:
// in the console and in the portal. This is about how it is set up.
func TestConfigIsChecked(t *testing.T) {
	refuse := func(http.ResponseWriter, int, string, string) {}
	srv, err := web.New(web.Options{Name: "test", Refuse: refuse})
	if err != nil {
		t.Fatal(err)
	}
	good := func() Config {
		return Config{Keys: &keyclient.Client{}, Web: srv, Name: "portal", Home: "/me", Refuse: refuse,
			Render: func(http.ResponseWriter, int, string, View) {}}
	}
	s, err := New(good())
	if err != nil {
		t.Fatal(err)
	}
	// Two servers on one host must not take each other's cookies: a
	// browser does not keep cookies apart by port.
	if s.SessionCookie() != "__Host-dvc-portal" || s.LoginCookie() == s.SessionCookie() || s.FlashCookie() == s.LoginCookie() {
		t.Errorf("the cookies: %s %s %s", s.SessionCookie(), s.LoginCookie(), s.FlashCookie())
	}
	for what, change := range map[string]func(*Config){
		"no key node":           func(c *Config) { c.Keys = nil },
		"no page server":        func(c *Config) { c.Web = nil },
		"no pages":              func(c *Config) { c.Render = nil },
		"no page for a refusal": func(c *Config) { c.Refuse = nil },
		"no name":               func(c *Config) { c.Name = "" },
		"a name for no cookie":  func(c *Config) { c.Name = "a b;" },
		"another site as home":  func(c *Config) { c.Home = "//evil.example/" },
		"an address as home":    func(c *Config) { c.Home = "https://evil.example/" },
	} {
		c := good()
		change(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s was taken", what)
		}
	}
}

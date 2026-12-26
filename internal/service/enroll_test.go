package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/kmstest"
)

func TestKeyAPISettings(t *testing.T) {
	company := KeyAPI{Address: "k:8200", CA: "/ca", Cert: "/c", Key: "/k"}
	issued := KeyAPI{Address: "k:8200", Identity: "/var/lib/x/node.pem"}
	for name, c := range map[string]struct {
		k  KeyAPI
		ok bool
	}{
		"the company's CA":  {company, true},
		"the key node's CA": {issued, true},
		"neither":           {KeyAPI{Address: "k:8200"}, false},
		"both":              {KeyAPI{Address: "k:8200", Identity: "/n", CA: "/ca", Cert: "/c", Key: "/k"}, false},
		"no CA":             {KeyAPI{Address: "k:8200", Cert: "/c", Key: "/k"}, false},
		"no key":            {KeyAPI{Address: "k:8200", CA: "/ca", Cert: "/c"}, false},
		"a path from here":  {KeyAPI{Address: "k:8200", Identity: "node.pem"}, false},
	} {
		if err := c.k.Check("key_api"); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestEnroll(t *testing.T) {
	n := kmstest.StartIssuing(t, api.Client{Name: "gate-kr-01", Allow: []string{api.PermStatus}})
	dir := t.TempDir()
	k := KeyAPI{Address: n.Addr, Identity: filepath.Join(dir, "node.pem")}
	type_ := func(s string) *os.File {
		f := filepath.Join(t.TempDir(), "in")
		if err := os.WriteFile(f, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		in, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { in.Close() })
		return in
	}
	says := func() string {
		t.Helper()
		c, err := k.Client()
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		Enrolled(&b, k, "the portal", c)
		return b.String()
	}
	if s := says(); !strings.Contains(s, "not enrolled yet") {
		t.Fatalf("%q", s)
	}
	code, _, err := n.Nodes.NewCode(kmstest.Admin, "gate-kr-01", "test", "")
	if err != nil {
		t.Fatal(err)
	}
	for name, typed := range map[string]string{"nothing": "", "a blank": " \n", "half a code": code.String()[:40] + "\n"} {
		if err := Enroll(t.Context(), k, "key_api.identity", type_(typed), &strings.Builder{}); err == nil {
			t.Errorf("%s: enrolled", name)
		}
	}
	if err := Enroll(t.Context(), KeyAPI{Address: n.Addr, CA: "/ca"}, "key_api.identity", type_(code.String()), &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "key_api.identity") {
		t.Fatalf("without the setting: %v", err)
	}
	var out strings.Builder
	if err := Enroll(t.Context(), k, "key_api.identity", type_(strings.ToLower(code.String())+"\r\n"), &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), code.String()) || !strings.Contains(out.String(), "gate-kr-01 now") {
		t.Fatalf("%q", &out)
	}
	if fi, err := os.Stat(k.Identity); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the file: %v %v", fi, err)
	}
	if s := says(); !strings.Contains(s, "the portal is gate-kr-01 to the key node") {
		t.Fatalf("%q", s)
	}
	if err := k.Private("key_api"); err != nil {
		t.Fatal(err)
	}
	os.Chmod(k.Identity, 0o644)
	if _, err := k.Client(); err == nil {
		t.Error("a certificate others can read was taken")
	}
}

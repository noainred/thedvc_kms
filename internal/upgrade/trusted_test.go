//go:build unix

package upgrade

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTrusted(t *testing.T) {
	top := t.TempDir()
	dir := func(name string, mode os.FileMode) string {
		t.Helper()
		p := filepath.Join(top, name)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	file := func(in, name string, mode os.FileMode) string {
		t.Helper()
		p := filepath.Join(in, name)
		if err := os.WriteFile(p, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	link := func(to, name string) string {
		t.Helper()
		p := filepath.Join(top, name)
		if err := os.Symlink(to, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good, open, shared := dir("good", 0o750), dir("open", 0o777), dir("shared", 0o777|os.ModeSticky)
	keys := file(good, "keys.json", 0o644)
	group := dir("group", 0o770)

	for what, p := range map[string]string{
		"a file": keys, "a file nobody else reads": file(good, "private", 0o600), "a directory": good,
		"a file in a directory like /tmp": file(shared, "keys.json", 0o644),
		"through a link":                  link(keys, "l1"), "through a link that is relative": link("good/../good/keys.json", "l2"),
		"through a link to a directory": filepath.Join(link(good, "l3"), "keys.json"),
	} {
		if err := Trusted(p); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	for what, p := range map[string]string{
		"a file its group writes":                    file(good, "g", 0o664),
		"a file everybody writes":                    file(good, "o", 0o646),
		"a file in a directory everybody writes":     file(open, "keys.json", 0o644),
		"a file in a directory a group writes":       file(group, "keys.json", 0o644),
		"a file further down in such a directory":    file(dir("open/below", 0o755), "keys.json", 0o644),
		"a directory everybody writes, like /tmp":    shared,
		"a link to a file in such a directory":       link(filepath.Join(open, "keys.json"), "l4"),
		"a link that lies in such a directory":       link(keys, "open/l5"),
		"a link by way of one in such a directory":   link(filepath.Join(top, "open/l5"), "l6"),
		"a link to itself":                           link("l7", "l7"),
		"a file that is not there":                   filepath.Join(good, "none"),
		"a relative path":                            "good/keys.json",
		"a path that goes up after a link":           link(filepath.Join(top, "good"), "l10") + "/../good/keys.json",
		"a path written in a roundabout way":         good + "//keys.json",
		"a relative path that climbs, through a dir": filepath.Join(link("open/below/../..", "l8"), "open", "keys.json"),
	} {
		if err := Trusted(p); err == nil {
			t.Errorf("%s was taken", what)
		}
	}
	if os.Geteuid() != 0 {
		t.Log("not root: what belongs to another account is not checked")
		return
	}
	// Somebody else's file, and a file in somebody else's directory: the
	// owner can change the mode, whatever it is now.
	theirs := file(good, "theirs", 0o400)
	if err := os.Chown(theirs, 65534, 0); err != nil {
		t.Fatal(err)
	}
	home := dir("home", 0o755)
	inHome := file(home, "keys.json", 0o644)
	if err := os.Chown(home, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	theirLink := link(keys, "l9")
	if err := os.Lchown(theirLink, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{theirs, inHome, home, theirLink} {
		if err := Trusted(p); err == nil || !strings.Contains(err.Error(), "uid 65534") {
			t.Errorf("%s, which is another account's: %v", p, err)
		}
	}
	// The installation directory lies in one that is another's.
	root := filepath.Join(home, "opt")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := checkOwned(root); err == nil {
		t.Error("an installation directory somebody can put another in the place of")
	}
}

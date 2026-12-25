package upgrade

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Trusted refuses a file or directory that an account other than root
// and the installer's own could change, or put another one in the place
// of: every directory on the way to it is looked at as well, and where a
// link leads. What the installer goes by, the trusted keys first of all,
// decides what may run on this server.
func Trusted(path string) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("upgrade: %s is not an absolute path", path)
	}
	// The kernel follows a link before it goes up from it with "..". To
	// follow the path as written, step by step, would do the same; to refuse
	// it leaves nothing to get wrong.
	if clean := filepath.Clean(path); clean != path {
		return fmt.Errorf("upgrade: write the path %s as %s", path, clean)
	}
	at, rest := "/", strings.Split(path, "/")
	top, err := os.Lstat(at)
	if err != nil {
		return fmt.Errorf("upgrade: %w", err)
	}
	if err := unchangeable(top, at, true); err != nil {
		return err
	}
	for links := 0; len(rest) > 0; {
		name := rest[0]
		if rest = rest[1:]; name == "" || name == "." {
			continue
		}
		next := filepath.Join(at, name)
		fi, err := os.Lstat(next)
		if err != nil {
			return fmt.Errorf("upgrade: %w", err)
		}
		if err := unchangeable(fi, next, len(rest) > 0); err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			at = next
			continue
		}
		if links++; links > 40 {
			return errors.New("upgrade: too many links on the way to " + path)
		}
		to, err := os.Readlink(next)
		if err != nil {
			return fmt.Errorf("upgrade: %w", err)
		}
		if filepath.IsAbs(to) {
			at = "/"
		}
		rest = append(strings.Split(to, "/"), rest...)
	}
	return nil
}

// unchangeable looks at one step of the way. In a directory like /tmp
// everybody can write, but not touch what is another's: that will do on
// the way to a file, whose own owner is looked at next.
func unchangeable(fi os.FileInfo, path string, onTheWay bool) error {
	if err := ownedByRootOrCaller(fi, path); err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || fi.Mode().Perm()&0o022 == 0 {
		return nil // a link has no mode of its own
	}
	if onTheWay && fi.IsDir() && fi.Mode()&os.ModeSticky != 0 {
		return nil
	}
	return fmt.Errorf("upgrade: %s is writable by group or others", path)
}

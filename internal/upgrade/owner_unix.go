//go:build unix

package upgrade

import (
	"fmt"
	"os"
	"syscall"
)

// ownedByCaller refuses a directory owned by another account. The account
// that owns it can change its mode and then write to it.
func ownedByCaller(fi os.FileInfo, path string) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("upgrade: cannot tell who owns %s", path)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("upgrade: %s is owned by uid %d, not by the installer (uid %d)", path, st.Uid, os.Geteuid())
	}
	return nil
}

// ownedByRootOrCaller takes root's as well: root can change anything as
// it is.
func ownedByRootOrCaller(fi os.FileInfo, path string) error {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid == 0 {
		return nil
	}
	return ownedByCaller(fi, path)
}

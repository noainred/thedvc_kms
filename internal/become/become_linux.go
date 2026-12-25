//go:build linux

// Package become lets a command that an administrator runs as root do its
// work as the account of the service whose files it touches: the files
// are then the service's own, and nothing in that directory, which the
// service can change, is followed with the rights of root.
package become

import (
	"fmt"
	"os"
	"syscall"
)

// Owner gives up root for the account a directory belongs to, for the
// rest of the process. It does nothing for anybody else: they have only
// their own rights to use. locked says that the process has locked all of
// its memory, what it is still to allocate included.
func Owner(dir string, locked bool) error {
	if os.Geteuid() != 0 {
		return nil
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot tell who owns %s", dir)
	}
	if st.Uid == 0 {
		return nil
	}
	if locked {
		// Only root may lock memory without a limit, so the limit goes
		// first. Raising it takes CAP_SYS_RESOURCE, which some containers
		// do not give their root.
		const rlimitMemlock, unlimited = 8, ^uint64(0)
		if err := syscall.Setrlimit(rlimitMemlock, &syscall.Rlimit{Cur: unlimited, Max: unlimited}); err != nil {
			return fmt.Errorf("giving up root: raising the limit on locked memory: %w", err)
		}
	}
	if err := syscall.Setgroups([]int{int(st.Gid)}); err != nil {
		return fmt.Errorf("giving up root: %w", err)
	}
	if err := syscall.Setgid(int(st.Gid)); err != nil {
		return fmt.Errorf("giving up root: %w", err)
	}
	if err := syscall.Setuid(int(st.Uid)); err != nil {
		return fmt.Errorf("giving up root: %w", err)
	}
	return nil
}

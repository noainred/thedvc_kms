//go:build linux

// Package become lets a command that an administrator runs as root do its
// work as the account of the service whose files it touches: the files
// are then the service's own, and nothing in that directory, which the
// service can change, is followed with the rights of root.
package become

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// other returns who a directory belongs to, if that is somebody root can
// become.
func other(dir string) (*syscall.Stat_t, error) {
	if os.Geteuid() != 0 {
		return nil, nil
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("cannot tell who owns %s", dir)
	}
	if st.Uid == 0 {
		return nil, nil
	}
	return st, nil
}

// Hand has a command run as the account a directory belongs to, while the
// one that starts it stays what it is. It returns false, and changes
// nothing, where there is no root to give up.
func Hand(cmd *exec.Cmd, dir string) (bool, error) {
	st, err := other(dir)
	if st == nil || err != nil {
		return false, err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: st.Uid, Gid: st.Gid, Groups: []uint32{st.Gid}}}
	return true, nil
}

// Owner gives up root for the account a directory belongs to, for the
// rest of the process. It does nothing for anybody else: they have only
// their own rights to use. locked says that the process has locked all of
// its memory, what it is still to allocate included.
func Owner(dir string, locked bool) error {
	st, err := other(dir)
	if st == nil || err != nil {
		return err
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

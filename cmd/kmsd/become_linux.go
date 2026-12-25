//go:build linux

package main

import (
	"fmt"
	"os"
	"syscall"
)

// become gives up root for the account a directory belongs to. It does
// nothing for anybody else: they have only their own rights to use.
func become(dir string) error {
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
	// What the process allocates from now on is locked in memory as well.
	// Only root may do that without a limit, so the limit goes first.
	const rlimitMemlock, unlimited = 8, ^uint64(0)
	if err := syscall.Setrlimit(rlimitMemlock, &syscall.Rlimit{Cur: unlimited, Max: unlimited}); err != nil {
		return fmt.Errorf("giving up root: %w", err)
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

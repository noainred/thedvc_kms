//go:build linux

package main

import (
	"bytes"
	"errors"
	"os"
	"os/signal"
	"syscall"

	"github.com/noainred/thedvc_kms/internal/api"
)

// harden asks the kernel to keep this process's memory out of swap and out
// of core dumps, and makes new files private by default. Each step can fail
// (locking memory needs a privilege or a raised limit); the result is shown
// in the status so that monitoring can alert on it.
func harden() api.Hardening {
	syscall.Umask(0o077)
	var h api.Hardening
	h.MemoryLocked = syscall.Mlockall(syscall.MCL_CURRENT|syscall.MCL_FUTURE) == nil
	noCore := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}) == nil
	const prSetDumpable = 4
	_, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0)
	h.CoreDumpsOff = noCore && errno == 0
	return h
}

// protect is for the commands key shares are typed into: what is entered
// must not end up in swap or in a core dump. A machine without swap has
// nowhere to write memory to, so there it does without the lock.
func protect() error {
	h := harden()
	if !h.CoreDumpsOff {
		return errors.New("core dumps cannot be turned off for this command; nothing was done")
	}
	if !h.MemoryLocked && swaps() {
		return errors.New("this machine swaps, and this command may not lock its memory: a key share could be written to the disk. Run it as root; nothing was done")
	}
	return nil
}

// swaps reports whether the machine has swap in use. If that cannot be
// told, it has.
func swaps() bool {
	b, err := os.ReadFile("/proc/swaps")
	return err != nil || bytes.Count(bytes.TrimSpace(b), []byte("\n")) > 0 // the first line is the head
}

// staysInFront keeps Ctrl-Z from putting the command aside with a key
// share on the screen.
func staysInFront() { signal.Ignore(syscall.SIGTSTP) }

//go:build linux

package main

import (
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

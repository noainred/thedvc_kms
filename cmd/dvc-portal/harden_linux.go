//go:build linux

package main

import "syscall"

// harden asks the kernel to keep this process's memory out of swap and
// out of core dumps: passwords and OTP seeds pass through it. Each step
// can fail (locking memory needs a privilege or a raised limit), and
// what failed is said at start.
func harden() (memoryLocked, coreDumpsOff bool) {
	syscall.Umask(0o077)
	memoryLocked = syscall.Mlockall(syscall.MCL_CURRENT|syscall.MCL_FUTURE) == nil
	noCore := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}) == nil
	const prSetDumpable = 4
	_, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0)
	return memoryLocked, noCore && errno == 0
}

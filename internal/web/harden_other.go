//go:build !linux

package web

// Harden does nothing on systems other than Linux, where these programs
// are only run for development.
func Harden() (memoryLocked, coreDumpsOff bool) { return false, false }

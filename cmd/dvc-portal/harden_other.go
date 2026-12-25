//go:build !linux

package main

// harden does nothing on systems other than Linux, where the portal is
// only run for development.
func harden() (memoryLocked, coreDumpsOff bool) { return false, false }

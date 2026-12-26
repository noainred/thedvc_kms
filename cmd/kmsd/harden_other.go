//go:build !linux

package main

import "github.com/noainred/thedvc_kms/internal/api"

// harden does nothing on systems other than Linux, where the key node is
// only run for development.
func harden() api.Hardening { return api.Hardening{} }

func protect() error { return nil }

func staysInFront() {}

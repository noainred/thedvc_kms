//go:build unix

package main

import (
	"errors"
	"os/exec"
	"syscall"
)

// detach puts a child into a session of its own, so that it outlives the
// terminal dvc-mock was started from.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

// alive says whether a process exists.
func alive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// terminate asks a process to stop.
func terminate(pid int) error {
	err := syscall.Kill(pid, syscall.SIGTERM)
	if errors.Is(err, syscall.ESRCH) {
		return nil
	}
	return err
}

// supported says whether this system can run the mock environment.
func supported() error { return nil }

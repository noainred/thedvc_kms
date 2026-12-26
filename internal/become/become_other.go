//go:build !linux

package become

import (
	"errors"
	"os"
	"os/exec"
)

// Hand refuses to go on as root as well.
func Hand(_ *exec.Cmd, dir string) (bool, error) { return false, Owner(dir, false) }

// Owner refuses to go on as root: there is no giving it up here.
func Owner(string, bool) error {
	if os.Geteuid() == 0 {
		return errors.New("run this as the account the directory belongs to")
	}
	return nil
}

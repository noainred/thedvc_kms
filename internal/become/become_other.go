//go:build !linux

package become

import (
	"errors"
	"os"
)

// Owner refuses to go on as root: there is no giving it up here.
func Owner(string, bool) error {
	if os.Geteuid() == 0 {
		return errors.New("run this as the account the directory belongs to")
	}
	return nil
}

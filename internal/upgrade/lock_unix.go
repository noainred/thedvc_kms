//go:build unix

package upgrade

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// lock takes the installer's lock without waiting. The lock goes away with
// the process, so a crashed run does not block the next one.
func lock(file string) (release func(), err error) {
	f, err := os.OpenFile(file, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("upgrade: lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, fmt.Errorf("upgrade: lock: %w", err)
	}
	return func() { f.Close() }, nil
}

//go:build unix

package identity

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// lock keeps an enrolment and a renewal from writing the file at the same
// time: whichever ended last would win, and the certificate of the other
// would be lost. It locks the directory, which is always there. The kernel
// lets go of it when the process ends, however it ends.
func lock(path string) (release func(), err error) {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	for end := time.Now().Add(30 * time.Second); ; {
		err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		switch {
		case err == nil:
			return func() { dir.Close() }, nil
		case !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR), time.Now().After(end):
			dir.Close()
			return nil, fmt.Errorf("another process is writing %s: %w", path, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

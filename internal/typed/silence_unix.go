//go:build linux || darwin

package typed

import "golang.org/x/sys/unix"

func silence(fd int) (back func(), err error) {
	was, err := unix.IoctlGetTermios(fd, readTermios)
	if err != nil {
		return nil, err
	}
	now := *was
	now.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, flushTermios, &now); err != nil {
		return nil, err
	}
	return func() { unix.IoctlSetTermios(fd, writeTermios, was) }, nil
}

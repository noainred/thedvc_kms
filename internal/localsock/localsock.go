// Package localsock opens the local sockets on which a service answers
// root and its own account, and nobody else, unless it says so.
package localsock

import (
	"errors"
	"fmt"
	"net"
	"os"
	"time"
)

// Listen opens a local socket that the service's own account and
// root can use. A socket file left behind by a process that is gone is
// replaced; one that still answers is not.
func Listen(path string) (net.Listener, error) { return listen(path, 0o600) }

// ListenGroup opens one that the group of the service's account can use
// as well. The service that asks there is given that group.
func ListenGroup(path string) (net.Listener, error) { return listen(path, 0o660) }

func listen(path string, mode os.FileMode) (net.Listener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
			conn.Close()
			return nil, fmt.Errorf("another process is already serving %s", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, mode); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

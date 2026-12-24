//go:build !unix

package upgrade

import "errors"

func lock(string) (func(), error) {
	return nil, errors.New("upgrade: installing is supported on Unix systems only")
}

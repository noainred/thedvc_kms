//go:build !unix

package upgrade

import (
	"errors"
	"os"
)

func ownedByCaller(os.FileInfo, string) error {
	return errors.New("upgrade: installing is supported on Unix systems only")
}

func ownedByRootOrCaller(fi os.FileInfo, path string) error { return ownedByCaller(fi, path) }

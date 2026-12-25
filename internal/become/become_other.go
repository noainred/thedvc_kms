//go:build !linux

package main

import (
	"errors"
	"os"
)

func become(string) error {
	if os.Geteuid() == 0 {
		return errors.New("run this as the account the data directory belongs to")
	}
	return nil
}

//go:build !linux

package firewall

import (
	"context"
	"errors"
)

// Watch is there on Linux only, as nftables is.
func Watch(context.Context) (<-chan struct{}, error) {
	return nil, errors.New("firewall: there is no nftables on this system")
}

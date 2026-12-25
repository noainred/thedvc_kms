package firewall

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
)

// The kernel tells whoever is in this group of every change to its
// nftables rules (linux/netfilter/nfnetlink.h). The syscall package does
// not name them.
const (
	netlinkNetfilter = 12 // NETLINK_NETFILTER
	groupNFTables    = 7  // NFNLGRP_NFTABLES
)

// Watch returns a channel on which something arrives after the server's
// nftables rules changed, whoever changed them. What changed is not
// read: the table is looked at instead. It needs CAP_NET_ADMIN.
func Watch(ctx context.Context) (<-chan struct{}, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, netlinkNetfilter)
	if err != nil {
		return nil, fmt.Errorf("firewall: watching the rules: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK, Groups: 1 << (groupNFTables - 1)}); err != nil {
		syscall.Close(fd)
		return nil, fmt.Errorf("firewall: watching the rules: %w", err)
	}
	f := os.NewFile(uintptr(fd), "nftables")
	context.AfterFunc(ctx, func() { f.Close() })
	changed := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, 64<<10)
		for ctx.Err() == nil {
			// An error here is most of all the one that says that messages
			// were lost because there were too many: that is news as well.
			// After any other one, the look every few seconds goes on.
			if _, err := f.Read(buf); err != nil && !errors.Is(err, syscall.ENOBUFS) {
				return
			}
			select {
			case changed <- struct{}{}:
			default: // it is known already
			}
		}
	}()
	return changed, nil
}

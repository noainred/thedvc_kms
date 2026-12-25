// Package firewalltest lets a test load firewall rules into a real
// kernel, in a network of its own that goes away with the process: the
// test program runs itself again there. Where there is no nft, or making
// such a network is not allowed, the test is skipped, or fails if
// DVC_FIREWALL_TEST is "required".
package firewalltest

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"unsafe"
)

const inside = "DVC_FIREWALL_TEST_INSIDE"

// Required says that nothing may be left out.
func Required() bool { return os.Getenv("DVC_FIREWALL_TEST") == "required" }

// skip says that the rules cannot be checked here.
func skip(t *testing.T, format string, args ...any) {
	t.Helper()
	if Required() {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

// NFT returns the path of nft, or "" where there is none.
func NFT() string {
	for _, p := range []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// Apart runs the calling test again in a network of its own, and reports
// whether this is that run.
func Apart(t *testing.T) bool {
	t.Helper()
	if os.Getenv(inside) == "1" {
		return true
	}
	if NFT() == "" {
		skip(t, "no nft here")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), inside+"=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	if os.Geteuid() != 0 {
		cmd.SysProcAttr.Cloneflags |= syscall.CLONE_NEWUSER
		cmd.SysProcAttr.UidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}}
		cmd.SysProcAttr.GidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}
	}
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		skip(t, "no network of its own here: %v", err)
	}
	if err != nil {
		t.Fatalf("inside: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "--- SKIP") {
		skip(t, "inside: %s", out)
	}
	t.Logf("inside:\n%s", out)
	return false
}

// Loopback brings the loopback device up, which answers for all of
// 127.0.0.0/8, and gives it the further IPv4 addresses.
func Loopback(t *testing.T, more ...string) {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	// struct ifreq: a name, and here flags or a socket address.
	type ifreq struct {
		name [16]byte
		data [24]byte
	}
	ioctl := func(what uintptr, req *ifreq) {
		t.Helper()
		if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), what, uintptr(unsafe.Pointer(req))); e != 0 {
			skip(t, "the loopback device cannot be set up: %v", e)
		}
	}
	up := &ifreq{}
	copy(up.name[:], "lo")
	*(*uint16)(unsafe.Pointer(&up.data)) = syscall.IFF_UP
	ioctl(syscall.SIOCSIFFLAGS, up)
	for i, a := range more {
		req := &ifreq{}
		copy(req.name[:], fmt.Sprintf("lo:%d", i+1))
		sa := (*syscall.RawSockaddrInet4)(unsafe.Pointer(&req.data))
		sa.Family = syscall.AF_INET
		sa.Addr = netip.MustParseAddr(a).As4()
		ioctl(syscall.SIOCSIFADDR, req)
	}
}

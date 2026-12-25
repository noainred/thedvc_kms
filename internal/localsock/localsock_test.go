package localsock

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestListen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.sock")
	ln, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the socket: %v %v", fi, err)
	}
	if _, err := Listen(path); err == nil {
		t.Fatal("a socket that is being served was taken over")
	}
	// The file of a process that is gone is replaced.
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()
	if ln, err = Listen(path); err != nil {
		t.Fatalf("a socket left behind: %v", err)
	}
	ln.Close()
	// Something that is not a socket stays.
	if err := os.WriteFile(path, []byte("notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(path); err == nil {
		t.Fatal("a file was replaced by a socket")
	}
	if raw, _ := os.ReadFile(path); string(raw) != "notes" {
		t.Error("the file is gone")
	}
}

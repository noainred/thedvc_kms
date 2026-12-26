package become

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// What a command makes after Owner belongs to the owner of the directory,
// and root does not come back.
func TestOwner(t *testing.T) {
	if dir := os.Getenv("BECOME_DIR"); dir != "" {
		if err := Owner(dir, false); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "made"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Setuid(0); err == nil {
			t.Fatal("root came back")
		}
		if g, err := os.Getgroups(); err != nil || len(g) != 1 || g[0] != 4321 {
			t.Fatalf("groups %v, %v", g, err)
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("only root has something to give up")
	}
	dir, err := os.MkdirTemp("/tmp", "become")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chown(dir, 4320, 4321); err != nil {
		t.Skip(err)
	}
	// The test's own binary may be where only root can read it; it is
	// running by the time that matters.
	cmd := exec.Command(os.Args[0], "-test.run=^TestOwner$", "-test.v")
	cmd.Env = append(os.Environ(), "BECOME_DIR="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		if strings.Contains(string(out), "operation not permitted") {
			t.Skipf("this root cannot become another account: %s", out)
		}
		t.Fatalf("%v: %s", err, out)
	}
	fi, err := os.Stat(filepath.Join(dir, "made"))
	if err != nil {
		t.Fatal(err)
	}
	if st := fi.Sys().(*syscall.Stat_t); st.Uid != 4320 || st.Gid != 4321 {
		t.Errorf("made by %d:%d", st.Uid, st.Gid)
	}
}

// A command that is handed over runs as the owner of the directory, with
// what it was given open.
func TestHand(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only root has something to give up")
	}
	dir, err := os.MkdirTemp("/tmp", "become")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	cmd := exec.Command("/bin/sh", "-c", "id -u; id -G; echo text >&3")
	if handed, err := Hand(cmd, dir); err != nil || handed || cmd.SysProcAttr != nil {
		t.Fatalf("a directory of root's: %v %v", handed, err)
	}
	if err := os.Chown(dir, 4320, 4321); err != nil {
		t.Skip(err)
	}
	f, err := os.OpenFile(filepath.Join(t.TempDir(), "for root"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	cmd.ExtraFiles = []*os.File{f}
	if handed, err := Hand(cmd, dir); err != nil || !handed {
		t.Fatalf("%v %v", handed, err)
	}
	out, err := cmd.Output()
	if err != nil {
		if errors.Is(err, syscall.EPERM) {
			t.Skipf("this root cannot become another account: %v", err)
		}
		t.Fatal(err)
	}
	if string(out) != "4320\n4321\n" {
		t.Errorf("it ran as %q", out)
	}
	if b, err := os.ReadFile(f.Name()); err != nil || string(b) != "text\n" {
		t.Errorf("%q %v", b, err)
	}
}

// Somebody who is not root, and a directory of root's, are left alone.
func TestOwnerOfRootsOwn(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("only for root")
	}
	if err := Owner("/", true); err != nil || os.Geteuid() != 0 {
		t.Errorf("%v, uid %d", err, os.Geteuid())
	}
	if err := Owner("/nowhere", false); err == nil {
		t.Error("a directory that is not there has an owner")
	}
}

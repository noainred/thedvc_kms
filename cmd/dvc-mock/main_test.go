package main

import (
	"bytes"
	"flag"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/mock"
	"github.com/noainred/thedvc_kms/internal/release"
)

// mock runs one dvc-mock command and returns what it printed.
func runMock(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(args, &out)
	return out.String(), err
}

func mustRun(t *testing.T, args ...string) string {
	t.Helper()
	out, err := runMock(t, args...)
	if err != nil {
		t.Fatalf("dvc-mock %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// TestUpTourDown makes a small environment the way a person would, runs
// the whole tour against it, and takes it down again. It builds the real
// programs and runs a real key node.
func TestUpTourDown(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the programs and runs a key node")
	}
	if err := supported(); err != nil {
		t.Skip(err)
	}
	if _, err := exec.LookPath("go"); err != nil {
		t.Skip("no go command to build the programs with")
	}
	// Not t.TempDir: its path can be too long for the admin socket.
	base, err := os.MkdirTemp("", "dvcmock")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "env")
	t.Cleanup(func() {
		if e, err := openEnv(dir); err == nil {
			e.stopNode()
		}
		os.RemoveAll(base)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := ln.Addr().String()
	ln.Close()

	out := mustRun(t, "up", "-small", "-dir", dir, "-listen", listen)
	if !strings.Contains(out, "금고 80건 · 장비 목록과 일치") {
		t.Fatalf("up did not fill the vault:\n%s", out)
	}
	// Nothing in the environment is readable by other accounts, least of
	// all the stored key shares.
	for _, p := range []string{"", "secrets", "secrets/key-shares.json", "secrets/signing-password.txt", "signing/release-key.json", "pki/" + gateName + ".key", "env.json"} {
		fi, err := os.Stat(filepath.Join(dir, p))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s has mode %04o: others can read it", filepath.Join(dir, p), fi.Mode().Perm())
		}
	}

	if _, err := runMock(t, "up", "-small", "-dir", dir, "-listen", listen); err == nil {
		t.Fatal("up accepted a directory that already holds an environment")
	}

	out = mustRun(t, "tour", "-dir", dir)
	if !strings.Contains(out, "11단계를 모두 통과했습니다") {
		t.Fatalf("the tour did not finish:\n%s", out)
	}
	// The key shares never reach the output.
	e, err := openEnv(dir)
	if err != nil {
		t.Fatal(err)
	}
	shares, err := e.loadShares()
	if err != nil {
		t.Fatal(err)
	}
	for _, sh := range shares.Shares {
		if strings.Contains(out, sh) {
			t.Fatal("the tour printed a key share")
		}
	}

	out = mustRun(t, "status", "-dir", dir)
	for _, want := range []string{"봉인 해제됨", "금고        80건 · 장비 목록과 일치", "설치 버전   " + firstVersion, "목업 법인 02"} {
		if !strings.Contains(out, want) {
			t.Fatalf("status lacks %q:\n%s", want, out)
		}
	}
	out = mustRun(t, "ls", "-dir", dir, "-corp", "c02", "-class", mock.ClassVHost)
	if !strings.Contains(out, "c02-vh-002") || strings.Contains(out, "c01-") || !strings.Contains(out, "\n2건\n") {
		t.Fatalf("ls -corp c02 -class vhost:\n%s", out)
	}
	if _, err := runMock(t, "ls", "-dir", dir, "-corp", "c09"); err == nil {
		t.Fatal("ls accepted a corporation that is not there")
	}
	out = mustRun(t, "get", "-dir", dir, "-reason", "test", "c02-vh-001", "root")
	if !strings.Contains(out, mockPrefix) {
		t.Fatalf("get:\n%s", out)
	}
	if _, err := runMock(t, "api", "-dir", dir, "-as", monitorName, "GET", "/v1/vault"); statusOf(err) != 403 {
		t.Fatalf("the monitor listed the vault: %v", err)
	}

	// A restart seals the key node; the stored shares open it again.
	mustRun(t, "stop", "-dir", dir)
	if _, ok := e.nodePID(); ok {
		t.Fatal("the key node still runs after stop")
	}
	mustRun(t, "start", "-dir", dir)
	if _, err := runMock(t, "get", "-dir", dir, "c02-vh-001", "root"); statusOf(err) != 503 {
		t.Fatalf("a sealed key node answered: %v", err)
	}
	mustRun(t, "unseal", "-dir", dir)
	mustRun(t, "get", "-dir", dir, "c02-vh-001", "root")

	mustRun(t, "down", "-purge", "-dir", dir)
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("the environment is still there after down -purge: %v", err)
	}
}

func TestOnlyLoopbackAddresses(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:8200", "127.0.0.9:1", "[::1]:8200"} {
		if err := checkLoopback(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:8200", ":8200", "10.20.0.11:8200", "192.168.0.5:8200", "localhost:8200", "[::]:8200", "127.0.0.1", "kms.example:8200"} {
		if err := checkLoopback(bad); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
	// And up refuses before it makes anything.
	dir := filepath.Join(t.TempDir(), "env")
	if _, err := runMock(t, "up", "-small", "-dir", dir, "-listen", "0.0.0.0:8200"); err == nil {
		t.Fatal("up accepted an address other computers can reach")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("up left something behind after refusing the address")
	}
}

// dvc-mock removes and stops only what it made itself.
func TestTouchesOnlyItsOwnDirectories(t *testing.T) {
	if err := supported(); err != nil {
		t.Skip(err)
	}
	dir := t.TempDir()
	keep := filepath.Join(dir, "someone-elses-file")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := createEnv(dir, meta{Format: 1}); err == nil {
		t.Fatal("an environment was made in a directory that holds something else")
	}
	for _, cmd := range [][]string{
		{"down", "-purge", "-dir", dir},
		{"stop", "-dir", dir},
		{"start", "-dir", dir},
		{"tour", "-dir", dir},
		{"restart-kmsd", "-dir", dir},
		{"unseal", "-dir", dir},
	} {
		if _, err := runMock(t, cmd...); err == nil {
			t.Errorf("dvc-mock %s worked on a directory that is not a mock environment", strings.Join(cmd, " "))
		}
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("the file is gone: %v", err)
	}

	// A pid file that points at a process which is not this environment's
	// key node is not a reason to signal that process.
	e, err := createEnv(filepath.Join(t.TempDir(), "env"), meta{Format: 1, Region: region, Listen: defaultListen})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.pidFile(), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if pid, ok := e.nodePID(); ok {
		t.Fatalf("pid %d was taken for the key node", pid)
	}
	me := os.Getpid()
	if err := os.WriteFile(e.pidFile(), []byte(strconv.Itoa(me)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if pid, ok := e.nodePID(); ok {
		t.Fatalf("this test (pid %d) was taken for the key node", pid)
	}
	if err := e.stopNode(); err != nil {
		t.Fatal(err)
	}
}

func TestSocketPathHasToFit(t *testing.T) {
	long := filepath.Join(t.TempDir(), strings.Repeat("x", 90))
	if _, err := createEnv(long, meta{Format: 1}); err == nil {
		t.Fatal("an environment was made where the admin socket's path does not fit")
	}
	if _, err := os.Stat(long); !os.IsNotExist(err) {
		t.Fatal("the directory was made anyway")
	}
}

func TestCompareVault(t *testing.T) {
	inv, err := mock.Build(mock.Spec{Corps: 1, VMs: 1, Hosts: 1})
	if err != nil {
		t.Fatal(err)
	}
	var full []kms.SecretInfo
	for _, d := range inv.Devices {
		for _, a := range d.Accounts {
			full = append(full, kms.SecretInfo{Device: d.Name, Account: a.Name, Kind: a.Kind})
		}
	}
	if err := compareVault(inv, full); err != nil {
		t.Fatal(err)
	}
	if err := compareVault(inv, full[1:]); err == nil {
		t.Error("a missing account was not noticed")
	}
	extra := append(append([]kms.SecretInfo{}, full...), kms.SecretInfo{Device: "c01-vm-9999", Account: "root", Kind: mock.KindPassword})
	if err := compareVault(inv, extra); err == nil {
		t.Error("an entry that is not in the inventory was not noticed")
	}
	other := append([]kms.SecretInfo{}, full...)
	other[0].Kind = "something-else"
	if err := compareVault(inv, other); err == nil {
		t.Error("a secret of another kind was not noticed")
	}
}

func TestNewSecret(t *testing.T) {
	a, err := newSecret(mock.KindPassword)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := newSecret(mock.KindPassword)
	if !bytes.HasPrefix(a, []byte(mockPrefix)) || len(a) != len(mockPrefix)+24 || bytes.Equal(a, b) {
		t.Fatalf("passwords %q and %q", a, b)
	}
	key, err := newSecret(mock.KindSSHKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ssh.ParseRawPrivateKey(key); err != nil {
		t.Fatalf("not an SSH private key: %v", err)
	}
}

// The bundle dvc-mock makes is one the installer's own code unpacks.
func TestBundleIsOneTheServerUnpacks(t *testing.T) {
	dir := t.TempDir()
	prog := filepath.Join(dir, "kmsd")
	if err := os.WriteFile(prog, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, bundleName("1.2.3"))
	if err := makeBundle("1.2.3", prog, bundle); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "unpacked")
	version, err := release.Extract(bundle, dest)
	if err != nil || version != "1.2.3" {
		t.Fatalf("Extract: %q, %v", version, err)
	}
	fi, err := os.Stat(filepath.Join(dest, "bin", "kmsd"))
	if err != nil || fi.Mode().Perm()&0o100 == 0 {
		t.Fatalf("bin/kmsd is not an executable file: %v", err)
	}
}

func TestSpecFlags(t *testing.T) {
	parse := func(args ...string) mock.Spec {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		spec := specFlags(fs)
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		return spec()
	}
	if got := parse(); got != mock.DefaultSpec() {
		t.Errorf("no flags: %+v", got)
	}
	if got := parse("-corps", "3", "-physical", "0"); got.Corps != 3 || got.Physical != 0 || got.VMs != 200 || got.NetSwitches != 24 {
		t.Errorf("-corps 3 -physical 0: %+v", got)
	}
	if got := parse("-small"); got.Corps != 2 || got.VMs != 10 {
		t.Errorf("-small: %+v", got)
	}
	if got := parse("-small", "-vms", "50"); got.Corps != 2 || got.VMs != 50 {
		t.Errorf("-small -vms 50: %+v", got)
	}
}

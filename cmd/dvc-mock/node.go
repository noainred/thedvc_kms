package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/noainred/thedvc_kms/internal/api"
)

// Starting and stopping the mock environment's key node. The key node is
// the real kmsd program, started from the installation directory that
// dvc-upgrade maintains.

// writeNodeConfig writes the key node's configuration: one region, the key
// API on a loopback address, and the callers the mock environment has.
func (e *env) writeNodeConfig() error {
	cfg := map[string]any{
		"region":       e.Meta.Region,
		"data_dir":     e.p("data"),
		"audit_dir":    e.p("audit"),
		"admin_socket": e.adminSocket(),
		"listen":       e.Meta.Listen,
		"tls": map[string]string{
			"cert":      e.p("pki", nodeName+".pem"),
			"key":       e.p("pki", nodeName+".key"),
			"client_ca": e.p("pki", "node-ca.pem"),
		},
		// The same two callers as configs/kmsd.example.json. The gate node
		// may read and write single vault entries and use the vault and
		// OTP keys; it may not list the vault or manage keys.
		"clients": []api.Client{
			{
				Name:  gateName,
				Allow: []string{api.PermStatus, api.PermEncrypt, api.PermDecrypt, api.PermVaultRead, api.PermVaultWrite},
				Keys:  []string{"vault-cred-*", "otp-seed"},
			},
			{Name: monitorName, Allow: []string{api.PermStatus}},
		},
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return writeNewFile(e.nodeConfig(), append(raw, '\n'), 0o600)
}

// nodePID returns the process id in the pid file if that process is still
// the key node of this environment.
func (e *env) nodePID() (int, bool) {
	raw, err := os.ReadFile(e.pidFile())
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 1 {
		return 0, false
	}
	if !alive(pid) {
		return 0, false
	}
	return pid, e.isOurNode(pid)
}

// isOurNode says whether a process is this environment's key node, by its
// command line. A process id is reused once its process is gone, so the
// pid file alone is not enough to send a signal on.
func (e *env) isOurNode(pid int) bool {
	var cmdline []byte
	if raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); err == nil {
		cmdline = bytes.ReplaceAll(raw, []byte{0}, []byte{' '})
	} else if out, err := exec.Command("ps", "-o", "command=", "-p", strconv.Itoa(pid)).Output(); err == nil {
		cmdline = out
	} else {
		return false
	}
	return bytes.Contains(cmdline, []byte(e.nodeConfig()))
}

// startNode starts the installed key node in the background. It comes up
// sealed, like every key node after a start.
func (e *env) startNode() error {
	if pid, ok := e.nodePID(); ok {
		return fmt.Errorf("키 노드가 이미 실행 중입니다 (pid %d)", pid)
	}
	if _, err := os.Stat(e.kmsd()); err != nil {
		return fmt.Errorf("설치된 키 노드가 없습니다: %w", err)
	}
	logf, err := os.OpenFile(e.nodeLog(), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer logf.Close()
	cmd := exec.Command(e.kmsd(), "server", "-config", e.nodeConfig())
	cmd.Dir = e.Dir
	// The log file, not this process's own output: whoever waits for this
	// process to finish must not end up waiting for the key node.
	cmd.Stdout, cmd.Stderr = logf, logf
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	pid := cmd.Process.Pid
	// Normally this process ends long before the key node does. If it
	// does not (a test that starts and stops in one process), the key
	// node's exit has to be collected, or it would count as still there.
	go cmd.Wait()
	return writeFileAtomic(e.pidFile(), []byte(strconv.Itoa(pid)+"\n"), 0o600)
}

// stopNode stops the key node of this environment and waits until it is
// gone. A key node that is not running is not an error.
func (e *env) stopNode() error {
	pid, ok := e.nodePID()
	if !ok {
		os.Remove(e.pidFile())
		return nil
	}
	if err := terminate(pid); err != nil {
		return err
	}
	deadline := time.Now().Add(15 * time.Second)
	for alive(pid) {
		if time.Now().After(deadline) {
			return fmt.Errorf("키 노드(pid %d)가 15초 안에 멈추지 않았습니다", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
	os.Remove(e.pidFile())
	return nil
}

// Key shares. A real key node never stores them: each one goes to a
// different person. The mock environment keeps all of them in one file so
// that it can unseal by itself, which is exactly what makes it unfit for
// real use.

type sharesFile struct {
	Warning   string   `json:"warning"`
	Threshold int      `json:"threshold"`
	Shares    []string `json:"shares"`
}

func (e *env) saveShares(threshold int, shares []string) error {
	raw, err := json.MarshalIndent(sharesFile{
		Warning:   "목업 전용. 실제 키 노드의 키 조각은 저장하지 않고 사람마다 하나씩 나눠 가집니다.",
		Threshold: threshold, Shares: shares,
	}, "", "  ")
	if err != nil {
		return err
	}
	return writeNewFile(e.sharesFile(), append(raw, '\n'), 0o600)
}

func (e *env) loadShares() (sharesFile, error) {
	var s sharesFile
	raw, err := os.ReadFile(e.sharesFile())
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, err
	}
	if s.Threshold < 2 || len(s.Shares) < s.Threshold {
		return s, errors.New("secrets/key-shares.json 에 키 조각이 모자랍니다")
	}
	for _, sh := range s.Shares {
		if _, err := hex.DecodeString(sh); err != nil {
			return s, errors.New("secrets/key-shares.json 의 키 조각을 읽을 수 없습니다")
		}
	}
	return s, nil
}

// initNode initializes the key node and keeps the shares.
func (e *env) initNode() error {
	var out struct {
		Shares []string `json:"shares"`
	}
	const shares, threshold = 5, 3
	if err := e.admin().call("POST", "/v1/sys/init", map[string]int{"shares": shares, "threshold": threshold}, &out); err != nil {
		return err
	}
	return e.saveShares(threshold, out.Shares)
}

// unseal enters the stored shares until the key node is open.
func (e *env) unseal() (nodeStatus, error) {
	st, err := e.status()
	if err != nil || !st.Sealed {
		return st, err
	}
	s, err := e.loadShares()
	if err != nil {
		return st, err
	}
	adm := e.admin()
	// Shares somebody entered by hand and left would be mixed with ours.
	if err := adm.call("POST", "/v1/sys/unseal/reset", nil, &st); err != nil {
		return st, err
	}
	for _, sh := range s.Shares[:s.Threshold] {
		if err := adm.call("POST", "/v1/sys/unseal", map[string]string{"share": sh}, &st); err != nil {
			return st, err
		}
	}
	if st.Sealed {
		return st, errors.New("키 조각을 다 넣었는데도 키 노드가 봉인돼 있습니다")
	}
	return st, nil
}

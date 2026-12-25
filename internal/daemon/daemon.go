// Package daemon is what every service here has in common: reading a
// configuration file, telling the service manager how it is, and telling
// the installer which version is running.
package daemon

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Read reads a configuration file: one JSON value with no setting that
// cfg does not know, so that a typing mistake does not pass unseen.
func Read(path string, cfg any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(cfg); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if dec.More() {
		return fmt.Errorf("%s: more than one value", path)
	}
	return nil
}

func inOrder(m map[string]string) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Required refuses a setting that is empty.
func Required(settings map[string]string) error {
	for _, name := range inOrder(settings) {
		if strings.TrimSpace(settings[name]) == "" {
			return fmt.Errorf("configuration: %s is required", name)
		}
	}
	return nil
}

// Private refuses a private key that others on the server can read.
func Private(files map[string]string) error {
	for _, name := range inOrder(files) {
		st, err := os.Stat(files[name])
		if err != nil {
			return fmt.Errorf("configuration: %s: %w", name, err)
		}
		if st.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("configuration: %s (%s) can be read by others (mode %04o); make it 0600 or 0400", name, files[name], st.Mode().Perm())
		}
	}
	return nil
}

// Port returns the port of a listen address, which has to name one.
func Port(name, listen string) (string, error) {
	_, port, err := net.SplitHostPort(listen)
	if err != nil || port == "" || port == "0" {
		return "", fmt.Errorf("configuration: %s must be [host]:port, not %q", name, listen)
	}
	return port, nil
}

// Local refuses a socket path that is not absolute. An empty one is no
// socket.
func Local(name, path string) error {
	if path != "" && !filepath.IsAbs(path) {
		return fmt.Errorf("configuration: %s must be an absolute path", name)
	}
	return nil
}

// VersionStatus answers with the version, in the form the key node's own
// local socket has, and with nothing else.
func VersionStatus(version string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/sys/status", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"version": version})
	})
	return mux
}

// Notify tells systemd how the service is ("READY=1", "WATCHDOG=1"). Run
// without systemd it does nothing. A message that does not arrive is not
// worth stopping for: systemd acts on what it does not hear.
func Notify(state string) {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return
	}
	if path[0] == '@' {
		path = "\x00" + path[1:]
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		return
	}
	defer conn.Close()
	conn.Write([]byte(state))
}

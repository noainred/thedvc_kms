package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/noainred/thedvc_kms/internal/api"
)

const defaultConfigPath = "/etc/dvc-kms/kmsd.json"

// Config is the key node's configuration file.
type Config struct {
	// Region is this key node's region, such as "kr". It names the vault
	// key and is bound into every vault secret.
	Region string `json:"region"`
	// DataDir holds the store file. Required.
	DataDir string `json:"data_dir"`
	// AuditDir holds the audit log. Defaults to DataDir. Putting it on
	// another disk keeps a full data disk from stopping the audit log,
	// and the other way round.
	AuditDir string `json:"audit_dir,omitempty"`
	// AdminSocket is the path of the local admin socket. Defaults to
	// "admin.sock" in DataDir.
	AdminSocket string `json:"admin_socket,omitempty"`
	// Listen is the address and port of the key API, such as
	// "10.20.0.11:8200". Empty means no network listener: only the local
	// admin socket.
	Listen string `json:"listen,omitempty"`
	// TLS is required when Listen is set.
	TLS struct {
		Cert     string `json:"cert"`      // this node's certificate
		Key      string `json:"key"`       // and its private key
		ClientCA string `json:"client_ca"` // CA that signs the callers' certificates
	} `json:"tls"`
	// Clients lists who may call the key API and what each may do.
	Clients []api.Client `json:"clients,omitempty"`
}

func loadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if cfg.DataDir == "" {
		return nil, errors.New("configuration: data_dir is required")
	}
	if cfg.Region == "" {
		return nil, errors.New("configuration: region is required")
	}
	if cfg.AuditDir == "" {
		cfg.AuditDir = cfg.DataDir
	}
	if cfg.AdminSocket == "" {
		cfg.AdminSocket = filepath.Join(cfg.DataDir, "admin.sock")
	}
	if cfg.Listen != "" && (cfg.TLS.Cert == "" || cfg.TLS.Key == "" || cfg.TLS.ClientCA == "") {
		return nil, errors.New("configuration: listen needs tls.cert, tls.key and tls.client_ca; the key API is never served without client certificates")
	}
	return &cfg, nil
}

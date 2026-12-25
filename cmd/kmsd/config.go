package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/backup"
	"github.com/noainred/thedvc_kms/internal/cluster"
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
	// TLS is required when Listen is set: either Names, or the other
	// three.
	TLS struct {
		// Names are the names and addresses the other nodes reach this key
		// node by. With them the key node certifies itself and the callers:
		// it holds the node CA, whose certificate is signed offline ("kmsd
		// ca"), and nodes are enrolled with a code ("kmsd node enroll").
		Names []string `json:"names,omitempty"`

		// The files of a company that certifies its servers itself.
		Cert     string `json:"cert,omitempty"`      // this node's certificate
		Key      string `json:"key,omitempty"`       // and its private key
		ClientCA string `json:"client_ca,omitempty"` // CA that signs the callers' certificates
	} `json:"tls"`
	// Clients lists who may call the key API and what each may do.
	Clients []api.Client `json:"clients,omitempty"`
	// Accounts turns on the account directory: applications, approvals
	// and logins are kept and checked in the key node. It needs Mail.
	Accounts *AccountsConfig `json:"accounts,omitempty"`
	// Mail is the company mail server the key node sends the account
	// mails through.
	Mail *MailConfig `json:"mail,omitempty"`
	// Backup makes a backup every day and after every change of the keys.
	Backup *BackupConfig `json:"backup,omitempty"`

	// Cluster lets this key node be one of several that hold the same, of
	// which another one takes over when the one that works is gone.
	Cluster *ClusterConfig `json:"cluster,omitempty"`

	raw []byte // the file, which goes into the backups
}

// ClusterConfig is the "cluster" part of the configuration. Whether the key
// node is in a cluster, and with whom, is not a setting: see "kmsd
// cluster".
type ClusterConfig struct {
	// Name is this key node's name among the others, such as "kms-kr-01".
	Name string `json:"name"`
	// Address is where the others reach it, such as "10.10.40.11:8201".
	Address string `json:"address"`
	// Listen is where it listens for them, if that is something else.
	Listen string `json:"listen,omitempty"`
}

// BackupConfig is the "backup" part of the configuration.
type BackupConfig struct {
	// Dir is where the backups go: another disk or another machine's,
	// mounted there. On the store's own disk they are lost with it.
	Dir string `json:"dir"`
	// At is when, by this server's clock. Defaults to "02:00".
	At string `json:"at,omitempty"`
	// Keep is how many are kept. Defaults to 30; 0 keeps all.
	Keep *int `json:"keep,omitempty"`
}

// AccountsConfig is the "accounts" part of the configuration.
type AccountsConfig struct {
	// Domains are the company's mail domains. An address in another
	// domain cannot apply for an account.
	Domains []string `json:"domains"`
	// ManagementNets are the networks, such as "10.20.0.0/16", an
	// applicant's IP is expected in. An IP outside them is shown to the
	// approvers with a warning.
	ManagementNets []string `json:"management_nets,omitempty"`
	// Issuer is the name the authenticator app shows for the OTP.
	// Defaults to "the DVC Gate KMS".
	Issuer string `json:"issuer,omitempty"`

	nets []netip.Prefix
}

// MailConfig is the "mail" part of the configuration. The connection is
// always encrypted and the server's certificate always checked.
type MailConfig struct {
	// Server is the mail server as "host:port". The host has to be the
	// name in the server's certificate.
	Server string `json:"server"`
	// TLS is "starttls" (the default; port 587) or "tls" (port 465).
	TLS string `json:"tls,omitempty"`
	// CAFile is the CA that signed the mail server's certificate, as a
	// PEM file. Empty means the CAs the system trusts.
	CAFile string `json:"ca_file,omitempty"`
	// Username is the key node's user name at a mail server that wants
	// a login. The password is not written here or in any file: it is
	// entered with "kmsd mail-password" and kept encrypted in the key
	// node. Empty means the mail server takes mail without a login.
	Username string `json:"username,omitempty"`
	// From is the sender address.
	From string `json:"from"`
	// Contact is printed in the mails as who to tell when a mail was not
	// expected: the security team's address or phone number.
	Contact string `json:"contact"`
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
	cfg.raw = raw
	if b := cfg.Backup; b != nil {
		if !filepath.IsAbs(b.Dir) {
			return nil, errors.New("configuration: backup.dir is required, as an absolute path")
		}
		if b.At == "" {
			b.At = backup.DefaultAt
		}
		if _, err := backup.ParseAt(b.At); err != nil {
			return nil, fmt.Errorf("configuration: backup.at: %w", err)
		}
		if b.Keep == nil {
			n := backup.DefaultKeep
			b.Keep = &n
		}
		if *b.Keep < 0 {
			return nil, errors.New("configuration: backup.keep cannot be negative")
		}
	}
	if c := cfg.Cluster; c != nil {
		if err := errors.Join(cluster.CheckName(c.Name), cluster.CheckAddress(c.Address)); err != nil {
			return nil, fmt.Errorf("configuration: %w", err)
		}
		if c.Listen != "" {
			if _, _, err := net.SplitHostPort(c.Listen); err != nil {
				return nil, fmt.Errorf("configuration: cluster.listen: %w", err)
			}
		}
	}
	files := 0
	for _, f := range []string{cfg.TLS.Cert, cfg.TLS.Key, cfg.TLS.ClientCA} {
		if f != "" {
			files++
		}
	}
	switch {
	case len(cfg.TLS.Names) != 0 && files != 0:
		return nil, errors.New("configuration: tls has either names, for certificates this key node issues, or cert, key and client_ca, for the company's own; not both")
	case len(cfg.TLS.Names) != 0 && cfg.Listen == "":
		return nil, errors.New("configuration: tls.names is set but listen is not; no node could reach this key node")
	case cfg.Listen != "" && len(cfg.TLS.Names) == 0 && files != 3:
		return nil, errors.New("configuration: listen needs tls.names, or tls.cert, tls.key and tls.client_ca; the key API is never served without client certificates")
	}
	switch {
	case cfg.Accounts != nil && cfg.Mail == nil:
		return nil, errors.New("configuration: accounts needs mail; codes for applying and logging in go out by mail")
	case cfg.Accounts == nil && cfg.Mail != nil:
		return nil, errors.New("configuration: mail is set but accounts is not; the key node sends account mails only")
	}
	if cfg.Accounts != nil {
		if len(cfg.Accounts.Domains) == 0 {
			return nil, errors.New("configuration: accounts.domains is required: the company's mail domains")
		}
		for _, s := range cfg.Accounts.ManagementNets {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("configuration: accounts.management_nets: %q is not a network such as 10.20.0.0/16", s)
			}
			cfg.Accounts.nets = append(cfg.Accounts.nets, p.Masked())
		}
		if cfg.Accounts.Issuer == "" {
			cfg.Accounts.Issuer = "the DVC Gate KMS"
		}
	}
	return &cfg, nil
}

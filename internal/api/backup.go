package api

import (
	"fmt"
	"net/http"

	"github.com/noainred/thedvc_kms/internal/backup"
	"github.com/noainred/thedvc_kms/internal/kms"
)

// Backups is what makes the key node's backups.
type Backups interface {
	Start(a kms.Actor) error
	Running() bool
	Last() (backup.Last, error)
	Dir() string
	SameDisk() bool
}

// SetBackups turns the backup routes on. Without it they say that backups
// are off.
func (s *Server) SetBackups(b Backups) { s.backups = b }

// BackupStatus is the answer to GET /v1/sys/backup.
type BackupStatus struct {
	On       bool        `json:"on"`
	Dir      string      `json:"dir,omitempty"`
	SameDisk bool        `json:"same_disk,omitempty"` // as the store: one broken disk takes both
	Running  bool        `json:"running,omitempty"`
	OldKey   bool        `json:"old_key,omitempty"` // the last one opens with the key shares of before the root key was changed
	Last     backup.Last `json:"last"`
}

const backupsOff = `backups are off: there is no "backup" in the configuration of the key node`

// backupRoutes are for the key node's own terminal only.
func (s *Server) backupRoutes(add func(pattern, perm string, keyScoped bool, h handler)) {
	add("GET /v1/sys/backup", permLocal, false, func(caller, *http.Request) (any, error) {
		if s.backups == nil {
			return BackupStatus{}, nil
		}
		last, err := s.backups.Last()
		if err != nil {
			return nil, err
		}
		set := s.core.KeySet() // empty while it is sealed
		return BackupStatus{OldKey: last.Set != "" && set != "" && last.Set != set, On: true, Dir: s.backups.Dir(), SameDisk: s.backups.SameDisk(), Running: s.backups.Running(), Last: last}, nil
	})
	add("POST /v1/sys/backup", permLocal, false, func(c caller, _ *http.Request) (any, error) {
		if s.backups == nil {
			return nil, fmt.Errorf("%w: %s", kms.ErrInvalid, backupsOff)
		}
		if err := s.backups.Start(c.actor); err != nil {
			return nil, err
		}
		return struct{}{}, nil
	})
}

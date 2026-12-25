package account

import (
	"strconv"
	"strings"

	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/storage"
)

// AfterRestore ends every session and every login under way in a store
// that comes from a backup, and counts the accounts in it. What a backup
// holds of them is from another time: a session ended since then would
// otherwise be back.
func AfterRestore(s *storage.Store) (accounts int, err error) {
	err = s.Update(func(tx *storage.Tx) error {
		var gone []string
		if err := tx.ForEach(storage.BucketAcctAux, func(key string, _ []byte) error {
			if strings.HasPrefix(key, auxSession) || strings.HasPrefix(key, auxTicket) {
				gone = append(gone, key)
			}
			return nil
		}); err != nil {
			return err
		}
		for _, key := range gone {
			if err := tx.Delete(storage.BucketAcctAux, key); err != nil {
				return err
			}
		}
		return tx.ForEach(storage.BucketAccounts, func(string, []byte) error { accounts++; return nil })
	})
	return accounts, err
}

// BackupFailed mails the operators and the security administrators that
// the key node could not make a backup. The reason stays out of the mail:
// it names directories of the key node.
func (d *Directory) BackupFailed(a kms.Actor, reason string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now().UTC()
	return d.change(a, func(tx *storage.Tx) (outcome, error) {
		out := outcome{action: "sys.backup.mail", detail: map[string]string{"reason": reason}}
		err := each(tx, storage.BucketAccounts, "", func(_ string, o *account) error {
			if o.usable() && (hasRole(RoleOperator)(o) || hasRole(RoleSecurity)(o)) {
				out.mails = append(out.mails, Mail{Kind: MailBackup, To: o.Email, Name: o.Name, At: now})
			}
			return nil
		})
		out.detail["told"] = strconv.Itoa(len(out.mails))
		return out, err
	})
}

package nodes

import (
	"time"

	"github.com/noainred/thedvc_kms/internal/storage"
)

// AfterRestore shuts every node out of a store that was restored from a
// backup, and returns how many had a certificate or a code. The store
// knows the certificates of then: those the nodes have now are not on
// record, and one that was replaced since would be good again. The
// certificates of the node CA stay.
func AfterRestore(s *storage.Store, now time.Time) (int, error) {
	now, count := now.UTC(), 0
	err := s.Update(func(tx *storage.Tx) error {
		if err := tx.Delete(storage.BucketNodes, keyAlive); err != nil {
			return err
		}
		return each(tx, keyNode, func(n *node) error {
			if n.Cert == nil && n.Code == nil && len(n.Fresh) == 0 {
				return nil
			}
			count++
			n.shut(now, "the key node", "restored from a backup: every node is enrolled again")
			return put(tx, keyNode+n.Name, n)
		})
	})
	return count, err
}

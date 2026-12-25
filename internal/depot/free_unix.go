//go:build unix

package depot

import "syscall"

// freeOn returns how many bytes this process can still write on the file
// system dir is on.
func freeOn(dir string) (int64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

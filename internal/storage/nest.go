//go:build !race

package storage

// enter is where a build for tests looks for a transaction inside another.
func (s *Store) enter() (leave func()) { return func() {} }

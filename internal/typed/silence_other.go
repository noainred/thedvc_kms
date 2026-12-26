//go:build !linux && !darwin

package typed

// silence does nothing here: what is typed is hidden only once the reading
// has begun.
func silence(int) (back func(), err error) { return func() {}, nil }

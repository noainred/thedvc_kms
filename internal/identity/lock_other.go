//go:build !unix

package identity

// lock does nothing where the nodes do not run.
func lock(string) (release func(), err error) { return func() {}, nil }

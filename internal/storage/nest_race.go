//go:build race

package storage

import (
	"bytes"
	"fmt"
	"runtime"
	"sync"
)

// The checks before a commit run with the race detector, and so with this:
// a transaction inside another, which would hang the key node for good on
// the one day the file has to grow in between, fails at once.
var (
	nestMu sync.Mutex
	inside = map[string]bool{}
)

func (s *Store) enter() (leave func()) {
	b := make([]byte, 64)
	// "goroutine 12 [running]:"
	who := fmt.Sprintf("%p %s", s, bytes.Fields(b[:runtime.Stack(b, false)])[1])
	nestMu.Lock()
	defer nestMu.Unlock()
	if inside[who] {
		panic("storage: a transaction inside a transaction")
	}
	inside[who] = true
	return func() {
		nestMu.Lock()
		defer nestMu.Unlock()
		delete(inside, who)
	}
}

package recovery

import "time"

// RenewAfter lets a stream be shorter, until what it returns is called.
func RenewAfter(n uint64) func() {
	was := renewAfter
	renewAfter = n
	return func() { renewAfter = was }
}

// Drop breaks the connection.
func (l *Link) Drop() { l.reset() }

// Hurry makes the link wait for less, for tests.
func (l *Link) Hurry() {
	l.pace = pace{beat: 200 * time.Millisecond, first: 20 * time.Millisecond, most: 50 * time.Millisecond, copyRetry: 50 * time.Millisecond}
}

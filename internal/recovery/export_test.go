package recovery

import "time"

// Hurry makes the link wait for less, for tests.
func (l *Link) Hurry() {
	l.pace = pace{beat: 200 * time.Millisecond, first: 20 * time.Millisecond, most: 50 * time.Millisecond, copyRetry: 50 * time.Millisecond}
}

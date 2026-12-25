package listen

import (
	"log"
	"strings"
	"sync"
	"time"
)

// Quiet returns a logger for what a server has to say about connections
// that failed before anybody could be recognized on them: at most one line
// a minute, with how many there were. Whoever is knocking must not be able
// to fill the log.
func Quiet(logf func(format string, args ...any)) *log.Logger {
	return log.New(&quiet{logf: logf, now: time.Now}, "", 0)
}

type quiet struct {
	logf func(string, ...any)
	now  func() time.Time

	mu   sync.Mutex
	more int
	told time.Time
}

func (q *quiet) Write(line []byte) (int, error) {
	q.mu.Lock()
	now := q.now()
	if !q.told.IsZero() && now.Sub(q.told) < tellEvery {
		q.more++
		q.mu.Unlock()
		return len(line), nil
	}
	more := q.more
	q.more, q.told = 0, now
	q.mu.Unlock()
	text := strings.TrimSpace(string(line))
	if more > 0 {
		q.logf("%s (and %d more since the last one that was logged)", text, more)
	} else {
		q.logf("%s", text)
	}
	return len(line), nil
}

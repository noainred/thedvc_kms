package mailer

import (
	"context"
	"sync"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
)

// job is a mail on its way.
type job struct {
	msg   account.Mail
	tries int       // made so far
	due   time.Time // not before then; zero means now
}

// lane is a queue of mails, some of them to be tried again later.
type lane struct {
	mu   sync.Mutex
	jobs []job // in the order they came
	wake chan struct{}
}

// put adds a mail unless too many are waiting.
func (l *lane) put(j job) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.jobs) >= queueSize {
		return false
	}
	l.add(j)
	return true
}

// back takes in a mail that was tried and is to be tried again. It had its
// place already, so it is not turned away.
func (l *lane) back(j job) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.add(j)
}

func (l *lane) add(j job) {
	l.jobs = append(l.jobs, j)
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

// take waits for a mail that is due and takes it out. It returns false
// when ctx is done.
func (l *lane) take(ctx context.Context) (job, bool) {
	for {
		j, wait, found := l.due(time.Now())
		if found {
			return j, ctx.Err() == nil
		}
		if wait == 0 {
			wait = time.Hour // until something is put in
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return job{}, false
		case <-l.wake:
		case <-t.C:
		}
		t.Stop()
	}
}

// due takes out the first mail that is due. If there is none it says how
// long until there is, or 0 when nothing waits.
func (l *lane) due(now time.Time) (j job, wait time.Duration, found bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, j := range l.jobs {
		d := j.due.Sub(now)
		if j.due.IsZero() || d <= 0 {
			l.jobs = append(l.jobs[:i], l.jobs[i+1:]...)
			return j, 0, true
		}
		if wait == 0 || d < wait {
			wait = d
		}
	}
	return job{}, wait, false
}

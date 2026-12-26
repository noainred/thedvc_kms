package listen

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestQuiet(t *testing.T) {
	var said []string
	l := Quiet(func(f string, a ...any) { said = append(said, fmt.Sprintf(f, a...)) })
	now := time.Now()
	l.Writer().(*quiet).now = func() time.Time { return now }
	for range 1000 {
		l.Print("http: TLS handshake error from 10.0.0.9:1: EOF")
	}
	now = now.Add(tellEvery)
	l.Print("http: another")
	if len(said) != 2 || !strings.Contains(said[1], "999 more") {
		t.Fatalf("%q", said)
	}
}

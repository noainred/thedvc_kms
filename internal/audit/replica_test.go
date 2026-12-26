package audit

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
)

// group is a leader's way to other logs, or another log's way to the leader.
type group struct {
	leads  bool
	logs   []*Log
	err    error
	leader *Log
	lines  [][]byte
	later  []Event
}

func (g *group) Term() uint64 {
	if g.leads {
		return 7
	}
	return 0
}

func (g *group) Later(ev Event) { g.later = append(g.later, ev) }

func (g *group) Propose(term uint64, line []byte, _ Event) error {
	if term != 7 {
		return errors.New("another term")
	}
	if g.err != nil {
		return g.err
	}
	g.lines = append(g.lines, bytes.Clone(line))
	for _, l := range g.logs {
		if err := l.Follow(line); err != nil {
			return err
		}
	}
	return nil
}

func (g *group) Forward(ev Event) (Entry, error) {
	ev.Source = "kms-kr-02"
	return g.leader.Append(ev)
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLogsThatAreOne(t *testing.T) {
	a, pathA := openLog(t)
	b, pathB := openLog(t)
	add(t, a, "before")
	if err := func() error { _, err := b.Replace(strings.NewReader(read(t, pathA))); return err }(); err != nil {
		t.Fatal(err)
	}
	lead := &group{leads: true, logs: []*Log{a, b}}
	a.SetReplicator(lead)
	b.SetReplicator(&group{leader: a})
	e := add(t, a, "one")
	if e.Seq != 2 {
		t.Fatalf("it is entry %d", e.Seq)
	}
	// What happens at the other one is recorded by the leader, for all.
	if e = add(t, b, "two"); e.Seq != 3 || e.Source != "kms-kr-02" {
		t.Fatalf("%+v", e)
	}
	if one, two := read(t, pathA), read(t, pathB); one != two || strings.Count(one, "\n") != 3 {
		t.Fatalf("they are not the same:\n%s\n%s", one, two)
	}
	// Once more, as after a start: nothing is written twice.
	for _, line := range lead.lines {
		if err := b.Follow(line); err != nil {
			t.Fatal(err)
		}
	}
	if read(t, pathA) != read(t, pathB) {
		t.Fatal("an entry is there twice")
	}
	// The others do not have it: it is nowhere, and whoever wanted to act
	// is told.
	lead.err = errors.New("not enough of them")
	if _, err := a.Append(Event{Actor: "x", Action: "three", Outcome: OutcomeOK}); !errors.Is(err, lead.err) || strings.Contains(read(t, pathA), "three") {
		t.Fatalf("an entry nobody else has: %v", err)
	}
	lead.err = nil
	if e := add(t, a, "four"); e.Seq != 4 {
		t.Fatalf("after it comes entry %d", e.Seq)
	}
	for _, p := range []string{pathA, pathB} {
		if r, err := Verify(strings.NewReader(read(t, p)), nil); err != nil || r.Entries != 4 {
			t.Errorf("%+v, %v", r, err)
		}
	}
}

func TestALogThatIsNotTheLeaders(t *testing.T) {
	a, pathA := openLog(t)
	b, pathB := openLog(t)
	add(t, a, "one")
	add(t, a, "two")
	add(t, b, "something else")
	lines := strings.Split(strings.TrimSpace(read(t, pathA)), "\n")
	before := read(t, pathB)
	for name, line := range map[string]string{
		"another first entry": lines[0], "an entry that does not follow": lines[1], "not an entry": "{",
		"an entry that was changed": strings.Replace(lines[1], `"two"`, `"six"`, 1),
	} {
		if err := b.Follow([]byte(line)); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if read(t, pathB) != before {
		t.Error("what was refused is in the log")
	}
	for name, text := range map[string]string{
		"half a line": read(t, pathA)[:200], "changed": strings.Replace(read(t, pathA), `"one"`, `"six"`, 1),
	} {
		if _, err := b.Replace(strings.NewReader(text)); err == nil {
			t.Errorf("a log took its place that is %s", name)
		}
	}
	if read(t, pathB) != before {
		t.Error("what was refused is in the log")
	}
	// The leader's takes its place, and what was here is kept beside it.
	kept, err := b.Replace(strings.NewReader(read(t, pathA)))
	if err != nil || kept == "" || read(t, kept) != before || read(t, pathB) != read(t, pathA) {
		t.Fatalf("%q, %v", kept, err)
	}
	if st, err := os.Stat(pathB); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("%v, %v", st.Mode(), err)
	}
	add(t, b, "three") // it is open and goes on
	if r, err := Verify(strings.NewReader(read(t, pathB)), nil); err != nil || r.Entries != 3 {
		t.Errorf("%+v, %v", r, err)
	}
	// A beginning of it needs no keeping.
	c, _ := openLog(t)
	if _, err := c.Replace(strings.NewReader(lines[0] + "\n")); err != nil {
		t.Fatal(err)
	}
	if kept, err := c.Replace(strings.NewReader(read(t, pathA))); err != nil || kept != "" {
		t.Errorf("%q, %v", kept, err)
	}
}

func TestOpenShared(t *testing.T) {
	l, path := openLog(t)
	add(t, l, "one")
	l.Close()
	whole := read(t, path)
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"seq":2,"ti`)
	f.Close()
	s, torn, err := OpenShared(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if read(t, path) != whole || read(t, torn) != `{"seq":2,"ti` {
		t.Error("the log has an entry the others do not have, or the piece is not kept")
	}
}

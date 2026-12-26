package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	l, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	told := 0
	l.SetNotify(func() { told++ })
	add := func(n int) {
		for range n {
			if _, err := l.Append(Event{Actor: "a", Action: "x", Outcome: OutcomeOK, Detail: map[string]string{"long": strings.Repeat("y", 1500)}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	add(5)
	tail, err := l.Tail(2)
	if err != nil {
		t.Fatal(err)
	}
	defer tail.Close()
	var got [][]byte
	next := func(size int, first uint64, count int) {
		t.Helper()
		n, lines, err := tail.Next(size)
		if err != nil || n != first || len(lines) != count {
			t.Fatalf("%d lines from %d: %v", len(lines), n, err)
		}
		got = append(got, lines...)
	}
	raw, _ := os.ReadFile(path)
	hash := func(n int) string {
		var e Entry
		if n > 0 {
			if err := json.Unmarshal(bytes.Split(raw, []byte("\n"))[n-1], &e); err != nil || e.Seq != uint64(n) {
				t.Fatal(err)
			}
		}
		return e.Hash
	}
	if tail.Hash() != hash(2) {
		t.Error("the hash of the entry it begins after")
	}
	next(1, 3, 1)
	if tail.Hash() != hash(3) {
		t.Error("the hash after one line")
	}
	next(1<<20, 4, 2)
	if tail.Hash() != hash(5) {
		t.Error("the hash after two lines")
	}
	if all, err := l.Tail(0); err != nil || all.Hash() != "" {
		t.Errorf("from the beginning: %v", err)
	}
	next(1<<20, 6, 0)
	add(2)
	next(1<<20, 6, 2)
	if told != 7 {
		t.Errorf("told %d times", told)
	}
	raw, _ = os.ReadFile(path)
	lines := bytes.SplitAfterN(raw, []byte("\n"), 3)
	if want := bytes.TrimSuffix(lines[2], []byte("\n")); !bytes.Equal(bytes.Join(got, []byte("\n")), want) {
		t.Error("the lines are not those of the file")
	}
	if _, err := l.Tail(8); err == nil {
		t.Error("begins after an entry that is not there")
	}
	// Half a line of a write that failed is not one.
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"seq":8,`)
	f.Close()
	next(1<<20, 8, 0)
}

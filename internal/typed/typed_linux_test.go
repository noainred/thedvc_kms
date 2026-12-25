package typed

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// pair opens a terminal: the side of the person and that of the program.
func pair(t *testing.T) (person, program *os.File) {
	t.Helper()
	person, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { person.Close() })
	n, err := unix.IoctlGetInt(int(person.Fd()), unix.TIOCGPTN)
	if err == nil {
		err = unix.IoctlSetPointerInt(int(person.Fd()), unix.TIOCSPTLCK, 0)
	}
	if err != nil {
		t.Fatal(err)
	}
	if program, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { program.Close() })
	return person, program
}

// quick answers within the write of the question: nobody is faster.
type quick struct {
	person *os.File
	*os.File
	answer string
}

func (q *quick) Write(b []byte) (int, error) {
	n, err := q.File.Write(b)
	if q.answer != "" {
		q.person.WriteString(q.answer)
		q.answer = ""
		time.Sleep(20 * time.Millisecond)
	}
	return n, err
}
func (q *quick) WriteString(s string) (int, error) { return q.Write([]byte(s)) }

func TestNothingIsSeen(t *testing.T) {
	person, program := pair(t)
	fd := int(program.Fd())
	before, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	// Typed ahead, and seen: not an answer.
	person.WriteString("ahead\n")
	time.Sleep(20 * time.Millisecond)
	got, err := Hidden(fd, &quick{person, program, "the secret\n"}, "Key share: ")
	if err != nil || string(got) != "the secret" {
		t.Fatalf("read %q: %v", got, err)
	}
	program.WriteString("END")
	var seen bytes.Buffer
	b := make([]byte, 1024)
	for !strings.Contains(seen.String(), "END") {
		n, err := person.Read(b)
		if err != nil {
			t.Fatal(err)
		}
		seen.Write(b[:n])
	}
	if s := seen.String(); strings.Contains(s, "secret") || !strings.Contains(s, "ahead") || !strings.Contains(s, "Key share: \r\n") {
		t.Fatalf("on the screen: %q", s)
	}
	if after, err := unix.IoctlGetTermios(fd, unix.TCGETS); err != nil || *after != *before {
		t.Fatalf("the terminal is left as %+v: %v", after, err)
	}
	if _, err := Hidden(-1, &seen, "x"); err == nil {
		t.Fatal("asked where there is no terminal")
	}
}

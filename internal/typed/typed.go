// Package typed asks for passwords and key shares at a terminal without
// showing them there.
//
// golang.org/x/term hides what is typed from the moment it starts to read,
// which is after the question was printed. Whoever answers faster than
// that, by pasting for example, sees the beginning on the screen. Here the
// screen is silent first and the question comes second.
package typed

import (
	"io"

	"golang.org/x/term"
)

// Hidden prints a question and returns the line typed as the answer. What
// was typed before the question, and so was seen, is thrown away.
func Hidden(fd int, out io.Writer, question string) ([]byte, error) {
	back, err := silence(fd)
	if err != nil {
		return nil, err
	}
	defer back()
	if _, err := io.WriteString(out, question); err != nil {
		return nil, err
	}
	b, err := term.ReadPassword(fd)
	io.WriteString(out, "\n")
	return b, err
}

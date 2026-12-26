package service

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/noainred/thedvc_kms/internal/become"
	"github.com/noainred/thedvc_kms/internal/identity"
	"github.com/noainred/thedvc_kms/internal/keyclient"
	"github.com/noainred/thedvc_kms/internal/typed"
)

// Enroll asks for the code that was made at the key node and gets this
// node its certificate with it. An administrator runs it, as root; the file
// is made by the account of the service, whose directory it goes to.
func Enroll(ctx context.Context, k KeyAPI, setting string, in *os.File, out io.Writer) error {
	if k.Identity == "" {
		return fmt.Errorf("the configuration names no %s: this node goes by a certificate of the company's CA", setting)
	}
	if err := become.Owner(filepath.Dir(k.Identity), false); err != nil {
		return err
	}
	const question = "Enrolment code, from \"kmsd node enroll\" at the key node: "
	var code string
	if term.IsTerminal(int(in.Fd())) {
		b, err := typed.Hidden(int(in.Fd()), out, question)
		if err != nil {
			return err
		}
		code = string(b)
	} else {
		line, err := bufio.NewReader(io.LimitReader(in, 4096)).ReadString('\n')
		if err != nil && err != io.EOF {
			return err
		}
		code = line
	}
	if strings.TrimSpace(code) == "" {
		return errors.New("no code was entered")
	}
	ctx, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	name, until, err := identity.Enrolment{Addresses: k.all(), Code: code, Path: k.Identity}.Do(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "This server is %s now. The service takes the certificate up within seconds.\nIt is good until %s and is renewed by the service, over and over, while it runs.\n", name, until.Local().Format("2006-01-02 15:04"))
	return nil
}

// Enrolled says which node a service is to the key node, or that it is none
// yet. With the company's certificates it says nothing.
func Enrolled(out io.Writer, k KeyAPI, who string, c *keyclient.Client) {
	if k.Identity == "" {
		return
	}
	switch name, until := c.Name(); {
	case name == "":
		fmt.Fprintf(out, "%s is not enrolled yet: there is no %s.\n", who, k.Identity)
	default:
		fmt.Fprintf(out, "%s is %s to the key node, until %s if its certificate is not renewed before.\n", who, name, until.Local().Format("2006-01-02 15:04"))
	}
}

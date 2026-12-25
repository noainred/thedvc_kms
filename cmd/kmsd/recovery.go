package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"text/tabwriter"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/recovery"
)

// standbyTeller passes on what happens to the way to the recovery server.
func standbyTeller(dir *account.Directory) (tell func(kms.Actor, recovery.Notice), stop func()) {
	return teller(func(a kms.Actor, n recovery.Notice) {
		if dir == nil {
			log.Printf("recovery server: %s %s", n.What, n.Reason)
			return
		}
		what := n.What
		if what == recovery.NoticeLost {
			what = map[string]string{recovery.TroubleFull: account.StandbyFull, recovery.TroubleRefused: account.StandbyRefused,
				recovery.TroubleForeign: account.StandbyForeign, recovery.TroubleCopy: account.StandbyCopy}[n.Reason]
			if what == "" {
				what = account.StandbyLost
			}
		}
		err := dir.StandbyEvent(a, account.StandbyNotice{What: what, Server: n.Server, Reason: n.Why, By: n.By, At: n.At, Since: n.Since})
		if err != nil {
			log.Printf("recovery server: mailing %q: %v", n.What, err)
		}
	}, func(n recovery.Notice) {
		log.Printf("recovery server: too much happens at once; nobody is mailed about %q", n.What)
	})
}

const recoveryUsage = `A recovery server keeps every change of this key node as it happens, on another
machine. When this one is gone, "kmsd restore" puts another key node together
from that. What is sent is encrypted, and takes the key shares to open.

  kmsd recovery set ADDRESS   send to the recovery server at ADDRESS (host:port),
                              with a code from "dvc-recovery pair"
  kmsd recovery off           stop
  kmsd recovery status        show how far it is
`

func cmdRecovery(a *admin, args []string) error {
	return recoveryServer(a, args, newLines(os.Stdin), os.Stdout)
}

func recoveryServer(a *admin, args []string, in *lines, out io.Writer) error {
	cmd, args, err := subcommand(recoveryUsage, args, "set", "off", "status")
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("recovery "+cmd, flag.ContinueOnError)
	n := 0
	if cmd == "set" {
		n = 1
	}
	if err := flags(fs, recoveryUsage, args, n); err != nil {
		return err
	}
	var st api.RecoveryStatus
	if err := a.do("GET", "/v1/recovery", nil, &st); err != nil {
		return err
	}
	switch cmd {
	case "status":
		return printRecovery(out, st, true)
	case "off":
		if !st.On {
			return errors.New("no recovery server is set")
		}
		reason, err := in.line("Why? It is mailed and recorded: ")
		if err != nil {
			return err
		}
		req := map[string]any{"reason": reason}
		if req["approval"], err = approve(st.Approver, in, "Stop sending to "+st.Name+"? From then on a broken disk takes everything since\nthe last backup. Type yes: "); err != nil {
			return err
		}
		if err := a.do("POST", "/v1/recovery/off", req, nil); err != nil {
			return err
		}
		fmt.Fprintf(out, "Nothing is sent any more. What %s has stays there.\n", st.Name)
		return nil
	}
	if err := recovery.CheckAddress(fs.Arg(0)); err != nil {
		return err
	}
	if st.On {
		fmt.Fprintf(out, "careful: this key node sends to %s (%s) now, and will not any more.\n", st.Name, st.Address)
	}
	req := map[string]any{"address": fs.Arg(0)}
	if req["code"], err = in.secret("Code, from \"dvc-recovery pair\" there: "); err != nil {
		return err
	}
	if req["reason"], err = in.line("Why is this needed? It is mailed and recorded: "); err != nil {
		return err
	}
	if req["approval"], err = approve(st.Approver, in, "Send everything this key node has, encrypted, to "+fs.Arg(0)+"? Type yes: "); err != nil {
		return err
	}
	var set struct{ Name string }
	if err := a.do("POST", "/v1/recovery/set", req, &set); err != nil {
		return err
	}
	fmt.Fprintf(out, "Paired with %s. The first whole copy is on its way.\n", set.Name)
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		var st api.RecoveryStatus // a new one: what is not in the answer is not left from the last one
		if err := a.do("GET", "/v1/recovery", nil, &st); err != nil {
			return err
		}
		if st.Linked && !st.Copy.IsZero() {
			fmt.Fprintln(out, "It is there. From now on every change follows within a moment.")
			return nil
		}
		if st.Problem != "" {
			return errors.New(st.Problem)
		}
	}
	fmt.Fprintln(out, "It is not there yet. \"kmsd recovery status\" shows when it is.")
	return nil
}

// printRecovery is a part of "kmsd status", or all there is to see.
func printRecovery(out io.Writer, st api.RecoveryStatus, all bool) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	if !st.On {
		fmt.Fprintln(w, "recovery server\tnone: a broken disk takes everything since the last backup (\"kmsd recovery set\")")
		return w.Flush()
	}
	how := "it has everything, as of " + when(st.Sent)
	switch {
	case st.Problem != "":
		how = "NOTHING GETS THERE since " + when(st.Since) + ": " + st.Problem
		if st.Linked {
			how = "since " + when(st.Since) + ": " + st.Problem
		}
	case !st.Linked:
		how = "not connected"
		if st.Confirm != "" {
			how += ": " + st.Confirm
		}
	case st.Copy.IsZero():
		how = "the first whole copy is still on its way"
	}
	fmt.Fprintf(w, "recovery server\t%s (%s)\n\t%s\n", st.Name, st.Address, how)
	if st.Waiting > 0 {
		fmt.Fprintf(w, "\t%d change(s) are only here\n", st.Waiting)
	}
	if st.Confirm != "" && (st.Problem != "" || st.Linked) {
		fmt.Fprintln(w, "\tno key can be made or rotated until it has everything again")
	}
	if all {
		fmt.Fprintf(w, "paired\t%s\n", when(st.Set))
		if !st.Copy.IsZero() {
			fmt.Fprintf(w, "last whole copy\t%s, %.1f MiB\n", when(st.Copy), float64(st.Size)/(1<<20))
		}
		if st.Stream != "" {
			fmt.Fprintf(w, "stream\t%s since %s\n", st.Stream[:min(8, len(st.Stream))], when(st.Began))
		}
		if st.Free > 0 {
			fmt.Fprintf(w, "room left there\t%.1f GiB\n", float64(st.Free)/(1<<30))
		}
	}
	return w.Flush()
}

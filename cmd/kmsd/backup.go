package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/backup"
	"github.com/noainred/thedvc_kms/internal/become"
	"github.com/noainred/thedvc_kms/internal/kms"
)

func when(t time.Time) string { return t.Local().Format("2006-01-02 15:04:05 MST") }

// printBackups adds to the status what is known of the backups.
func printBackups(a *admin) error {
	var b api.BackupStatus
	if err := a.do("GET", "/v1/sys/backup", nil, &b); err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	defer w.Flush()
	if !b.On {
		fmt.Fprintln(w, "backups\toff: a broken disk would take the keys and everything encrypted with them")
		return nil
	}
	fmt.Fprintf(w, "backups go to\t%s\n", b.Dir)
	if b.SameDisk {
		fmt.Fprintln(w, "\tthat is the disk the store is on; one broken disk takes both")
	}
	last := "none yet"
	if !b.Last.At.IsZero() {
		last = fmt.Sprintf("%s, %s", when(b.Last.At), b.Last.File)
	}
	fmt.Fprintf(w, "last backup\t%s\n", last)
	if b.OldKey {
		fmt.Fprintln(w, "\tit opens with the key shares of before the root key was changed: keep them until there is a newer one")
	}
	if !b.Last.FailedAt.IsZero() {
		fmt.Fprintf(w, "last try failed\t%s: %s\n", when(b.Last.FailedAt), b.Last.Reason)
	}
	return nil
}

func cmdBackup(a *admin, _ []string) error {
	var before, b api.BackupStatus
	if err := a.do("GET", "/v1/sys/backup", nil, &before); err != nil {
		return err
	}
	if err := a.do("POST", "/v1/sys/backup", nil, nil); err != nil {
		return err
	}
	for {
		time.Sleep(200 * time.Millisecond)
		if err := a.do("GET", "/v1/sys/backup", nil, &b); err != nil {
			return err
		}
		if !b.Running {
			break
		}
	}
	if b.Last.FailedAt.After(before.Last.FailedAt) {
		return errors.New(b.Last.Reason)
	}
	fmt.Printf("The backup is made and was read back: %s (%d bytes)\n", filepath.Join(b.Dir, b.Last.File), b.Last.Size)
	if b.SameDisk {
		fmt.Println("It is on the same disk as the store. Copy it elsewhere: one broken disk takes both.")
	}
	return nil
}

const restoreUsage = `Puts a key node back from a backup made by "kmsd backup" or the daily backups, or
from a file "dvc-recovery export" wrote on the recovery server.
It runs without the key node, on the server that is to be the key node, and
takes as many key shares as unsealing does.

  kmsd restore [-config FILE] BACKUP          put it back
  kmsd restore [-config FILE] -check BACKUP   do everything but that: a drill

A key node with keys in it is never replaced.
`

func cmdRestore(args []string) error { return restore(args, newLines(os.Stdin), os.Stdout) }

func restore(args []string, in *lines, w io.Writer) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	config := fs.String("config", defaultConfigPath, "configuration file")
	check := fs.Bool("check", false, "try the backup and change nothing")
	fs.Usage = func() { fmt.Fprint(os.Stderr, restoreUsage, "\n"); fs.PrintDefaults() }
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return errors.New("usage: kmsd restore [-check] BACKUP")
	}
	cfg, err := loadConfig(*config)
	if err != nil {
		return err
	}
	// The root key is in this process for a moment, as in a key node.
	h := harden()
	if !h.MemoryLocked || !h.CoreDumpsOff {
		fmt.Fprintln(os.Stderr, "careful: this process could not lock its memory or turn off core dumps; use a machine nobody else is on")
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		return err
	}
	defer f.Close()
	// The files are made by the account they belong to. As root, a restore
	// would write into directories another account can change under it.
	if err := become.Owner(cfg.DataDir, h.MemoryLocked); err != nil {
		return err
	}
	res, err := backup.Restore{From: f, Name: filepath.Base(fs.Arg(0)), DataDir: cfg.DataDir, AuditDir: cfg.AuditDir, Region: cfg.Region, Check: *check,
		Shares: func(h backup.Header) ([][]byte, error) {
			fmt.Fprintf(w, "This backup opens with %d key shares of the set %s.\n", h.Threshold, h.Set)
			var shares [][]byte
			for i := 1; i <= h.Threshold; i++ {
				s, err := in.secret(fmt.Sprintf("Key share %d of %d: ", i, h.Threshold))
				if err != nil {
					return nil, err
				}
				raw, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
				if err != nil || len(raw) == 0 {
					return nil, errors.New("that is not a key share; nothing was done")
				}
				shares = append(shares, raw)
			}
			return shares, nil
		}}.Do()
	if err != nil {
		return err
	}
	report(w, res, *check)
	return nil
}

func report(out io.Writer, r backup.Restored, check bool) {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "\nmade\t%s by version %s\n", when(r.Created), r.Version)
	fmt.Fprintf(w, "region\t%s\n", r.Region)
	if s := r.Stream; s != nil {
		fmt.Fprintf(w, "goes on until\t%s: %d changes and %d entries of the audit log after it\n", when(s.Until), s.Changes, s.Entries)
	}
	fmt.Fprintf(w, "holds\t%d keys, %d accounts, audit log up to entry %d\n", r.Keys, r.Accounts, r.AuditSeq)
	w.Flush()
	if check {
		fmt.Fprint(out, "\nThe backup is good: it opened, its keys unsealed and its audit log is signed by them.\nNothing was changed.\n")
		return
	}
	fmt.Fprintf(out, "\nThe key node is back as it was then. It is sealed: start it and enter the key shares\nwith \"kmsd unseal\". The ones that count are those of the set %s, which\nyou have just used.\n", r.Set)
	if r.Config != "" {
		fmt.Fprintf(out, "Its configuration of then is in %s, to compare with yours.\n", r.Config)
	}
	if r.Nodes != 0 {
		fmt.Fprintf(out, "%d node(s) had a certificate then. The key node takes none of before: enroll\nthem again with \"kmsd node enroll\".\n", r.Nodes)
	}
	if r.Linked {
		fmt.Fprint(out, "It goes on sending to its recovery server once it is unsealed, in a stream of its\nown. If the key node of before still runs somewhere, stop it first: only one of\nthem may send.\n")
	}
	if r.Aside != "" {
		fmt.Fprintf(out, "The audit log that was here belongs to another key node. It was moved to %s.\n", r.Aside)
	}
	lost := changes(r.Later)
	if slices.ContainsFunc(lost, func(e audit.Entry) bool { return e.Action == kms.HandoverRekey }) {
		fmt.Fprint(out, `
CAREFUL: the root key was changed after this backup was made, and that is
undone. The key shares of before the change count again, also in the hands of
those they were taken from, and the ones given out then are void. Change the
root key once more with "kmsd rekey".
`)
	}
	switch {
	case !r.LogKept && r.Stream != nil:
		fmt.Fprintf(out, `
What was changed after %s is lost: it never came to
the recovery server, or came after the time that was asked for.
`, when(r.Stream.Until))
	case !r.LogKept:
		fmt.Fprintf(out, `
What was changed after the backup is lost, and there is no audit log here
that tells what it was. Look at a copy of the log if you have one. An account
that was locked, or a password that was changed because somebody knew it, is
as it was before.
`)
	case len(lost) == 0:
		fmt.Fprintln(out, "\nThe audit log that was here goes on from the backup and shows no change after it. It was kept.")
	default:
		fmt.Fprintf(out, "\nThe audit log that was here goes on from the backup and was kept. These %d\nchanges came after the backup and are NOT in what was restored. Make them again\nwhere they still matter, locked accounts first:\n\n", len(lost))
		w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		for _, e := range lost {
			t, _ := time.Parse(time.RFC3339Nano, e.Time)
			fmt.Fprintf(w, "  %d\t%s\t%s\t%s\tby %s\n", e.Seq, when(t), e.Action, e.Target, e.Actor)
		}
		w.Flush()
	}
}

// noChange are the records of what leaves nothing behind in the store that
// anybody would have to do again.
var noChange = []string{"account.login", "account.logout", "account.session.", "account.signup.resend", "account.activation.start", "account.otp.start",
	"api.", "audit.", "firewall.", "key.decrypt", "key.encrypt", "key.rewrap", "key.sign", "mail.", "node.mail",
	"recovery.back", "recovery.behind", "recovery.copy", "recovery.link.approve", "recovery.lost", "recovery.mail", "recovery.stream.", "sys.", "vault.get", "vault.rewrap"}

func changes(all []audit.Entry) []audit.Entry {
	var out []audit.Entry
next:
	for _, e := range all {
		if e.Outcome != audit.OutcomeOK {
			continue
		}
		for _, p := range noChange {
			if strings.HasPrefix(e.Action, p) && e.Action != kms.HandoverRekey {
				continue next
			}
		}
		out = append(out, e)
	}
	return out
}

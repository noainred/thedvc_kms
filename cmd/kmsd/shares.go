package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/kms"
)

// screen is where key shares are shown. On a terminal each is shown on a
// page of its own that is taken away afterwards, so that it is not in what
// can be scrolled back to.
type screen struct {
	io.Writer
	terminal bool
}

const (
	pageOpen  = "\x1b[?1049h\x1b[2J\x1b[H"
	pageClose = "\x1b[2J\x1b[H\x1b[?1049l"
)

// people returns the terminal the holders of the shares sit at. Shares are
// not written into a pipe or a file.
func people(a *admin) (*lines, screen, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return nil, screen{}, errors.New("the key shares are shown to the people who keep them, one after another; this needs a terminal")
	}
	if err := protect(); err != nil {
		return nil, screen{}, err
	}
	// Whoever breaks it off with Ctrl-C, or the terminal's window, leaves no
	// share on the screen, no terminal that hides what is typed, and none of
	// the new shares in the key node.
	state, err := term.GetState(int(os.Stdin.Fd()))
	if err != nil {
		return nil, screen{}, err
	}
	staysInFront()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	go func() {
		<-stop
		signal.Ignore(os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
		fmt.Fprint(os.Stdout, pageClose)
		term.Restore(int(os.Stdin.Fd()), state)
		a.drop()
		fmt.Fprintln(os.Stderr, "\nkmsd: broken off. New key shares that were not all entered again are void.")
		os.Exit(1)
	}()
	return newLines(os.Stdin), screen{os.Stdout, true}, nil
}

// cmdInit creates the root key. Every share goes to its own holder.
func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	socket, config := adminFlags(fs)
	shares := fs.Int("shares", 5, "number of key shares to make")
	threshold := fs.Int("threshold", 3, "number of shares needed to unseal")
	all := fs.Bool("print-all", false, "print all shares at once, for a test: whoever sees them can open the key node alone")
	if err := fs.Parse(args); err != nil {
		return err
	}
	a, err := newAdmin(*socket, *config)
	if err != nil {
		return err
	}
	if *all {
		return initPrintAll(a, os.Stdout, *shares, *threshold)
	}
	in, out, err := people(a)
	if err != nil {
		return err
	}
	return initHandOver(a, in, out, *shares, *threshold)
}

func initHandOver(a *admin, in *lines, out screen, shares, threshold int) error {
	var h kms.Handover
	if err := a.do("POST", "/v1/sys/init/begin", map[string]int{"shares": shares, "threshold": threshold}, &h); err != nil {
		return err
	}
	fmt.Fprintf(out, `This makes the root key and %d key shares. Any %d of them open the key node.

  - Each share goes to a different person, who should be here now. Each sees
    their own share and nobody else's, and enters it again.
  - The shares are not stored anywhere. If fewer than %d can be found later,
    the keys and everything encrypted with them are lost for good.
  - Nothing is kept until the last share has been entered.
`, h.Shares, h.Threshold, h.Threshold)
	if h.Shares == h.Threshold {
		fmt.Fprint(out, noSpare)
	}
	if err := a.handOver(in, out, h, nil); err != nil {
		return err
	}
	if err := a.finish(out, "/v1/sys/init/finish", h.ID, time.Time{}); err != nil {
		return err
	}
	fmt.Fprintf(out, "\nThe key node is initialized. It is still sealed: %d of the holders enter their shares with \"kmsd unseal\".\n", h.Threshold)
	return nil
}

const noSpare = "\nCAREFUL: every share is needed. If one is lost, everything is.\n"

// handOver shows every new share to its holder and has it entered again.
// If it is broken off, nothing has changed.
func (a *admin) handOver(in *lines, out screen, h kms.Handover, holders []string) (err error) {
	a.lead(h.ID)
	defer func() {
		if err != nil {
			a.drop()
			err = fmt.Errorf("%w\nThe new key shares are void and nothing was changed", err)
		}
	}()
	for i := 1; i <= h.Shares; i++ {
		who := "its holder"
		if len(holders) >= i {
			who = holders[i-1]
		}
		if len(holders) >= i && holders[i-1] == account.HolderSafe {
			who = "the envelope in the safe. Whoever writes it down keeps no other share"
		}
		fmt.Fprintf(out, "\nShare %d of %d is for %s.\n", i, h.Shares, who)
		if err := in.enter(out, "Nobody else should see the screen now. Press Enter when they are ready: "); err != nil {
			return err
		}
		for {
			if err := a.showShare(in, out, h, i); err != nil {
				return err
			}
			s, err := in.secret(fmt.Sprintf("Enter share %d again, the way you kept it (it is not shown): ", i))
			if err != nil {
				return err
			}
			err = a.do("POST", "/v1/sys/share/confirm", map[string]any{"id": h.ID, "number": i, "share": s}, nil)
			if err == nil {
				fmt.Fprintf(out, "Share %d is right.\n", i)
				break
			}
			if errors.Is(err, errGone) {
				return err
			}
			fmt.Fprintf(out, "%v.\n", err)
			if err := in.enter(out, "Press Enter to see it again: "); err != nil {
				return err
			}
		}
	}
	return nil
}

// lead notes the handover this command leads, so that it can be ended
// wherever the command ends.
func (a *admin) lead(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.leads = id
}

// drop breaks off the handover this command leads.
func (a *admin) drop() {
	a.mu.Lock()
	id := a.leads
	a.mu.Unlock()
	if id != "" {
		a.do("POST", "/v1/sys/share/drop", map[string]string{"id": id}, nil)
	}
}

// The key node starts again by itself after a disk has failed it; that is
// how long its answer is waited for.
var (
	askFor   = time.Minute
	askEvery = time.Second
)

const notKnown = `%w

CAREFUL: it is NOT KNOWN whether the root key was changed. Keep the key shares
of before AND the new ones. When the key node runs again, "kmsd status" says
since when its root key is in use. It was in use since %s
before this. If that is what it still says, the shares of before count and the
new ones are void. If it says another time, it is the other way round`

// finish does the last step of a handover. If the answer to it is lost, it
// finds out what became of it: people are about to throw away the one or
// the other set of shares. was is since when the root key before was in
// use, and zero if there was none.
func (a *admin) finish(out io.Writer, path, id string, was time.Time) error {
	err := a.do("POST", path, map[string]string{"id": id}, nil)
	var said *refusal
	if err == nil || errors.As(err, &said) && said.status < 500 {
		return err // it is done, or it is not
	}
	fmt.Fprintf(out, "\nThe key node did not say that it is done: %v\nAsking it what counts now ...\n", err)
	for end := time.Now().Add(askFor); time.Now().Before(end); time.Sleep(askEvery) {
		// Once this handover is over, one way or the other, it can no longer
		// change the answer to the question after it.
		derr := a.do("POST", "/v1/sys/share/drop", map[string]string{"id": id}, nil)
		if derr != nil && (!errors.As(derr, &said) || said.status >= 500) {
			continue
		}
		var st status
		if a.do("GET", "/v1/sys/status", nil, &st) != nil {
			continue
		}
		if !st.Initialized {
			return fmt.Errorf("%w\nThe key node was not initialized. The key shares that were handed out are void", err)
		}
		var k kms.RootKey
		if a.do("GET", "/v1/sys/root-key", nil, &k) != nil {
			continue
		}
		if k.Since.Equal(was) {
			return fmt.Errorf("%w\nThe root key was not changed: the key shares of before count, and the new ones are void", err)
		}
		fmt.Fprintln(out, "It is done: the new key shares count.")
		return nil
	}
	before := "never"
	if !was.IsZero() {
		before = when(was)
	}
	return fmt.Errorf(notKnown, err, before)
}

func (a *admin) showShare(in *lines, out screen, h kms.Handover, number int) error {
	var got struct {
		Share string `json:"share"`
	}
	if err := a.do("POST", "/v1/sys/share/show", map[string]any{"id": h.ID, "number": number}, &got); err != nil {
		return err
	}
	if out.terminal {
		fmt.Fprint(out, pageOpen)
		defer fmt.Fprint(out, pageClose)
	}
	fmt.Fprintf(out, "Key share %d of %d\n\n  %s\n\nWrite it down, or keep it where only you can get at it.\n", number, h.Shares, grouped(got.Share))
	return in.enter(out, "Press Enter when you have it. It is taken off the screen then: ")
}

// grouped puts a share in groups of four, eight to a line, to be copied by
// hand. It can be entered with the gaps or without.
func grouped(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i += 4 {
		switch {
		case i == 0:
		case i%32 == 0:
			b.WriteString("\n  ")
		default:
			b.WriteByte(' ')
		}
		b.WriteString(s[i:min(i+4, len(s))])
	}
	return b.String()
}

// initPrintAll is init without anybody there.
func initPrintAll(a *admin, out io.Writer, shares, threshold int) error {
	var got struct {
		Shares []string `json:"shares"`
	}
	if err := a.do("POST", "/v1/sys/init", map[string]int{"shares": shares, "threshold": threshold}, &got); err != nil {
		var st status
		if a.do("GET", "/v1/sys/status", nil, &st) == nil && st.Initialized {
			return fmt.Errorf("%w\nThe key node is initialized. If it was not before, nobody has its key shares: stop it, remove kms.db and start over", err)
		}
		return err
	}
	fmt.Fprintf(out, "The key node is initialized. These are its %d key shares.\n\n", len(got.Shares))
	for i, s := range got.Shares {
		fmt.Fprintf(out, "  share %d: %s\n", i+1, s)
	}
	fmt.Fprintf(out, `
Whoever has seen this can open the key node alone. For one that is to hold
real keys, run "kmsd init" without -print-all.

The key node is still sealed. Enter %d shares with "kmsd unseal".
`, threshold)
	return nil
}

const rekeyUsage = `Changes the root key and gives out new key shares: when somebody who keeps
one leaves, or a share is lost. The purpose keys and what they encrypt stay
as they are.

  kmsd rekey [-threshold 3] HOLDER HOLDER HOLDER ...

A HOLDER is the mail address of an account, one for each new share. One of
them can be "safe", for a share that goes into an envelope in a safe. It
takes as many current shares as unsealing does, and two approvers with their
OTP apps. The new holders have to be here as well.
`

// cmdRekey changes the root key.
func cmdRekey(args []string) error {
	fs := flag.NewFlagSet("rekey", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, rekeyUsage) }
	socket, config := adminFlags(fs)
	threshold := fs.Int("threshold", 3, "number of new shares needed to unseal")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errors.New("name the holders of the new shares")
	}
	a, err := newAdmin(*socket, *config)
	if err != nil {
		return err
	}
	in, out, err := people(a)
	if err != nil {
		return err
	}
	return rekey(a, in, out, fs.Args(), *threshold)
}

func rekey(a *admin, in *lines, out screen, holders []string, threshold int) error {
	reason, err := in.line("Why is the root key changed? It is mailed and recorded: ")
	if err != nil {
		return err
	}
	var before kms.RootKey
	if err := a.do("GET", "/v1/sys/root-key", nil, &before); err != nil {
		return err
	}
	req := map[string]any{"holders": holders, "threshold": threshold, "reason": reason}
	var plan api.RekeyPlan
	if err := a.do("POST", "/v1/sys/rekey/plan", req, &plan); err != nil {
		return err
	}
	fmt.Fprintf(out, "\nThe new root key opens with any %d of %d new key shares, kept by:\n", threshold, len(plan.Holders))
	for i, h := range plan.Holders {
		fmt.Fprintf(out, "  %d. %s\n", i+1, h)
	}
	if len(plan.Before) > 0 {
		fmt.Fprintf(out, "The current ones are kept by: %s\n", strings.Join(plan.Before, ", "))
	}
	if plan.NoSpare {
		fmt.Fprint(out, noSpare)
	}
	fmt.Fprintf(out, "\nWhoever enters a share or an OTP agrees to exactly this. First %d of the current shares.\n", plan.Need)
	var shares []string
	for i := 1; i <= plan.Need; i++ {
		s, err := in.secret(fmt.Sprintf("Current key share, %d of %d: ", i, plan.Need))
		if err != nil {
			return err
		}
		if s == "" {
			return errors.New("no share was entered; nothing was done")
		}
		shares = append(shares, s)
	}
	fmt.Fprintf(out, "Now %d approvers.\n", plan.Approvals)
	var approvals []map[string]string
	for i := 1; i <= plan.Approvals; i++ {
		who, err := in.line(fmt.Sprintf("Mail address of approver %d: ", i))
		if err != nil {
			return err
		}
		otp, err := in.secret("OTP of " + who + ": ")
		if err != nil {
			return err
		}
		if who == "" || otp == "" {
			return errors.New("no approver was entered; nothing was done")
		}
		approvals = append(approvals, map[string]string{"email": who, "otp": otp})
	}
	req["shares"], req["approvals"] = shares, approvals
	var h kms.Handover
	if err := a.do("POST", "/v1/sys/rekey/begin", req, &h); err != nil {
		return err
	}
	// Nothing here needs the current shares any more. The hour that may
	// follow is no reason to keep them.
	clear(shares)
	clear(approvals)
	delete(req, "shares")
	delete(req, "approvals")
	fmt.Fprintf(out, "\nApproved. The new shares are handed out now, until %s at the latest.\nUp to the end the current ones stay as they are.\n", h.Until.Local().Format("15:04"))
	if err := a.handOver(in, out, h, holders); err != nil {
		return err
	}
	if err := a.finish(out, "/v1/sys/rekey/finish", h.ID, before.Since); err != nil {
		return err
	}
	fmt.Fprint(out, `
The root key is changed. The key node stays open.

  - The shares of before do not open it any more. Keep them until there is a
    backup that opens with the new ones, then destroy them. If backups are
    set up, one is made within a minute; "kmsd status" shows it.
  - The shares of before do open the backups made before now, and any other
    copy of the key node's disk. Remove those when you no longer need them.
    If as many old shares as it takes may be in the wrong hands, rotate the
    keys as well.
`)
	return nil
}

func cmdRekeyStop(a *admin, _ []string) error { return rekeyStop(a, newLines(os.Stdin), os.Stdout) }

// rekeyStop breaks off a change of the root key that somebody else leads.
func rekeyStop(a *admin, in *lines, out io.Writer) error {
	reason, err := in.line("Why is the change of the root key broken off? It is mailed and recorded: ")
	if err != nil {
		return err
	}
	var got struct {
		Stopped bool `json:"stopped"`
	}
	if err := a.do("POST", "/v1/sys/rekey/stop", map[string]string{"reason": reason}, &got); err != nil {
		return err
	}
	if !got.Stopped {
		return errors.New("the root key is not being changed; there was nothing to break off")
	}
	fmt.Fprintln(out, "The change of the root key is broken off. The key shares of before count, and the new ones are void.")
	return nil
}

// printRootKey says who keeps the key shares.
func printRootKey(a *admin) error {
	var k kms.RootKey
	if err := a.do("GET", "/v1/sys/root-key", nil, &k); err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	last := k.Past[len(k.Past)-1]
	fmt.Fprintf(w, "root key since\t%s", k.Since.Local().Format(time.DateTime))
	if last.Reason != "" {
		fmt.Fprintf(w, " (%s; approved by %s)", last.Reason, strings.Join(last.By, ", "))
	}
	fmt.Fprintln(w)
	if len(k.Holders) == 0 {
		fmt.Fprint(w, "shares kept by\tnot recorded; \"kmsd rekey\" records it\n")
	}
	for i, h := range k.Holders {
		fmt.Fprintf(w, "share %d\t%s\n", i+1, h)
	}
	return w.Flush()
}

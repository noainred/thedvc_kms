package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/nodes"
)

// nodeTeller passes on what happens to the nodes, one thing after another and
// apart from the request it happened in: a node does not wait for mails to
// be written. stop returns once all that was handed in is passed on.
func nodeTeller(dir *account.Directory) (tell func(kms.Actor, nodes.Notice), stop func()) {
	return teller(func(a kms.Actor, n nodes.Notice) {
		if dir == nil {
			log.Printf("nodes: %s %s", n.What, n.Node)
			return
		}
		err := dir.NodeEvent(a, account.NodeNotice{What: n.What, Node: n.Node, Reason: n.Reason, By: n.By, At: n.At, Until: n.Until})
		if err != nil {
			log.Printf("nodes: mailing that %q happened to %q: %v", n.What, n.Node, err)
		}
	}, func(n nodes.Notice) {
		log.Printf("nodes: too much happens at once; nobody is mailed that %q happened to %q", n.What, n.Node)
	})
}

// teller hands what it is told to pass, one after another and on its own.
// What there is no room for goes to lost; it is in the audit log all the
// same.
func teller[T any](pass func(kms.Actor, T), lost func(T)) (tell func(kms.Actor, T), stop func()) {
	type notice struct {
		a kms.Actor
		n T
	}
	queue, end, done := make(chan notice, 256), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case n := <-queue:
				pass(n.a, n.n)
				continue
			case <-end:
			}
			for {
				select {
				case n := <-queue:
					pass(n.a, n.n)
				default:
					return
				}
			}
		}
	}()
	return func(a kms.Actor, n T) {
		select {
		case queue <- notice{a, n}:
		default:
			lost(n)
		}
	}, func() { close(end); <-done }
}

const caUsage = `The node CA is in the key node and certifies the other nodes. Its own
certificate comes from a root CA that is kept offline, and is good for as long
as that one says.

  kmsd ca request [-new]             print a request for a certificate; with
                                     -new for another key, to take the place of
                                     the one in use
  kmsd ca install [-new-root] FILE ROOT
                                     take over the signed certificate and the
                                     certificate of the root CA
  kmsd ca status                     show what is installed

"dvc-ca" makes a root CA and signs the request, on a machine that is offline.
A company's own CA can sign it as well.
`

const nodeUsage = `  kmsd node enroll NAME    make a code that enrolls one server as this node
  kmsd node list           list the nodes and their certificates
  kmsd node revoke NAME    shut a node out, at once

NAME is one of the callers in the configuration ("clients").
`

func subcommand(usage string, args []string, names ...string) (string, []string, error) {
	for _, n := range names {
		if len(args) > 0 && args[0] == n {
			return n, args[1:], nil
		}
	}
	fmt.Fprint(os.Stderr, usage, "\n")
	return "", nil, errors.New("unknown command")
}

// flags parses what follows a command: its flags, and n words.
func flags(fs *flag.FlagSet, usage string, args []string, n int) error {
	fs.SetOutput(io.Discard)
	err := fs.Parse(args)
	if err == nil && fs.NArg() != n {
		err = errors.New("wrong number of arguments")
	}
	if err != nil {
		fmt.Fprint(os.Stderr, usage, "\n")
	}
	return err
}

func cmdCA(a *admin, args []string) error { return ca(a, args, newLines(os.Stdin), os.Stdout) }

func ca(a *admin, args []string, in *lines, out io.Writer) error {
	cmd, args, err := subcommand(caUsage, args, "request", "install", "status")
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("ca "+cmd, flag.ContinueOnError)
	switch cmd {
	case "request":
		fresh := fs.Bool("new", false, "")
		if err := flags(fs, caUsage, args, 0); err != nil {
			return err
		}
		var r api.NodeCARequest
		if err := a.do("POST", "/v1/nodes/ca/request", map[string]bool{"new": *fresh}, &r); err != nil {
			return err
		}
		fmt.Fprint(out, r.Request)
		fmt.Fprintf(os.Stderr, "\nSHA-256 of the key in this request:\n  %s\n\nCompare it where the request is signed: a request that was swapped on the way\nshows another one.\n", groups(r.Print))
	case "install":
		newRoot := fs.Bool("new-root", false, "")
		if err := flags(fs, caUsage, args, 2); err != nil {
			return err
		}
		return installCA(a, fs.Arg(0), fs.Arg(1), *newRoot, in, out)
	case "status":
		if err := flags(fs, caUsage, args, 0); err != nil {
			return err
		}
		list, err := nodeList(a)
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		printCA(w, list)
		return w.Flush()
	}
	return nil
}

func installCA(a *admin, cert, root string, newRoot bool, in *lines, out io.Writer) error {
	req := map[string]any{"new_root": newRoot, "try": true}
	for name, path := range map[string]string{"cert": cert, "root": root} {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		req[name] = string(raw)
	}
	list, err := nodeList(a)
	if err != nil {
		return err
	}
	var next nodes.Authority
	if err := a.do("POST", "/v1/nodes/ca/install", req, &next); err != nil {
		return err
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "node CA\t%s, until %s\n", next.Subject, day(next.Until))
	fmt.Fprintf(w, "root CA\t%s, until %s\n", next.Root, day(next.RootUntil))
	fmt.Fprintf(w, "SHA-256 of the root CA\t%s\n", groups(next.RootPrint))
	w.Flush()
	other := list.CA != nil && list.CA.RootPrint != next.RootPrint
	if other {
		fmt.Fprint(out, "\nThis is another root CA. Every node is shut out until it is enrolled again.\n")
	}
	fmt.Fprint(out, "\nCompare the SHA-256 with the one the root CA was made with: whoever holds that\nroot CA can make a key node that the other nodes trust.\n")
	req["try"] = false
	if req["approval"], err = approve(list.Approver, in, "Is it the same? Type yes: "); err != nil {
		return err
	}
	if err := a.do("POST", "/v1/nodes/ca/install", req, &next); err != nil {
		return err
	}
	if other {
		fmt.Fprintln(out, "Installed. No certificate of before is good any more: enroll every node again (kmsd node enroll NAME).")
		return nil
	}
	fmt.Fprintln(out, "Installed. Nodes that are enrolled get certificates of it by themselves. Enrolment codes made before are void.")
	return nil
}

// approve asks an approver for their OTP, or, while there is none, whoever
// sits there for a yes.
func approve(need bool, in *lines, question string) (map[string]string, error) {
	yes, err := in.line(question)
	if err != nil {
		return nil, err
	}
	if yes != "yes" {
		return nil, errors.New("nothing was done")
	}
	if !need {
		return nil, nil
	}
	email, err := in.line("Approver's mail address: ")
	if err != nil {
		return nil, err
	}
	otp, err := in.secret("Their OTP: ")
	if err != nil {
		return nil, err
	}
	if email == "" || otp == "" {
		return nil, errors.New("this takes an approver; nothing was done")
	}
	return map[string]string{"email": email, "otp": otp}, nil
}

func cmdNode(a *admin, args []string) error { return node(a, args, newLines(os.Stdin), os.Stdout) }

func node(a *admin, args []string, in *lines, out io.Writer) error {
	cmd, args, err := subcommand(nodeUsage, args, "enroll", "list", "revoke")
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("node "+cmd, flag.ContinueOnError)
	n := 1
	if cmd == "list" {
		n = 0
	}
	if err := flags(fs, nodeUsage, args, n); err != nil {
		return err
	}
	name := strings.ToLower(fs.Arg(0))
	path := "/v1/nodes/" + url.PathEscape(name)
	switch cmd {
	case "enroll":
		list, err := nodeList(a)
		if err != nil {
			return err
		}
		if err := a.do("POST", path+"/code", map[string]bool{"try": true}, nil); err != nil {
			return err
		}
		for _, i := range list.Nodes {
			if i.Name == name && (i.State == nodes.StateGood || i.State == nodes.StateEnding) {
				fmt.Fprintf(out, "careful: %s is enrolled now. When the code is used, that server is shut out.\n", name)
			}
		}
		reason, err := in.line("Why is this needed? It is mailed and recorded: ")
		if err != nil {
			return err
		}
		req := map[string]any{"reason": reason}
		if req["approval"], err = approve(list.Approver, in, "Make a code that enrolls one server as "+name+"? Type yes: "); err != nil {
			return err
		}
		var code api.NodeCode
		if err := a.do("POST", path+"/code", req, &code); err != nil {
			return err
		}
		fmt.Fprintf(out, `
%s

On the server that is to be %s, run the enroll command of its program
(dvc-gate enroll, dvc-gate enroll -firewall or dvc-portal enroll) and type
this code. It works once, until %s. It is not shown again.
`, code.Code, name, code.Until.Local().Format("15:04"))
	case "list":
		list, err := nodeList(a)
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "NODE\tSTATE\tCERTIFICATE FROM\tUNTIL\tNOTE")
		for _, i := range list.Nodes {
			from, until, note := "-", "-", ""
			if !i.Until.IsZero() && i.State != nodes.StateRevoked {
				from, until = minute(i.From), minute(i.Until)
			}
			switch {
			case i.State == nodes.StateRevoked:
				note = fmt.Sprintf("%s: %s", minute(i.At), i.Reason)
			case !i.Listed:
				note = `not in "clients" any more`
			}
			if !i.Code.IsZero() {
				note = strings.TrimPrefix(note+"; a code is open until "+i.Code.Local().Format("15:04"), "; ")
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", i.Name, i.State, from, until, note)
		}
		return w.Flush()
	case "revoke":
		reason, err := in.line("Why? It is mailed and recorded: ")
		if err != nil {
			return err
		}
		if err := a.do("POST", path+"/revoke", map[string]string{"reason": reason}, nil); err != nil {
			return err
		}
		fmt.Fprintf(out, "%s is shut out. It takes a new code to enroll it again.\n", name)
	}
	return nil
}

func nodeList(a *admin) (api.NodeList, error) {
	var list api.NodeList
	if err := a.do("GET", "/v1/nodes", nil, &list); err != nil {
		return list, err
	}
	if !list.On {
		return list, errors.New("this key node goes by certificates of the company's own CA (tls.cert, tls.key and tls.client_ca in its configuration); with \"names\" in \"tls\" instead it issues them itself")
	}
	return list, nil
}

func printCA(w io.Writer, list api.NodeList) {
	if list.CA == nil {
		fmt.Fprintf(w, "node CA\tno certificate yet: no node can connect (\"kmsd ca request\")\n")
		return
	}
	note := ""
	switch left := time.Until(list.CA.Until); {
	case left <= 0:
		note = "; it has ENDED and no node can connect (\"kmsd ca request -new\")"
	case left < 30*24*time.Hour:
		note = "; replace it (\"kmsd ca request -new\")"
	}
	fmt.Fprintf(w, "node CA\t%s, until %s%s\n", list.CA.Subject, day(list.CA.Until), note)
	fmt.Fprintf(w, "root CA\t%s, until %s\n", list.CA.Root, day(list.CA.RootUntil))
	fmt.Fprintf(w, "SHA-256 of the root CA\t%s\n", groups(list.CA.RootPrint))
}

// printNodes is the part of "kmsd status" about the nodes.
func printNodes(a *admin) error {
	var list api.NodeList
	if err := a.do("GET", "/v1/nodes", nil, &list); err != nil {
		return err
	}
	if !list.On {
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	printCA(w, list)
	count := map[string]int{}
	for _, i := range list.Nodes {
		count[i.State]++
	}
	fmt.Fprintf(w, "nodes\t%d with a certificate that is good", count[nodes.StateGood]+count[nodes.StateEnding])
	for _, s := range []string{nodes.StateEnding, nodes.StateEnded, nodes.StateRevoked} {
		if count[s] > 0 {
			fmt.Fprintf(w, ", %d %s", count[s], s)
		}
	}
	fmt.Fprintln(w)
	return w.Flush()
}

func day(t time.Time) string { return t.Local().Format("2006-01-02") }

func minute(t time.Time) string { return t.Local().Format("2006-01-02 15:04") }

// groups sets a hash in groups of eight, to be read aloud.
func groups(s string) string {
	var b strings.Builder
	for i, c := range s {
		if i > 0 && i%8 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(c)
	}
	return b.String()
}

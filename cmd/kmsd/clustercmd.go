package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/cluster"
)

const clusterUsage = `Three key nodes that hold the same work as one: one of them does the work, and
when it is gone another one takes over within seconds. Each has a "cluster" part
in its configuration file and is unsealed by itself.

  kmsd cluster begin                make this key node the first one
  kmsd cluster invite [-standby]    print a code for one more, at the one that
                                    leads; -standby for one in another place,
                                    which has everything and does not vote
  kmsd cluster join [-discard] ADDRESS
                                    join, at the new one; ADDRESS is where the
                                    one that leads listens for the others.
                                    -discard gives up what this one holds
  kmsd cluster status               show them all
  kmsd cluster hand-over [NAME]     let another one lead, before this one is
                                    upgraded or taken out
  kmsd cluster remove NAME          take one out
  kmsd cluster promote              when all the others are gone for good: go on
                                    with this one alone. It takes key shares
`

func cmdCluster(a *admin, args []string) error {
	if len(args) > 0 && args[0] == "promote" {
		if err := protect(); err != nil {
			return err
		}
	}
	return clusterCmd(a, args, newLines(os.Stdin), os.Stdout)
}

func clusterCmd(a *admin, args []string, in *lines, out io.Writer) error {
	cmd, args, err := subcommand(clusterUsage, args, "begin", "invite", "join", "status", "hand-over", "remove", "promote")
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("cluster "+cmd, flag.ContinueOnError)
	n, standby, discard := 0, false, false
	switch cmd {
	case "invite":
		fs.BoolVar(&standby, "standby", false, "")
	case "join":
		fs.BoolVar(&discard, "discard", false, "")
		n = 1
	case "remove":
		n = 1
	case "hand-over":
		n = min(len(args), 1)
	}
	if err := flags(fs, clusterUsage, args, n); err != nil {
		return err
	}
	var st api.ClusterStatus
	if err := a.do("GET", "/v1/cluster", nil, &st); err != nil {
		return err
	}
	if cmd == "status" {
		return printCluster(out, st, true)
	}
	if !st.Configured {
		return errors.New("the configuration of this key node has no \"cluster\" part: its name among the others and the address they reach it at")
	}
	name := fs.Arg(0)
	req := map[string]any{"name": name}
	ask := func(question string) error {
		if req["reason"], err = in.line("Why is this needed? It is recorded: "); err != nil {
			return err
		}
		req["approval"], err = approve(st.Approver, in, question)
		return err
	}
	switch cmd {
	case "begin":
		if st.In {
			return errors.New("this key node is in a cluster already")
		}
		if err := ask("Make " + st.View.Name + " the first of several key nodes? The others get everything it has,\nencrypted. Type yes: "); err != nil {
			return err
		}
		if err := a.do("POST", "/v1/cluster/begin", req, nil); err != nil {
			return err
		}
		fmt.Fprintln(out, "It is. Now let two more join, each with a code from \"kmsd cluster invite\" here.")
	case "invite":
		what := "one more key node"
		if standby {
			what = "a standby in another place"
		}
		if err := ask("Let " + what + " have everything this one has, encrypted? Type yes: "); err != nil {
			return err
		}
		req["standby"] = standby
		var c api.ClusterCode
		if err := a.do("POST", "/v1/cluster/invite", req, &c); err != nil {
			return err
		}
		var own string
		for _, m := range st.View.Members {
			if m.Name == st.View.Name {
				own = m.Address
			}
		}
		fmt.Fprintf(out, "Type this at the new key node, once, until %s:\n\n  kmsd cluster join %s\n\nCode: %s\n\nWhoever has the code can bring in a machine of theirs. Do not mail it.\n", c.Until.Local().Format("15:04"), own, c.Code)
	case "join":
		if err := cluster.CheckAddress(name); err != nil {
			return err
		}
		if st.In && !discard {
			return errors.New("this key node is in a cluster already")
		}
		if discard {
			yes, err := in.line("Everything this key node holds, its keys included, is replaced by what the others\nhold. Type discard: ")
			if err != nil {
				return err
			}
			if yes != "discard" {
				return errors.New("nothing was done")
			}
			if req["reason"], err = in.line("Why is this needed? It is recorded: "); err != nil {
				return err
			}
			var s status
			if err := a.do("GET", "/v1/sys/status", nil, &s); err != nil {
				return err
			}
			if (!st.In || st.View.Alone()) && s.Initialized {
				if s.Sealed {
					return errors.New("this key node is sealed: what it holds is given up only with an approver's word, and for that it has to be open (\"kmsd unseal\"). If nobody can open it any more, stop it and erase its data directory")
				}
				if req["approval"], err = approve(st.Approver, in, "Give up the keys of this key node for good? Type yes: "); err != nil {
					return err
				}
			}
		}
		req["leader"], req["discard"] = name, discard
		if req["code"], err = in.secret("Code, from \"kmsd cluster invite\" there: "); err != nil {
			return err
		}
		if err := a.do("POST", "/v1/cluster/join", req, nil); err != nil {
			return err
		}
		fmt.Fprintf(out, "%s is one of them now and is given everything. Unseal it with the key shares\nof the cluster: it can take over only then.\n", st.View.Name)
	case "hand-over":
		var to struct{ Name string }
		if err := a.do("POST", "/v1/cluster/hand-over", req, &to); err != nil {
			return err
		}
		fmt.Fprintf(out, "%s leads now.\n", to.Name)
	case "promote":
		return promote(a, st, in, out)
	case "remove":
		if err := ask("Take " + name + " out? It gets nothing any more. Type yes: "); err != nil {
			return err
		}
		if err := a.do("POST", "/v1/cluster/remove", req, nil); err != nil {
			return err
		}
		fmt.Fprintf(out, "%s is out. What it holds is still on its disk, encrypted: erase that before the\nmachine leaves your hands.\n", name)
	}
	return nil
}

// promote goes on with this key node alone.
func promote(a *admin, st api.ClusterStatus, in *lines, out io.Writer) error {
	v := st.View
	switch {
	case !st.In:
		return errors.New("this key node is not in a cluster")
	case v.Leader != "":
		return fmt.Errorf("%s leads; there is no need", v.Leader)
	}
	var s status
	if err := a.do("GET", "/v1/sys/status", nil, &s); err != nil {
		return err
	}
	var others []string
	for _, m := range v.Members {
		if m.Name != v.Name {
			others = append(others, m.Name)
		}
	}
	gone := strings.Join(others, ", ")
	fmt.Fprintf(out, "%s goes on alone from here, with everything it was given. What the others did and\ncould not pass on is lost.\n\nNone of the others may start again as it is: %s.\nThere would be two that take themselves for the original. Take them off the\nnetwork, or erase their disks, before you go on.\n\n", v.Name, gone)
	reason, err := in.line("Why is this needed? It is recorded and mailed: ")
	if err != nil {
		return err
	}
	yes, err := in.line("Are all of them down, for good? Type promote: ")
	if err != nil {
		return err
	}
	if yes != "promote" {
		return errors.New("nothing was done")
	}
	fmt.Fprintf(out, "\nWhoever enters a share agrees to this. %d shares are needed, from %d people.\n", s.Threshold, s.Threshold)
	var shares []string
	for i := 1; i <= s.Threshold; i++ {
		text, err := in.secret(fmt.Sprintf("Key share %d of %d: ", i, s.Threshold))
		if err != nil {
			return err
		}
		if text == "" {
			return errors.New("no share was entered; nothing was done")
		}
		shares = append(shares, text)
	}
	if err := a.do("POST", "/v1/cluster/promote", map[string]any{"reason": reason, "shares": shares}, nil); err != nil {
		return err
	}
	// The same shares open it, once it leads.
	for try := 0; ; try++ {
		if err := a.do("GET", "/v1/cluster", nil, &st); err == nil && st.View.Leader == st.View.Name && st.View.Full {
			break
		}
		if try == 100 {
			return errors.New("it is promoted and does not lead yet; look at \"kmsd status\" and unseal it with \"kmsd unseal\"")
		}
		time.Sleep(200 * time.Millisecond)
	}
	for _, text := range shares {
		if err := a.do("POST", "/v1/sys/unseal", map[string]string{"share": text}, &s); err != nil {
			return fmt.Errorf("it is promoted; opening it: %w", err)
		}
	}
	if s.Sealed {
		return errors.New("it is promoted and still sealed; use \"kmsd unseal\"")
	}
	fmt.Fprintf(out, "\n%s is the original now and works. It is the only one: let two more join\n(\"kmsd cluster invite\"). One of the old ones comes back only with\n\"kmsd cluster join -discard\".\n", v.Name)
	return nil
}

// printCluster is a part of "kmsd status", or all there is to see.
func printCluster(out io.Writer, st api.ClusterStatus, all bool) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	v := st.View
	if !st.In {
		if all || st.Configured {
			fmt.Fprintln(w, "cluster\tnone: when this server is gone, so is the key node (\"kmsd cluster\")")
		}
		return w.Flush()
	}
	voters, well := 0, 0
	for _, m := range v.Members {
		if m.Voter {
			voters++
			if m.Trouble == "" && m.Status != nil && m.Status.Halted == "" {
				well++
			}
		}
	}
	switch {
	case v.Halted != "":
		fmt.Fprintf(w, "cluster\t%s STOPPED FOLLOWING THE OTHERS: %s\n", v.Name, v.Halted)
	case v.Removed:
		fmt.Fprintf(w, "cluster\t%s was taken out; it does nothing (\"kmsd cluster join -discard\")\n", v.Name)
	case v.Leader == "" && len(v.Refused) > 0:
		fmt.Fprintf(w, "cluster\t%s can be reached and does not let %s in: it was taken out while it was off (\"kmsd cluster join -discard\")\n", strings.Join(v.Refused, ", "), v.Name)
	case v.Leader == "" && len(v.Anew) > 0:
		fmt.Fprintf(w, "cluster\t%s was built anew and has another key now; %s knows nobody who could tell it who the others are (have it taken out there, then \"kmsd cluster join -discard\")\n", strings.Join(v.Anew, ", "), v.Name)
	case v.Leader == "":
		fmt.Fprintf(w, "cluster\tNO KEY NODE LEADS: more than half of the %d that vote have to be there (\"kmsd cluster promote\" if they are gone for good)\n", voters)
	case !v.Full:
		fmt.Fprintf(w, "cluster\t%s; %s leads and does not answer now\n", v.Name, v.Leader)
	default:
		how := fmt.Sprintf("%d of %d are well", well, voters)
		if voters == 1 {
			how = "only one votes so far; it takes three to go on when one is gone"
		} else if well <= voters/2+1 && well < voters {
			how += "; if one more is gone, everything stops"
		}
		fmt.Fprintf(w, "cluster\t%s; %s leads; %s\n", v.Name, v.Leader, how)
	}
	if !all {
		return w.Flush()
	}
	if v.Invited != nil {
		fmt.Fprintf(w, "\ta code for one more is good until %s\n", v.Invited.Local().Format("15:04"))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Fprintln(w, "\nNAME\tADDRESS\tROLE\tSEALED\tVERSION\tBEHIND\tSTATE")
	conf, last := "", uint64(0)
	for _, m := range v.Members {
		if m.Leader && m.Status != nil {
			conf, last = m.Status.Conf, m.Status.Applied
		}
	}
	for _, m := range v.Members {
		role := "follows"
		switch {
		case m.Leader:
			role = "leads"
		case m.Standby:
			role = "standby"
		case !m.Voter:
			role = "joining"
		}
		sealed, ver, lag, state := "?", "?", "?", "well"
		if s := m.Status; s != nil {
			if sealed = "no"; s.Sealed {
				sealed = "yes"
			}
			ver, lag = s.Version, "0"
			if last > s.Applied {
				lag = fmt.Sprint(last - s.Applied)
			}
			if conf != "" && s.Conf != conf {
				state = "its configuration is not that of the leader"
			}
		} else {
			state = "not known"
		}
		switch m.Trouble {
		case "":
		case cluster.EventHalted:
			state = "STOPPED: " + m.Reason
		case cluster.EventBehind:
			state = "does not keep up"
		default:
			state = "DOES NOT ANSWER"
			if m.At != nil {
				state += " since " + when(*m.At)
			}
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", m.Name, m.Address, role, sealed, ver, lag, state)
	}
	return w.Flush()
}

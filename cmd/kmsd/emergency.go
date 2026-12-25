package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/noainred/thedvc_kms/internal/account"
)

const emergencyUsage = `Mends one account when no approver can get into the management console any
more. It takes no approvals. It takes as many key shares as unsealing does,
entered here one after another by the people who hold them.

  kmsd emergency ip ADDRESS NEW-IP   let the account log in from another PC
  kmsd emergency unlock ADDRESS      open a locked account
  kmsd emergency reset ADDRESS       void its password, OTP and recovery codes
                                     and mail it a new activation code
  kmsd emergency approver ADDRESS    give it the approval right

ADDRESS is the account's mail address. Every approver, security
administrator and auditor is mailed what was done and why.
`

// emergencies are the words of the command and what they stand for.
var emergencies = map[string]struct{ kind, does string }{
	"ip":       {account.ChangeIP, "change the IP it logs in from"},
	"unlock":   {account.EmergencyUnlock, "unlock it"},
	"reset":    {account.ChangeMFAReset, "void its password, OTP and recovery codes, and mail it a new activation code"},
	"approver": {account.ChangeApprover, "give it the approval right"},
}

func cmdEmergency(a *admin, args []string) error {
	if err := protect(); err != nil {
		return err
	}
	return emergency(a, args, newLines(os.Stdin))
}

func emergency(a *admin, args []string, in *lines) error {
	bad := func() error {
		fmt.Fprint(os.Stderr, emergencyUsage, "\n")
		return errors.New("usage: kmsd emergency ip|unlock|reset|approver ADDRESS [NEW-IP]")
	}
	if len(args) < 2 {
		return bad()
	}
	e, ok := emergencies[args[0]]
	if !ok || (e.kind == account.ChangeIP) != (len(args) == 3) || len(args) > 3 {
		return bad()
	}
	req := map[string]any{"kind": e.kind, "email": args[1]}
	if e.kind == account.ChangeIP {
		req["ip"] = args[2]
	}
	reason, err := in.line("Why is this needed? It is mailed and recorded: ")
	if err != nil {
		return err
	}
	req["reason"] = reason
	var plan struct {
		Email    string   `json:"email"`
		Name     string   `json:"name"`
		State    string   `json:"state"`
		Roles    []string `json:"roles"`
		Approver bool     `json:"approver"`
		IP       string   `json:"ip"`
		Need     int      `json:"need"`
		Warnings []string `json:"warnings"`
	}
	if err := a.do("POST", "/v1/accounts/emergency/plan", req, &plan); err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "account\t%s (%s)\n", plan.Email, plan.Name)
	fmt.Fprintf(w, "state\t%s\n", plan.State)
	right := ""
	if plan.Approver {
		right = ", holds the approval right"
	}
	fmt.Fprintf(w, "roles\t%s%s\n", strings.Join(plan.Roles, ", "), right)
	fmt.Fprintf(w, "to do\t%s\n", e.does)
	if e.kind == account.ChangeIP {
		fmt.Fprintf(w, "IP\t%s -> %s\n", plan.IP, args[2])
	}
	for _, warn := range plan.Warnings {
		fmt.Fprintf(w, "careful\t%s\n", warnings[warn])
	}
	w.Flush()
	fmt.Printf("\nWhoever enters a share agrees to exactly this. %d shares are needed, from %d people.\n", plan.Need, plan.Need)
	var shares []string
	for i := 1; i <= plan.Need; i++ {
		s, err := in.secret(fmt.Sprintf("Key share %d of %d: ", i, plan.Need))
		if err != nil {
			return err
		}
		if s == "" {
			return errors.New("no share was entered; nothing was done")
		}
		shares = append(shares, s)
	}
	req["shares"] = shares
	if err := a.do("POST", "/v1/accounts/emergency", req, nil); err != nil {
		return err
	}
	fmt.Println("Done. The approvers, security administrators and auditors were mailed.")
	return nil
}

// warnings are what an approver would be shown about an address.
var warnings = map[string]string{
	account.WarnIPShared:  "another account uses that IP",
	account.WarnIPOutside: "that IP is outside the management networks",
	account.WarnNetsUnset: "no management networks are set, so the IP was not checked against any",
}

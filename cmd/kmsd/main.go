// Command kmsd is the key node of the DVC Gate KMS.
//
//	kmsd server        run the key node
//	kmsd status        show the seal state
//	kmsd init          create the root key and hand out the key shares
//	kmsd rekey         change the root key and hand out new key shares
//	kmsd rekey-stop    break off a change of the root key that is under way
//	kmsd unseal        enter one key share
//	kmsd unseal-reset  forget the shares entered so far
//	kmsd seal          drop all keys from memory
//	kmsd keys          list the purpose keys
//	kmsd rotate NAME   add a new version to a purpose key
//	kmsd disable NAME  stop every use of a purpose key at once
//	kmsd enable NAME   make a disabled purpose key usable again
//	kmsd audit-keys    print the audit log's public keys
//	kmsd audit-verify  check an audit log file, without the key node
//	kmsd ca ...        the certificate of the node CA
//	kmsd node ...      enroll, list and shut out the other nodes
//	kmsd recovery ...  the recovery server every change goes to at once
//	kmsd cluster ...   several key nodes that work as one
//	kmsd backup        make a backup now
//	kmsd restore FILE  put a key node back from a backup, without the key node
//	kmsd version       print the version of this program
//
// Every command but "server", "restore" and "audit-verify" talks to a running key node
// through its local admin socket, so it has to run on the key node itself,
// as a user who may open that socket.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"github.com/noainred/thedvc_kms/internal/api"
	"github.com/noainred/thedvc_kms/internal/audit"
	"github.com/noainred/thedvc_kms/internal/kms"
	"github.com/noainred/thedvc_kms/internal/typed"
)

// version is set when a release is built:
//
//	go build -ldflags "-X main.version=1.5.0" ./cmd/kmsd
//
// The installer accepts a new release only once the running key node
// reports the version the signed manifest names.
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "server":
		err = runServer(args)
	case "version":
		fmt.Println(version)
	case "status":
		err = withAdmin(args, cmdStatus)
	case "init":
		err = cmdInit(args)
	case "unseal":
		err = withAdmin(args, cmdUnseal)
	case "unseal-reset":
		err = withAdmin(args, func(a *admin, _ []string) error {
			var st status
			if err := a.do("POST", "/v1/sys/unseal/reset", nil, &st); err != nil {
				return err
			}
			printStatus(st)
			return nil
		})
	case "seal":
		err = withAdmin(args, func(a *admin, _ []string) error {
			var st status
			if err := a.do("POST", "/v1/sys/seal", nil, &st); err != nil {
				return err
			}
			printStatus(st)
			var c api.ClusterStatus
			if err := a.do("GET", "/v1/cluster", nil, &c); err == nil && c.In {
				fmt.Println("\nOnly this key node is sealed. The others of the cluster go on, and one of them\nleads. To stop everything, seal each of them.")
			}
			return nil
		})
	case "keys":
		err = withAdmin(args, cmdKeys)
	case "rotate":
		err = withAdmin(args, cmdRotate)
	case "disable", "enable":
		err = withAdmin(args, func(a *admin, rest []string) error { return cmdKeyState(a, cmd, rest) })
	case "audit-keys":
		err = withAdmin(args, func(a *admin, _ []string) error {
			var pubs api.PublicKeys
			if err := a.do("GET", "/v1/keys/"+kms.AuditKey+"/public", nil, &pubs); err != nil {
				return err
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(pubs)
		})
	case "audit-verify":
		err = cmdAuditVerify(args)
	case "mail-test":
		err = withAdmin(args, cmdMailTest)
	case "mail-password":
		err = withAdmin(args, cmdMailPassword)
	case "accounts-setup":
		err = withAdmin(args, cmdAccountsSetup)
	case "emergency":
		err = withAdmin(args, cmdEmergency)
	case "rekey":
		err = cmdRekey(args)
	case "rekey-stop":
		err = withAdmin(args, cmdRekeyStop)
	case "ca":
		err = withAdmin(args, cmdCA)
	case "node":
		err = withAdmin(args, cmdNode)
	case "recovery":
		err = withAdmin(args, cmdRecovery)
	case "cluster":
		err = withAdmin(args, cmdCluster)
	case "backup":
		err = withAdmin(args, cmdBackup)
	case "restore":
		err = cmdRestore(args)
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "kmsd:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: kmsd <command> [flags]

  server        run the key node                       (-config FILE)
  status        show the seal state
  init          create the root key and hand out the key shares, one by one
                                                       (-shares 5 -threshold 3)
  unseal        enter one key share
  unseal-reset  forget the shares entered so far
  seal          drop all keys from memory
  keys          list the purpose keys
  rotate NAME   add a new version to a purpose key
  disable NAME  stop every use of a purpose key at once
  enable NAME   make a disabled purpose key usable again
  audit-keys    print the audit log's public keys
  audit-verify  check an audit log file                 (-log FILE [-keys FILE])
  mail-test ADDRESS    send one test mail to a company address
  mail-password        enter the password of a mail server that wants a login
                       ("mail-password clear" removes it, "mail-password status" shows whether one is kept)
  accounts-setup FILE  register the first administrators, once
  emergency ...        mend an account with key shares, when no approver can get in
  rekey HOLDER...      change the root key and give out new key shares
  rekey-stop           break off a change of the root key that is under way
  ca ...        the certificate of the node CA           (request, install, status)
  node ...      the other nodes and their certificates  (enroll, list, revoke)
  recovery ...  the server every change goes to at once (set, off, status)
  cluster ...   several key nodes that work as one     (begin, invite, join,
                                                        status, hand-over, remove,
                                                        promote)
  backup        make a backup now
  restore FILE  put a key node back from a backup, or from what the recovery
                server gives out                       (-check only tries it)
  version       print the version of this program

Commands other than server, restore and audit-verify use the local admin socket:
  -socket PATH  the socket, or
  -config FILE  the configuration file that names it (default `+defaultConfigPath+`)
`)
}

// admin talks to the key node over its local admin socket.
type admin struct {
	http *http.Client

	mu    sync.Mutex
	leads string // the handover of key shares this command leads
}

func adminFlags(fs *flag.FlagSet) (socket, config *string) {
	socket = fs.String("socket", "", "local admin socket (default: from the configuration file)")
	config = fs.String("config", defaultConfigPath, "configuration file")
	return
}

func newAdmin(socket, config string) (*admin, error) {
	if socket == "" {
		cfg, err := loadConfig(config)
		if err != nil {
			return nil, fmt.Errorf("finding the admin socket: %w (or give -socket)", err)
		}
		socket = cfg.AdminSocket
	}
	return &admin{http: &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
		},
	}}, nil
}

func withAdmin(args []string, fn func(*admin, []string) error) error {
	fs := flag.NewFlagSet("kmsd", flag.ContinueOnError)
	socket, config := adminFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	a, err := newAdmin(*socket, *config)
	if err != nil {
		return err
	}
	return fn(a, fs.Args())
}

// errGone is in an error that trying again with other input cannot mend.
var errGone = errors.New("")

// refusal is an error the key node answered with.
type refusal struct {
	status int
	text   string
}

func (r *refusal) Error() string { return r.text }

func (r *refusal) Is(target error) bool {
	return target == errGone && (r.status == http.StatusConflict || r.status >= 500)
}

func (a *admin) do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, "http://kms"+path, body)
	if err != nil {
		return err
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return fmt.Errorf("the key node does not answer on its admin socket: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			return &refusal{resp.StatusCode, e.Error}
		}
		return fmt.Errorf("the key node answered %s", resp.Status)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

type status struct {
	kms.Status
	api.Hardening
	Version string `json:"version"`
}

func printStatus(st status) {
	yesNo := func(b bool) string {
		if b {
			return "yes"
		}
		return "no"
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "version\t%s\n", st.Version)
	fmt.Fprintf(w, "initialized\t%s\n", yesNo(st.Initialized))
	fmt.Fprintf(w, "sealed\t%s\n", yesNo(st.Sealed))
	if st.Initialized {
		fmt.Fprintf(w, "key shares\t%d, any %d unseal\n", st.Shares, st.Threshold)
		if st.Sealed {
			fmt.Fprintf(w, "shares entered\t%d of %d\n", st.Progress, st.Threshold)
		}
	}
	fmt.Fprintf(w, "region\t%s\n", st.Region)
	fmt.Fprintf(w, "memory locked\t%s\n", yesNo(st.MemoryLocked))
	fmt.Fprintf(w, "core dumps off\t%s\n", yesNo(st.CoreDumpsOff))
	w.Flush()
}

func cmdStatus(a *admin, _ []string) error {
	var st status
	if err := a.do("GET", "/v1/sys/status", nil, &st); err != nil {
		return err
	}
	printStatus(st)
	var several api.ClusterStatus
	if err := a.do("GET", "/v1/cluster", nil, &several); err != nil {
		return err
	}
	if err := printCluster(os.Stdout, several, false); err != nil {
		return err
	}
	if several.In && several.View.Leader != several.View.Name {
		return nil // the rest is for the one that leads to say
	}
	if st.Initialized {
		if err := printRootKey(a); err != nil {
			return err
		}
	}
	if err := printNodes(a); err != nil {
		return err
	}
	if err := printBackups(a); err != nil {
		return err
	}
	var away api.RecoveryStatus
	if err := a.do("GET", "/v1/recovery", nil, &away); err != nil {
		return err
	}
	return printRecovery(os.Stdout, away, false)
}

func cmdUnseal(a *admin, _ []string) error {
	if err := protect(); err != nil {
		return err
	}
	share, err := readSecretLine("Key share: ")
	if err != nil {
		return err
	}
	if share == "" {
		return errors.New("no share was entered")
	}
	var st status
	if err := a.do("POST", "/v1/sys/unseal", map[string]string{"share": share}, &st); err != nil {
		return err
	}
	if st.Sealed {
		fmt.Printf("Share accepted: %d of %d entered.\n", st.Progress, st.Threshold)
	} else {
		fmt.Println("The key node is unsealed.")
	}
	return nil
}

// readSecretLine reads one line from standard input, without showing it
// when standard input is a terminal.
func readSecretLine(prompt string) (string, error) { return newLines(os.Stdin).secret(prompt) }

// lines reads what is typed at a terminal, or what is piped in, line by
// line.
type lines struct {
	f  *os.File
	in *bufio.Reader
}

func newLines(f *os.File) *lines { return &lines{f, bufio.NewReader(f)} }

func (l *lines) line(prompt string) (string, error) {
	if term.IsTerminal(int(l.f.Fd())) {
		fmt.Fprint(os.Stderr, prompt)
	}
	s, err := l.in.ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	return strings.TrimSpace(s), nil
}

// enter waits for the Enter key. Whoever hangs up has not pressed it.
func (l *lines) enter(out io.Writer, prompt string) error {
	fmt.Fprint(out, prompt)
	_, err := l.in.ReadString('\n')
	if err == io.EOF {
		return errors.New("broken off")
	}
	return err
}

// secret is line for something that is not to be seen on the screen.
func (l *lines) secret(prompt string) (string, error) {
	fd := int(l.f.Fd())
	if !term.IsTerminal(fd) {
		return l.line(prompt)
	}
	b, err := typed.Hidden(fd, os.Stderr, prompt)
	return strings.TrimSpace(string(b)), err
}

func cmdKeys(a *admin, _ []string) error {
	var out struct {
		Keys []kms.KeyInfo `json:"keys"`
	}
	if err := a.do("GET", "/v1/keys", nil, &out); err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tTYPE\tSTATE\tLATEST\tVERSIONS\tROTATED")
	for _, k := range out.Keys {
		var states []string
		for _, v := range k.Versions {
			states = append(states, fmt.Sprintf("%d:%s", v.Version, v.State))
		}
		rotated := k.Versions[len(k.Versions)-1].Created.Local().Format("2006-01-02 15:04")
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s\n", k.Name, k.Type, k.State, k.Latest, strings.Join(states, " "), rotated)
	}
	return w.Flush()
}

func cmdRotate(a *admin, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: kmsd rotate NAME")
	}
	var k kms.KeyInfo
	if err := a.do("POST", "/v1/keys/"+args[0]+"/rotate", nil, &k); err != nil {
		return err
	}
	fmt.Printf("%s is now at version %d. Older versions still decrypt and verify.\n", k.Name, k.Latest)
	return nil
}

func cmdKeyState(a *admin, op string, args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: kmsd %s NAME", op)
	}
	var k kms.KeyInfo
	if err := a.do("POST", "/v1/keys/"+args[0]+"/"+op, nil, &k); err != nil {
		return err
	}
	if op == "disable" {
		fmt.Printf("%s is disabled. Nothing is encrypted, decrypted or signed with it until \"kmsd enable %s\".\n", k.Name, k.Name)
	} else {
		fmt.Printf("%s is active again.\n", k.Name)
	}
	return nil
}

func cmdAuditVerify(args []string) error {
	fs := flag.NewFlagSet("audit-verify", flag.ContinueOnError)
	logPath := fs.String("log", "", "audit log file to check")
	keysPath := fs.String("keys", "", "public keys, as printed by \"kmsd audit-keys\"; without them only the chain is checked")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *logPath == "" {
		return errors.New("usage: kmsd audit-verify -log FILE [-keys FILE]")
	}
	var keys map[int]ed25519.PublicKey
	if *keysPath != "" {
		raw, err := os.ReadFile(*keysPath)
		if err != nil {
			return err
		}
		var pubs api.PublicKeys
		if err := json.Unmarshal(raw, &pubs); err != nil {
			return fmt.Errorf("%s: %w", *keysPath, err)
		}
		keys = map[int]ed25519.PublicKey{}
		for v, p := range pubs.Versions {
			if len(p) != ed25519.PublicKeySize {
				return fmt.Errorf("%s: version %d is not an Ed25519 public key", *keysPath, v)
			}
			keys[v] = p
		}
	}
	f, err := os.Open(*logPath)
	if err != nil {
		return err
	}
	defer f.Close()
	rep, err := audit.Verify(f, keys)
	if err != nil {
		return fmt.Errorf("after %d good entries: %w", rep.Entries, err)
	}
	fmt.Printf("entries           %d\n", rep.Entries)
	fmt.Printf("chain             intact\n")
	if keys != nil {
		versions := make([]int, 0, len(keys))
		for v := range keys {
			versions = append(versions, v)
		}
		sort.Ints(versions)
		fmt.Printf("signatures        %d checked, all valid (key versions given: %v)\n", rep.Signed, versions)
	} else {
		fmt.Printf("signatures        %d present, NOT checked (no -keys given)\n", rep.Signed)
	}
	fmt.Printf("unsigned at end   %d\n", rep.UnsignedTail())
	fmt.Printf("last entry        %d\n", rep.LastSeq)
	fmt.Printf("last hash         %s\n", rep.LastHash)
	fmt.Print(`
What this does not show: entries cut off the end, and changes to entries
after the last signed one. Compare the last entry number and hash with a
copy kept outside this server.
`)
	return nil
}

// cmdMailTest sends one test mail. The first administrators are not
// registered before a test mail was taken by the mail server.
func cmdMailTest(a *admin, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: kmsd mail-test ADDRESS")
	}
	if err := a.do("POST", "/v1/mail/test", map[string]string{"to": args[0]}, nil); err != nil {
		return err
	}
	fmt.Printf("The mail server took a test mail for %s. Check that it arrives.\n", args[0])
	return nil
}

// firstAdmin is one line of the file accounts-setup reads.
type firstAdmin struct {
	Name     string   `json:"name"`
	Email    string   `json:"email"`
	Phone    string   `json:"phone"`
	IP       string   `json:"ip"`
	Roles    []string `json:"roles"`
	Approver bool     `json:"approver"`
}

// cmdAccountsSetup registers the first administrators from a file. Right
// after installation nobody can approve anybody, so this is done by hand,
// once; every account after these is applied for and approved.
func cmdAccountsSetup(a *admin, args []string) error {
	if len(args) != 1 {
		fmt.Fprint(os.Stderr, "FILE is a JSON list of the first administrators:\n"+
			`  [{"name": "...", "email": "...", "phone": "...", "ip": "10.20.1.11", "roles": ["security", "key-admin"], "approver": true}, ...]`+
			"\nroles: user, operator, security, key-admin, auditor. At least three approvers and one auditor.\n\n")
		return errors.New("usage: kmsd accounts-setup FILE")
	}
	raw, err := os.ReadFile(args[0])
	if err != nil {
		return err
	}
	var admins []firstAdmin
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&admins); err != nil {
		return fmt.Errorf("%s: %w", args[0], err)
	}
	if err := a.do("POST", "/v1/accounts/setup", map[string]any{"admins": admins}, nil); err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tMAIL\tROLES\tAPPROVER\tIP")
	for _, ad := range admins {
		approver := "-"
		if ad.Approver {
			approver = "yes"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", ad.Name, ad.Email, strings.Join(ad.Roles, ","), approver, ad.IP)
	}
	w.Flush()
	fmt.Printf("\nRegistered %d administrators. This cannot be done again.\n"+
		"Each of them was mailed an activation code. It works once, for 24 hours:\n"+
		"they set a password and register an OTP with it before they can log in.\n", len(admins))
	return nil
}

// cmdMailPassword enters, removes or reports the key node's password at
// the mail server. It is typed here, at the server, and kept encrypted in
// the key node; it is in no file and is never shown again.
func cmdMailPassword(a *admin, args []string) error {
	switch {
	case len(args) == 1 && args[0] == "clear":
		if err := a.do("DELETE", "/v1/mail/password", nil, nil); err != nil {
			return err
		}
		fmt.Println("The mail server password was removed.")
		return nil
	case len(args) == 1 && args[0] == "status":
		var st struct {
			Set bool       `json:"set"`
			At  *time.Time `json:"at"`
		}
		if err := a.do("GET", "/v1/mail/password", nil, &st); err != nil {
			return err
		}
		if st.Set && st.At != nil {
			fmt.Printf("A mail server password is kept, entered %s.\n", st.At.Local().Format("2006-01-02 15:04"))
		} else {
			fmt.Println("No mail server password is kept.")
		}
		return nil
	case len(args) != 0:
		return errors.New("usage: kmsd mail-password [clear|status]")
	}
	pw, err := readSecretLine("Mail server password: ")
	if err != nil {
		return err
	}
	if err := a.do("PUT", "/v1/mail/password", map[string]string{"password": pw}, nil); err != nil {
		return err
	}
	fmt.Println("The password is kept, encrypted. Send a test mail next: kmsd mail-test ADDRESS")
	return nil
}

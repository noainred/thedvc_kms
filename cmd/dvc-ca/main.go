// Command dvc-ca is a root CA for the nodes of the DVC Gate KMS, for a
// company that has no CA of its own. It runs on a machine that is not on
// any network, a few times in ten years, and signs one kind of
// certificate: that of the node CA inside the key node.
//
//	dvc-ca init -dir DIR                 make the root CA
//	dvc-ca sign -dir DIR -request FILE   sign the node CA's request
//	dvc-ca show FILE                     show what is in a certificate
//
// The key of the root CA is in a file that a password opens. The password
// is read from the terminal and from nowhere else.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"github.com/noainred/thedvc_kms/internal/keyfile"
	"github.com/noainred/thedvc_kms/internal/typed"
	"github.com/noainred/thedvc_kms/internal/web"
)

// Assumed values.
const (
	rootYears = 10
	nodeDays  = 365
	minDays   = 31      // the key node takes nothing that ends within 30 days
	maxDays   = 3 * 365 // then the key of the node CA is replaced, whatever comes

	keyFormat  = "dvc-root-ca-key/v1"
	keyName    = "root-ca-key.json"
	certName   = "root-ca.crt"
	logName    = "root-ca.log"
	secretSize = 48 // P-384
	publicSize = 97
	maxRead    = 64 << 10
)

// env is what the commands need from outside, so that tests can stand in
// for the terminal and the clock.
type env struct {
	out    io.Writer
	hidden func(prompt string) ([]byte, error)
	line   func(prompt string) (string, error)
	now    func() time.Time
}

func main() {
	e := env{out: os.Stdout, hidden: hidden, line: line, now: time.Now}
	if err := run(os.Args[1:], e); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "dvc-ca:", err)
		}
		os.Exit(1)
	}
}

func hidden(prompt string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("비밀번호는 터미널에서 직접 입력해야 합니다 (파이프나 파일로 넘길 수 없습니다)")
	}
	return typed.Hidden(fd, os.Stderr, prompt)
}

func line(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	var b []byte
	one := make([]byte, 1)
	for len(b) < 1024 {
		n, err := os.Stdin.Read(one)
		if n == 0 || one[0] == '\n' {
			if err != nil && err != io.EOF {
				return "", err
			}
			break
		}
		b = append(b, one[0])
	}
	return strings.TrimSpace(string(b)), nil
}

const usageText = `사용법: dvc-ca <명령> [옵션]

  init  루트 CA를 만듦. 키는 비밀번호로 암호화한 파일로 저장
          -dir DIR     둘 곳 (비어 있거나 없는 디렉터리)
          -name NAME   인증서에 적을 이름 (기본 "the DVC Gate KMS Root CA")
          -years N     유효 기간, 1~20년 (기본 10)
  sign  키 노드가 만든 노드 CA의 인증서 요청에 서명
          -dir DIR     루트 CA를 둔 곳
          -request FILE  키 노드에서 "kmsd ca request"로 만든 파일
          -out FILE    만들 인증서 (기본 node-ca.crt)
          -days N      유효 기간, 31~1095일 (기본 365)
  show FILE  인증서의 내용과 SHA-256을 표시

어떤 네트워크에도 연결하지 않은 컴퓨터에서 실행하세요. 루트 CA의 키를 가진 사람은
모든 노드가 믿는 가짜 키 노드를 만들 수 있습니다.
`

func run(args []string, e env) error {
	cmd := ""
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() { fmt.Fprint(e.out, usageText) }
	dir := new(string)
	parse := func(words int) error {
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() != words {
			return errors.New("인수의 수가 맞지 않습니다")
		}
		if words == 0 && *dir == "" {
			return errors.New("-dir 이 필요합니다")
		}
		return nil
	}
	switch cmd {
	case "init":
		dir = fs.String("dir", "", "")
		name := fs.String("name", "the DVC Gate KMS Root CA", "")
		years := fs.Int("years", rootYears, "")
		if err := parse(0); err != nil {
			return err
		}
		return create(e, *dir, *name, *years)
	case "sign":
		dir = fs.String("dir", "", "")
		request := fs.String("request", "", "")
		out := fs.String("out", "node-ca.crt", "")
		days := fs.Int("days", nodeDays, "")
		if err := parse(0); err != nil {
			return err
		}
		return sign(e, *dir, *request, *out, *days)
	case "show":
		if err := parse(1); err != nil {
			return err
		}
		c, err := readCert(fs.Arg(0))
		if err != nil {
			return err
		}
		return show(e.out, c)
	case "", "help", "-h", "--help":
		fmt.Fprint(e.out, usageText)
		return nil
	}
	return fmt.Errorf("모르는 명령입니다: %q", cmd)
}

// protect keeps the key and the password out of swap and core files.
func protect(e env) {
	if locked, noCore := web.Harden(); !locked || !noCore {
		fmt.Fprintln(e.out, "주의: 메모리를 잠그거나 코어 덤프를 끄지 못했습니다. 다른 사람이 쓰지 않는 컴퓨터에서만 쓰세요.")
	}
}

func create(e env, dir, name string, years int) error {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 || strings.ContainsFunc(name, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		return errors.New("이름은 1~64바이트여야 합니다")
	}
	if years < 1 || years > 20 {
		return errors.New("유효 기간은 1년에서 20년 사이여야 합니다")
	}
	protect(e)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if fi, err := os.Stat(dir); err != nil {
		return err
	} else if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s 를 다른 사람이 열 수 있습니다. 0700으로 바꿔 주세요", dir)
	}
	if left, err := os.ReadDir(dir); err != nil {
		return err
	} else if len(left) != 0 {
		return fmt.Errorf("%s 가 비어 있지 않습니다. 있는 것 위에 만들지 않습니다", dir)
	}
	pw, err := e.hidden(fmt.Sprintf("루트 CA 키의 비밀번호 (%d자 이상): ", keyfile.MinPassword))
	if err != nil {
		return err
	}
	defer clear(pw)
	if keyfile.CheckPassword(pw) != nil {
		return fmt.Errorf("비밀번호는 %d자 이상이어야 합니다", keyfile.MinPassword)
	}
	again, err := e.hidden("한 번 더: ")
	if err != nil {
		return err
	}
	defer clear(again)
	if !bytes.Equal(pw, again) {
		return errors.New("두 비밀번호가 다릅니다. 아무것도 만들지 않았습니다")
	}

	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return err
	}
	now := e.now().UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-5 * time.Minute), NotAfter: now.AddDate(years, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	pub, err := key.PublicKey.Bytes()
	if err != nil {
		return err
	}
	secret, err := key.Bytes()
	if err != nil {
		return err
	}
	defer clear(secret)
	file, err := keyfile.Seal(rand.Reader, keyFormat, print(cert.RawSubjectPublicKeyInfo), pub, secret, pw)
	if err != nil {
		return err
	}
	if err := writeNew(filepath.Join(dir, keyName), file, 0o600); err != nil {
		return err
	}
	if err := writeNew(filepath.Join(dir, certName), encode(cert), 0o644); err != nil {
		return err
	}
	if err := note(dir, now, "init", cert); err != nil {
		return err
	}
	fmt.Fprintf(e.out, "\n루트 CA를 만들었습니다.\n\n")
	show(e.out, cert)
	fmt.Fprintf(e.out, `
%s 의 파일
  %s  루트 CA의 키, 비밀번호로 암호화됨. 이 디렉터리를 다른 매체에도 복사해 금고에 두세요
  %s        인증서. 노드 CA의 인증서와 함께 키 노드로 가져갑니다
  %s        이 루트 CA로 한 일의 기록

위의 SHA-256을 종이에 적어 두세요. 키 노드에 넣을 때 같은 값인지 비교합니다.
비밀번호는 키 파일과 다른 곳에 보관하세요. 둘 중 하나를 잃으면 모든 노드를 다시 등록해야 합니다.
`, dir, keyName, certName, logName)
	return nil
}

func sign(e env, dir, request, out string, days int) error {
	if request == "" {
		return errors.New("-request 가 필요합니다")
	}
	if days < minDays || days > maxDays {
		return fmt.Errorf("유효 기간은 %d일에서 %d일 사이여야 합니다", minDays, maxDays)
	}
	protect(e)
	root, err := readCert(filepath.Join(dir, certName))
	if err != nil {
		return err
	}
	raw, err := readSmall(filepath.Join(dir, keyName))
	if err != nil {
		return err
	}
	kf, err := keyfile.Read(raw, keyFormat, publicSize, secretSize)
	if err != nil {
		return fmt.Errorf("%s: %w", keyName, err)
	}
	raw, err = readSmall(request)
	if err != nil {
		return err
	}
	b, rest := pem.Decode(raw)
	if b == nil || b.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
		return fmt.Errorf("%s 는 인증서 요청이 아닙니다", request)
	}
	req, err := x509.ParseCertificateRequest(b.Bytes)
	if err == nil {
		err = req.CheckSignature()
	}
	if err != nil {
		return fmt.Errorf("%s 를 읽을 수 없습니다: %w", request, err)
	}
	pub, ok := req.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return errors.New("키 노드의 요청이 아닙니다: 노드 CA의 키는 P-256입니다")
	}
	now := e.now().UTC().Truncate(time.Second)
	until := now.AddDate(0, 0, days)
	if until.After(root.NotAfter) {
		return fmt.Errorf("루트 CA가 %s에 끝나서 그보다 오래 가는 인증서는 만들 수 없습니다. -days 를 줄이거나 루트 CA를 새로 만드세요", day(root.NotAfter))
	}
	if _, err := os.Lstat(out); err == nil {
		return fmt.Errorf("%s 이(가) 이미 있습니다. 덮어쓰지 않습니다", out)
	}

	w := tabwriter.NewWriter(e.out, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "요청한 이름\t%s\n", req.Subject)
	fmt.Fprintf(w, "요청의 키, SHA-256\t%s\n", groups(print(req.RawSubjectPublicKeyInfo)))
	fmt.Fprintf(w, "만들 인증서\t노드 CA, %s까지\n", day(until))
	fmt.Fprintf(w, "이 컴퓨터의 시각\t%s\n", now.Local().Format("2006-01-02 15:04"))
	w.Flush()
	fmt.Fprint(e.out, "\n키 노드가 요청을 만들 때 보여 준 SHA-256과 비교하세요. 다르면 중간에 바뀐 요청입니다.\n")
	yes, err := e.line("값과 시각이 모두 맞으면 yes 를 입력하세요: ")
	if err != nil {
		return err
	}
	if yes != "yes" {
		return errors.New("서명하지 않았습니다")
	}
	pw, err := e.hidden("루트 CA 키의 비밀번호: ")
	if err != nil {
		return err
	}
	defer clear(pw)
	secret, err := kf.Open(pw)
	if err != nil {
		return errors.New("열리지 않습니다. 비밀번호가 틀렸거나 키 파일이 바뀌었습니다")
	}
	defer clear(secret)
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), secret)
	if err != nil {
		return err
	}
	if !key.PublicKey.Equal(root.PublicKey) {
		return fmt.Errorf("%s 의 키가 %s 의 것이 아닙니다", keyName, certName)
	}

	tmpl := &x509.Certificate{SerialNumber: serial(), Subject: req.Subject, NotBefore: now.Add(-5 * time.Minute), NotAfter: until,
		// It certifies nodes, and no other CA.
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root, pub, key)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	// First the record, then the certificate: there is none that is not on
	// record.
	if err := note(dir, now, "sign", cert); err != nil {
		return fmt.Errorf("기록을 남길 수 없어 서명하지 않았습니다: %w", err)
	}
	if err := writeNew(out, encode(cert), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(e.out, "\n노드 CA의 인증서를 만들었습니다: %s\n\n", out)
	show(e.out, cert)
	fmt.Fprintf(e.out, "\n이 파일과 %s 를 키 노드로 가져가 실행하세요:\n  kmsd ca install %s %s\n", certName, filepath.Base(out), certName)
	return nil
}

// note appends one line to the record of what was done with the root CA.
func note(dir string, at time.Time, what string, c *x509.Certificate) error {
	b, err := json.Marshal(struct {
		At      time.Time `json:"at"`
		What    string    `json:"what"`
		Subject string    `json:"subject"`
		Serial  string    `json:"serial"`
		Until   time.Time `json:"until"`
		Key     string    `json:"key_sha256"`
		Cert    string    `json:"cert_sha256"`
	}{at, what, c.Subject.String(), c.SerialNumber.Text(16), c.NotAfter, print(c.RawSubjectPublicKeyInfo), print(c.Raw)})
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, logName), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	return errors.Join(err, f.Sync(), f.Close())
}

func show(out io.Writer, c *x509.Certificate) error {
	what := "노드의 인증서"
	switch {
	case c.IsCA && bytes.Equal(c.RawIssuer, c.RawSubject):
		what = "루트 CA"
	case c.IsCA:
		what = "노드 CA"
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "종류\t%s\n", what)
	fmt.Fprintf(w, "이름\t%s\n", c.Subject)
	fmt.Fprintf(w, "서명한 곳\t%s\n", c.Issuer)
	fmt.Fprintf(w, "유효 기간\t%s ~ %s\n", day(c.NotBefore), day(c.NotAfter))
	fmt.Fprintf(w, "인증서 SHA-256\t%s\n", groups(print(c.Raw)))
	fmt.Fprintf(w, "키 SHA-256\t%s\n", groups(print(c.RawSubjectPublicKeyInfo)))
	return w.Flush()
}

func readSmall(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxRead+1))
	if err == nil && len(b) > maxRead {
		err = fmt.Errorf("%s: 너무 큽니다", path)
	}
	return b, err
}

func readCert(path string) (*x509.Certificate, error) {
	raw, err := readSmall(path)
	if err != nil {
		return nil, err
	}
	b, rest := pem.Decode(raw)
	if b == nil || b.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%s 는 인증서 하나가 든 파일이 아닙니다", path)
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// writeNew writes a file that must not exist yet.
func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s 이(가) 이미 있습니다. 덮어쓰지 않습니다", path)
	}
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		os.Remove(path)
	}
	return err
}

func serial() *big.Int {
	b := make([]byte, 16)
	rand.Read(b)
	b[0] &= 0x7f
	b[0] |= 0x40 // so that all are of one length
	return new(big.Int).SetBytes(b)
}

func encode(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

func print(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func day(t time.Time) string { return t.Local().Format("2006-01-02") }

// groups sets a hash in groups of eight, to be read aloud.
func groups(s string) string {
	var out []string
	for ; len(s) > 8; s = s[8:] {
		out = append(out, s[:8])
	}
	return strings.Join(append(out, s), " ")
}

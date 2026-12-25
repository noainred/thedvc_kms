package mailer

import (
	"bytes"
	"encoding/base64"
	"io"
	"mime"
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/noainred/thedvc_kms/internal/account"
)

// Whatever a person typed into an application ends up in a mail. None of
// it may become a header, end the mail early or change who it goes to.
func FuzzMessage(f *testing.F) {
	f.Add("한○○", "스토리지운영팀", "DR 센터 노드 운영")
	f.Add("x\r\nBcc: someone@elsewhere.example", "\r\n.\r\n", "MAIL FROM:<a@b>\r\n")
	f.Add("=?UTF-8?b?eA==?=", "\x00\x7f", strings.Repeat("가", 300))
	m := &Mailer{cfg: Config{From: "dvc-gate@corp.example", Now: time.Now}}
	f.Fuzz(func(t *testing.T, name, dept, reason string) {
		msg := account.Mail{Kind: account.MailApprovalRequest, To: "jung.ciso@corp.example", Name: name, Dept: dept, Reason: reason,
			Role: account.RoleOperator, Request: "R-0031", At: time.Now()}
		subject, body, err := compose(msg, "보안팀", time.UTC)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := m.message(msg.To, subject, body)
		if err != nil {
			t.Fatal(err)
		}
		// On the wire a line that is a single dot ends the mail.
		if bytes.Contains(raw, []byte("\r\n.\r\n")) || bytes.Contains(raw, []byte("\n.\n")) {
			t.Fatal("the mail holds a line that ends it")
		}
		got, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Header) != 9 {
			t.Fatalf("%d headers: %v", len(got.Header), got.Header)
		}
		if got.Header.Get("To") != msg.To || got.Header.Get("From") != "dvc-gate@corp.example" || len(got.Header["To"]) != 1 {
			t.Fatalf("the mail goes somewhere else: %v", got.Header)
		}
		if s, err := new(mime.WordDecoder).DecodeHeader(got.Header.Get("Subject")); err != nil || s != subject {
			t.Fatalf("subject %q, want %q (%v)", s, subject, err)
		}
		enc, _ := io.ReadAll(got.Body)
		text, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(enc), "\r\n", ""))
		if err != nil || string(text) != body {
			t.Fatalf("the text did not come through: %v", err)
		}
	})
}

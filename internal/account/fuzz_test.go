package account

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// What a person types reaches these before anything else does.

func FuzzNormEmail(f *testing.F) {
	for _, s := range []string{"han.dr@corp.example", " Han.DR@Corp.Example ", "a@b", "@corp.example", "x@", "a b@corp.example", "a@corp..example", "a@-corp.example", "My-Secret-Pass-77!"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		email, dom, err := normEmail(s)
		if err != nil {
			if email != "" || dom != "" {
				t.Fatalf("%q: refused, yet returned %q %q", s, email, dom)
			}
			return
		}
		if email != strings.ToLower(email) || !strings.HasSuffix(email, "@"+dom) || strings.ContainsAny(email, " \t\r\n\x00") || len(email) > 254 {
			t.Fatalf("%q became %q", s, email)
		}
		// An address that was accepted reads the same the second time.
		again, _, err := normEmail(email)
		if err != nil || again != email {
			t.Fatalf("%q: %q then %q (%v)", s, email, again, err)
		}
	})
}

func FuzzFormFields(f *testing.F) {
	for _, s := range []string{"한○○", "10.20.2.31", "::ffff:10.20.2.31", "10.20.2.0/24", "fe80::1%eth0", "02-555-0131", "+82 2 555 0131", "line\nbreak", "Correct-horse-42!"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if out, err := text("it", s, 80, true); err == nil {
			if out == "" || utf8.RuneCountInString(out) > 80 || !utf8.ValidString(out) || strings.ContainsAny(out, "\r\n\x00\x1b") {
				t.Fatalf("text %q became %q", s, out)
			}
		}
		if ip, err := checkIP(s); err == nil {
			if again, err := checkIP(ip); err != nil || again != ip || strings.ContainsAny(ip, "/%") {
				t.Fatalf("ip %q became %q, then %q (%v)", s, ip, again, err)
			}
		}
		if src := sourceOf(s); src != "" && sourceOf(src) != src {
			t.Fatalf("source %q became %q, then %q", s, src, sourceOf(src))
		}
		if CheckPassword(s) == nil && (len(s) < MinPassword || len(s) > MaxPassword) {
			t.Fatalf("password of %d bytes accepted", len(s))
		}
		if c := tidyCode(s); strings.ContainsAny(c, "- ") && !strings.ContainsAny(s, "\t\r\n") {
			t.Fatalf("code %q became %q", s, c)
		}
	})
}

func FuzzMatchOTP(f *testing.F) {
	f.Add("081804", int64(1111111109), int64(0))
	f.Add("", int64(0), int64(-5))
	f.Add("०८१८०४", int64(1111111109), int64(0))
	seed := []byte("12345678901234567890")
	f.Fuzz(func(t *testing.T, code string, at, last int64) {
		if at < 0 || at > 1<<40 {
			return
		}
		now := time.Unix(at, 0)
		step, ok := matchOTP(seed, code, now, last)
		if !ok {
			return
		}
		// Only six ASCII digits, only for a step next to now, only newer
		// than the last one used.
		if len(code) != otpDigits || strings.Trim(code, "0123456789") != "" {
			t.Fatalf("%q was accepted", code)
		}
		if d := step - otpStep(now); d < -otpSkew || d > otpSkew || step <= last {
			t.Fatalf("step %d accepted at %d after %d", step, otpStep(now), last)
		}
		if hotp(seed, uint64(step)) != code {
			t.Fatalf("%q is not the code of step %d", code, step)
		}
	})
}

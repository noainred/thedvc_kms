package account

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"time"
)

// Time-based one-time passwords as RFC 6238 gives them, in the form every
// authenticator app reads: HMAC-SHA-1, six digits, thirty seconds a step.
const (
	otpDigits = 6
	otpPeriod = 30 // seconds
	otpSkew   = 1  // steps accepted on either side of now. An assumed value.
	seedBytes = 20 // RFC 4226 recommends 160 bits
)

func otpStep(at time.Time) int64 { return at.Unix() / otpPeriod }

// hotp is RFC 4226, section 5.3.
func hotp(seed []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, seed)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	n := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1000000)
}

// matchOTP returns the step the code belongs to, looking only at steps
// newer than last: a code, once accepted, is never accepted again.
func matchOTP(seed []byte, code string, at time.Time, last int64) (int64, bool) {
	if len(code) != otpDigits {
		return 0, false
	}
	now := otpStep(at)
	found, ok := int64(0), false
	for step := now - otpSkew; step <= now+otpSkew; step++ {
		// Every step is computed and compared, match or not.
		if subtle.ConstantTimeCompare([]byte(hotp(seed, uint64(step))), []byte(code)) == 1 && step > last && step >= 0 {
			found, ok = step, true
		}
	}
	return found, ok
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// otpURI is what the QR code on the activation screen holds.
func otpURI(issuer, account string, seed []byte) string {
	q := url.Values{}
	q.Set("secret", b32.EncodeToString(seed))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", "6")
	q.Set("period", "30")
	return "otpauth://totp/" + url.PathEscape(issuer+":"+account) + "?" + q.Encode()
}

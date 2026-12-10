package auth

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

// TOTP parameters per RFC 6238 with the defaults every authenticator app
// supports: SHA-1, 6 digits, 30 second period.
const (
	totpPeriod = 30
	totpDigits = 6
	totpSkew   = 1 // accept one step before/after for clock drift
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a new base32 encoded 160-bit secret.
func NewTOTPSecret() string { return b32.EncodeToString(secure.RandomBytes(20)) }

// TOTPURL returns the otpauth:// provisioning URL for authenticator apps.
func TOTPURL(issuer, account, secret string) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	v := url.Values{}
	v.Set("secret", secret)
	v.Set("issuer", issuer)
	v.Set("algorithm", "SHA1")
	v.Set("digits", fmt.Sprint(totpDigits))
	v.Set("period", fmt.Sprint(totpPeriod))
	return "otpauth://totp/" + label + "?" + v.Encode()
}

func hotp(key []byte, counter int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter))
	m := hmac.New(sha1.New, key)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	code := (binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", code)
}

// ValidateTOTP checks code against secret at time t. On success it returns
// the matched time step, which the caller must persist (strictly increasing)
// to prevent replay.
func ValidateTOTP(secret, code string, t time.Time) (int64, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != totpDigits {
		return 0, false
	}
	key, err := b32.DecodeString(strings.ToUpper(secret))
	if err != nil || len(key) < 10 { // RFC 4226 requires >= 128 bits; accept >= 80 for compatibility
		return 0, false
	}
	step := t.Unix() / totpPeriod
	var matched int64
	ok := 0
	for d := int64(-totpSkew); d <= totpSkew; d++ {
		if subtle.ConstantTimeCompare([]byte(hotp(key, step+d)), []byte(code)) == 1 {
			matched = step + d
			ok = 1
		}
	}
	return matched, ok == 1
}

// TOTPCode returns the current code (used in tests).
func TOTPCode(secret string, t time.Time) string {
	key, _ := b32.DecodeString(strings.ToUpper(secret))
	return hotp(key, t.Unix()/totpPeriod)
}

// NewRecoveryCodes returns n human friendly recovery codes (xxxxx-xxxxx).
func NewRecoveryCodes(n int) []string {
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	codes := make([]string, 0, n)
	for len(codes) < n {
		var b strings.Builder
		for b.Len() < 11 {
			if b.Len() == 5 {
				b.WriteByte('-')
				continue
			}
			v := secure.RandomBytes(1)[0]
			if int(v) >= 256-256%len(alphabet) {
				continue
			}
			b.WriteByte(alphabet[int(v)%len(alphabet)])
		}
		codes = append(codes, b.String())
	}
	return codes
}

// NormalizeRecoveryCode lower-cases and strips whitespace.
func NormalizeRecoveryCode(c string) string {
	return strings.ToLower(strings.Join(strings.Fields(c), ""))
}

// HashRecoveryCode hashes a normalized recovery code. Codes carry ~50 bits of
// entropy and are rate limited, so a keyed hash is sufficient.
func HashRecoveryCode(box *secure.Box, userID, code string) string {
	return fmt.Sprintf("%x", box.MAC("recovery", userID, NormalizeRecoveryCode(code)))
}

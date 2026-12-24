// Package auth contains password hashing, TOTP, recovery codes, rate limiting
// and OAuth/OIDC login support.
package auth

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

// Argon2id parameters (OWASP recommended: m=64 MiB, t=3, p=2... tuned to a
// sensible server cost). Encoded in every hash so they can be raised later.
const (
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 2
	argonKeyLen  = 32
	saltLen      = 16

	MinPasswordLength = 12
	MaxPasswordLength = 256
)

// hashSem bounds concurrent Argon2 computations so a flood of login attempts
// cannot exhaust memory.
var hashSem = make(chan struct{}, 4)

// dummyHash is verified against when a user does not exist, to keep login
// timing uniform and avoid user enumeration.
var dummyHash = mustHash("wgsui-dummy-password-for-timing")

func mustHash(p string) string {
	h, err := HashPassword(context.Background(), p)
	if err != nil {
		panic(err)
	}
	return h
}

// HashPassword returns an encoded Argon2id hash of password.
func HashPassword(ctx context.Context, password string) (string, error) {
	if len(password) > MaxPasswordLength {
		return "", errors.New("auth: password too long")
	}
	select {
	case hashSem <- struct{}{}:
	case <-ctx.Done():
		return "", ctx.Err()
	}
	defer func() { <-hashSem }()
	salt := secure.RandomBytes(saltLen)
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword checks password against an encoded hash in constant time.
// An empty hash (SSO-only account) never verifies, but still costs the same.
func VerifyPassword(ctx context.Context, encoded, password string) bool {
	if encoded == "" {
		_ = verify(ctx, dummyHash, password)
		return false
	}
	return verify(ctx, encoded, password)
}

// VerifyDummy burns the same CPU as a real verification. Use it when the
// user does not exist.
func VerifyDummy(ctx context.Context, password string) { _ = verify(ctx, dummyHash, password) }

func verify(ctx context.Context, encoded, password string) bool {
	if len(password) > MaxPasswordLength {
		return false
	}
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false
	}
	var m uint32
	var t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false
	}
	if m == 0 || m > 1024*1024 || t == 0 || t > 20 || p == 0 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) == 0 {
		return false
	}
	select {
	case hashSem <- struct{}{}:
	case <-ctx.Done():
		return false
	}
	defer func() { <-hashSem }()
	got := argon2.IDKey([]byte(password), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// Password policy errors (message keys are translated by the UI).
var (
	ErrPasswordTooShort = errors.New("password.too_short")
	ErrPasswordTooLong  = errors.New("password.too_long")
	ErrPasswordWeak     = errors.New("password.too_weak")
	ErrPasswordUsername = errors.New("password.contains_username")
)

var commonPasswords = map[string]bool{
	"password1234": true, "123456789012": true, "qwertyuiop12": true, "passwordpassword": true,
	"administrator": true, "wireguard123": true, "changemechangeme": true, "letmein123456": true,
	"iloveyou1234": true, "welcome12345": true, "adminadmin123": true, "password123!": true,
	"change-me-to-a-long-password": true, // of the documentation of earlier versions
}

// CheckPasswordPolicy validates a new password.
func CheckPasswordPolicy(password, username string) error {
	n := utf8.RuneCountInString(password)
	if n < MinPasswordLength {
		return ErrPasswordTooShort
	}
	if len(password) > MaxPasswordLength {
		return ErrPasswordTooLong
	}
	lower := strings.ToLower(password)
	if commonPasswords[lower] {
		return ErrPasswordWeak
	}
	if username != "" && len(username) >= 3 && strings.Contains(lower, strings.ToLower(username)) {
		return ErrPasswordUsername
	}
	// Require at least 3 distinct character classes, or a long passphrase.
	var classes [4]bool
	distinct := map[rune]bool{}
	for _, r := range password {
		distinct[r] = true
		switch {
		case unicode.IsLower(r):
			classes[0] = true
		case unicode.IsUpper(r):
			classes[1] = true
		case unicode.IsDigit(r):
			classes[2] = true
		default:
			classes[3] = true
		}
	}
	count := 0
	for _, c := range classes {
		if c {
			count++
		}
	}
	if len(distinct) < 6 || (count < 3 && n < 20) {
		return ErrPasswordWeak
	}
	return nil
}

// GeneratePassword returns a random password that satisfies the policy.
func GeneratePassword() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	for {
		out := make([]byte, 0, 23)
		for len(out) < 23 {
			if len(out)%6 == 5 {
				out = append(out, '-')
				continue
			}
			// rejection sampling avoids modulo bias
			v := secure.RandomBytes(1)[0]
			if int(v) >= 256-256%len(alphabet) {
				continue
			}
			out = append(out, alphabet[int(v)%len(alphabet)])
		}
		pw := string(out)
		if CheckPasswordPolicy(pw, "") == nil {
			return pw
		}
	}
}

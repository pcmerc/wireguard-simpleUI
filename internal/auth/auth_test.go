package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

func TestPasswordHashVerify(t *testing.T) {
	ctx := context.Background()
	h, err := HashPassword(ctx, "Correct-Horse-9")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$") {
		t.Fatalf("unexpected hash format %q", h)
	}
	valid := func(encoded, password string) bool {
		t.Helper()
		ok, err := VerifyPassword(ctx, encoded, password)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !valid(h, "Correct-Horse-9") {
		t.Fatal("correct password rejected")
	}
	if valid(h, "Correct-Horse-8") {
		t.Fatal("wrong password accepted")
	}
	if valid("", "x") || valid("$argon2id$garbage", "x") {
		t.Fatal("malformed hash accepted")
	}
	h2, _ := HashPassword(ctx, "Correct-Horse-9")
	if h == h2 {
		t.Fatal("salt not random")
	}
}

// A password that is too long is wrong, also when its beginning is right, and
// takes as long as any other.
func TestLongPassword(t *testing.T) {
	ctx := context.Background()
	most := strings.Repeat("aB3-", MaxPasswordLength/4)
	h, err := HashPassword(ctx, most)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := VerifyPassword(ctx, h, most); err != nil || !ok {
		t.Fatalf("%v, %v", ok, err)
	}
	fastest := func(pw string) time.Duration {
		best := time.Hour
		for range 5 {
			start := time.Now()
			if ok, err := VerifyPassword(ctx, h, pw); err != nil || ok {
				t.Fatalf("%d bytes: %v, %v", len(pw), ok, err)
			}
			best = min(best, time.Since(start))
		}
		return best
	}
	if long, wrong := fastest(most+"x"), fastest("wrong"); long < wrong/2 {
		t.Errorf("too long: %v, wrong: %v", long, wrong)
	}
}

func TestPasswordPolicy(t *testing.T) {
	cases := []struct {
		pw, user string
		want     error
	}{
		{"Short1!", "", ErrPasswordTooShort},
		{"alllowercaseletters", "", ErrPasswordWeak},
		{"Password1234", "", ErrPasswordWeak},
		{"aliceAlice123!", "alice", ErrPasswordUsername},
		{"Tr0ub4dor&three", "", nil},
		{"correct horse battery staple", "", nil}, // long passphrase
		{"aaaaaaaaaaaaaaaaaaaaaaaa", "", ErrPasswordWeak},
		{strings.Repeat("Ab1!", 100), "", ErrPasswordTooLong},
		{"Change-me-to-a-long-password", "", ErrPasswordWeak}, // of the documentation
	}
	for _, c := range cases {
		if got := CheckPasswordPolicy(c.pw, c.user); !errors.Is(got, c.want) {
			t.Errorf("CheckPasswordPolicy(%q) = %v, want %v", c.pw, got, c.want)
		}
	}
	for range 20 {
		if err := CheckPasswordPolicy(GeneratePassword(), ""); err != nil {
			t.Fatal("generated password violates policy:", err)
		}
	}
}

func TestTOTP(t *testing.T) {
	secret := NewTOTPSecret()
	now := time.Unix(1_700_000_000, 0)
	code := TOTPCode(secret, now)
	if len(code) != 6 {
		t.Fatalf("code %q", code)
	}
	step, ok := ValidateTOTP(secret, code, now)
	if !ok || step != now.Unix()/30 {
		t.Fatalf("valid code rejected: %d %v", step, ok)
	}
	if _, ok := ValidateTOTP(secret, code, now.Add(30*time.Second)); !ok {
		t.Fatal("one step of skew must be accepted")
	}
	if _, ok := ValidateTOTP(secret, code, now.Add(5*time.Minute)); ok {
		t.Fatal("old code accepted")
	}
	if _, ok := ValidateTOTP(secret, "abcdef", now); ok {
		t.Fatal("non-numeric code accepted")
	}
	if _, ok := ValidateTOTP(secret, "", now); ok {
		t.Fatal("empty code accepted")
	}
	if !strings.HasPrefix(TOTPURL("wg", "alice", secret), "otpauth://totp/") {
		t.Fatal("TOTP URL")
	}
}

// RFC 6238 test vector (SHA-1, 8 digits truncated to 6 here).
func TestHOTPVector(t *testing.T) {
	if got := hotp([]byte("12345678901234567890"), 1); got != "287082" {
		t.Fatalf("hotp = %s, want 287082", got)
	}
}

func TestRecoveryCodes(t *testing.T) {
	box, _ := secure.NewBox(secure.RandomBytes(secure.MasterKeySize))
	codes := NewRecoveryCodes(10)
	seen := map[string]bool{}
	for _, c := range codes {
		if seen[c] {
			t.Fatal("duplicate recovery code")
		}
		seen[c] = true
	}
	c := codes[0]
	a := HashRecoveryCode(box, "u1", c)
	if a != HashRecoveryCode(box, "u1", strings.ToUpper(" "+c+" ")) {
		t.Fatal("recovery code normalisation")
	}
	if a == HashRecoveryCode(box, "u2", c) {
		t.Fatal("recovery code hash must be bound to the user")
	}
}

func TestRateLimiter(t *testing.T) {
	r := NewRateLimiter(3)
	for i := range 3 {
		if !r.Allow("ip") {
			t.Fatalf("request %d rejected", i)
		}
	}
	if r.Allow("ip") {
		t.Fatal("burst exceeded")
	}
	if !r.Allow("other") {
		t.Fatal("keys must be independent")
	}
}

func TestLockoutDuration(t *testing.T) {
	if LockoutDuration(4, 5) != 0 {
		t.Fatal("below threshold")
	}
	if LockoutDuration(5, 5) != time.Minute || LockoutDuration(6, 5) != 2*time.Minute {
		t.Fatal("backoff")
	}
	if LockoutDuration(100, 5) != time.Hour {
		t.Fatal("cap")
	}
}

func TestTOTPRejectsEmptySecret(t *testing.T) {
	now := time.Now()
	if _, ok := ValidateTOTP("", TOTPCode("", now), now); ok {
		t.Fatal("empty secret must never validate")
	}
}

func TestRateLimiterPer(t *testing.T) {
	rl := NewRateLimiterPer(3, 24*time.Hour)
	for i := range 3 {
		if !rl.Allow("k") {
			t.Fatalf("event %d refused", i)
		}
	}
	if rl.Allow("k") {
		t.Fatal("daily cap exceeded")
	}
	if !rl.Allow("other") {
		t.Fatal("keys are independent")
	}
}

func TestFreshAuthTime(t *testing.T) {
	start := time.Now().Unix()
	for v, want := range map[any]bool{float64(start): true, float64(start - 30): true, float64(start - 600): false, "x": false} {
		if got := freshAuthTime(v, start); got != want {
			t.Errorf("freshAuthTime(%v) = %t", v, got)
		}
	}
	if freshAuthTime(nil, start) {
		t.Error("missing auth_time accepted")
	}
}

package auth

import (
	"errors"
	"strings"
	"testing"
)

// A provider's subject and email address are taken only within the bounds
// every database keeps, so an account made on SQLite restores onto
// PostgreSQL and MySQL.
func TestFinishIdentityBounds(t *testing.T) {
	email := func(n int) string { return strings.Repeat("a", n-len("@example.com")) + "@example.com" }
	cases := []struct {
		name    string
		subject string
		email   string
		ok      bool
	}{
		{"usual", "12345", "a@example.com", true},
		{"longest subject", strings.Repeat("s", 255), "a@example.com", true},
		{"subject too long", strings.Repeat("s", 256), "a@example.com", false},
		{"longest email", "12345", email(254), true},
		{"email too long", "12345", email(255), false},
		{"email too long once trimmed", "12345", " " + email(255) + " ", false},
		{"no subject", "", "a@example.com", false},
	}
	for _, c := range cases {
		id, err := finishIdentity(&Identity{Subject: c.subject, Email: c.email, EmailVerified: true})
		if c.ok && err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if !c.ok && (err == nil || !errors.Is(err, ErrSSO)) {
			t.Errorf("%s: got %v, %v; want ErrSSO", c.name, id, err)
		}
	}
}

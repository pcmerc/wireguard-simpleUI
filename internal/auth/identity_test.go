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

// Accounts are found by subject, and linked by email address: a subject or
// an address that compares equal to another identity's must not get past
// finishIdentity.
func TestFinishIdentityComparesSafely(t *testing.T) {
	cases := []struct {
		name    string
		subject string
		email   string
		want    string // the stored address; "" when refused
	}{
		{"upper case", "12345", " Jane@Example.COM ", "jane@example.com"},
		{"IDN domain", "12345", "jane@BÜCHER.example", "jane@bücher.example"},
		{"dotted capital I in the domain", "12345", "ceo@f\u0130ntech.example", ""},
		{"dotted capital I in the local part", "12345", "c\u0130o@fintech.example", ""},
		{"Kelvin sign", "12345", "\u212Aate@example.com", ""},
		{"fullwidth domain", "12345", "ceo@\uff46intech.example", ""},
		{"control character in the email", "12345", "jane@exa\x00mple.com", ""},
		{"trailing space in the subject", "jdoe ", "jane@example.com", ""},
		{"leading space in the subject", " jdoe", "jane@example.com", ""},
		{"no-break space in the subject", "jdoe\u00a0", "jane@example.com", ""},
		{"control character in the subject", "jd\x00oe", "jane@example.com", ""},
		{"inner space in the subject", "j doe", "jane@example.com", "jane@example.com"},
		{"two @ signs", "12345", "a@b@corp.example", ""},
		{"quoted @ in the local part", "12345", `"a@b"@corp.example`, ""},
		{"display name", "12345", "Jane <jane@corp.example>", ""},
		{"no domain", "12345", "jane@", ""},
		{"no @", "12345", "jane", ""},
		{"space in the local part", "12345", "ja ne@corp.example", ""},
	}
	for _, c := range cases {
		id, err := finishIdentity(&Identity{Subject: c.subject, Email: c.email, EmailVerified: true})
		switch {
		case c.want == "" && (err == nil || !errors.Is(err, ErrSSO)):
			t.Errorf("%s: got %+v, %v; want ErrSSO", c.name, id, err)
		case c.want != "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && id.Email != c.want:
			t.Errorf("%s: email %q, want %q", c.name, id.Email, c.want)
		}
	}
}

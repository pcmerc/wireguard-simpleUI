package mail

import (
	"testing"

	"golang.org/x/net/idna"
)

func TestNormalizeAddress(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{" Jane.Doe@Example.COM ", "jane.doe@example.com", true},
		{"jane@bücher.example", "jane@bücher.example", true},
		{"Jane@BÜCHER.example", "jane@bücher.example", true},
		{"jane@xn--bcher-kva.example", "jane@xn--bcher-kva.example", true},
		{"jane@xn--fintech-7he.example", "jane@xn--fintech-7he.example", true},
		{"jüri@example.com", "jüri@example.com", true},
		// The dotted capital I lower-cases to "i", but names another domain
		// (xn--fintech-7he) and another mailbox.
		{"ceo@f\u0130ntech.example", "ceo@fintech.example", false},
		{"c\u0130o@fintech.example", "cio@fintech.example", false},
		// The Kelvin sign lower-cases to "k".
		{"\u212Aate@example.com", "kate@example.com", false},
		// Fullwidth letters map to ASCII under IDNA.
		{"ceo@\uff46intech.example", "ceo@\uff46intech.example", false},
		// Decomposed letters map to the composed form under IDNA.
		{"jane@bu\u0308cher.example", "jane@bu\u0308cher.example", false},
		{"jane@exa\x00mple.com", "jane@exa\x00mple.com", false},
		{"ja\nne@example.com", "ja\nne@example.com", false},
		{"jane@\xffexample.com", "jane@\xffexample.com", false},
		{"", "", true},
	} {
		got, ok := NormalizeAddress(tc.in)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("NormalizeAddress(%q) = %q, %t; want %q, %t", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestNormalizeDomain(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{"Example.COM", "example.com", true},
		{"faß.de", "faß.de", true},
		{"BÜCHER.example", "bücher.example", true},
		{"f\u0130ntech.example", "fintech.example", false},
		{"\uff46intech.example", "\uff46intech.example", false},
		{"bu\u0308cher.example", "bu\u0308cher.example", false},
	} {
		got, ok := NormalizeDomain(tc.in)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Errorf("NormalizeDomain(%q) = %q, %t; want %q, %t", tc.in, got, ok, tc.want, tc.ok)
		}
	}
	// Whatever IDNA does with the capital sharp s, an accepted spelling
	// must name the domain its lower-cased form names.
	if got, ok := NormalizeDomain("STRA\u1E9EE.example"); ok {
		if a, b := mustASCII(t, "STRA\u1E9EE.example"), mustASCII(t, got); a != b {
			t.Errorf("STRAẞE.example accepted as %q, but IDNA gives %s and %s", got, a, b)
		}
	}
}

func mustASCII(t *testing.T, s string) string {
	t.Helper()
	a, err := idna.Lookup.ToASCII(s)
	if err != nil {
		t.Fatalf("ToASCII(%q): %v", s, err)
	}
	return a
}

package mail

import (
	"slices"
	"strings"
	"testing"
	"time"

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

func TestSpellings(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want []string
	}{
		{"jane@example.com", []string{"jane@example.com"}},
		{"jane@bücher.example", []string{"jane@bücher.example", "jane@xn--bcher-kva.example"}},
		{"jane@xn--bcher-kva.example", []string{"jane@xn--bcher-kva.example", "jane@bücher.example"}},
		{"jane@mail.xn--bcher-kva.example", []string{"jane@mail.xn--bcher-kva.example", "jane@mail.bücher.example"}},
		// Not a valid A-label: no other spelling.
		{"jane@xn--zz.example", []string{"jane@xn--zz.example"}},
		// An A-label that only encodes ASCII would be a second spelling of
		// an ASCII domain: refused by IDNA, so none.
		{"jane@xn--fintech-.example", []string{"jane@xn--fintech-.example"}},
		{"jane", []string{"jane"}},
		{"", []string{""}},
	} {
		if got := Spellings(tc.in); !slices.Equal(got, tc.want) {
			t.Errorf("Spellings(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	// No spelling of any address is a plain ASCII domain unless the address
	// itself is one.
	for _, in := range []string{"x@xn--fintech-7he.example", "x@f\u0069\u0307ntech.example", "x@xn--e1afmkfd.xn--p1ai"} {
		for _, s := range Spellings(in)[1:] {
			if isASCII(s) && !strings.Contains(s, "xn--") {
				t.Errorf("Spellings(%q) has the plain ASCII spelling %q", in, s)
			}
		}
	}
}

func TestSameAddressAcrossSpellings(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"ceo@bücher.example", "CEO@xn--bcher-kva.example", true},
		{"ceo@xn--bcher-kva.example", "ceo@BÜCHER.example", true},
		{"ceo@bucher.example", "ceo@bücher.example", false},
		{"ceo@xn--fintech-7he.example", "ceo@fintech.example", false},
		{"ceo@f\u0130ntech.example", "ceo@xn--fintech-7he.example", false},
	} {
		if got := SameAddress(tc.a, tc.b); got != tc.want {
			t.Errorf("SameAddress(%q, %q) = %t, want %t", tc.a, tc.b, got, tc.want)
		}
	}
	if !SameDomain("Bücher.example", "xn--bcher-kva.example") || SameDomain("fintech.example", "xn--fintech-7he.example") || SameDomain("f\u0130ntech.example", "fintech.example") {
		t.Error("SameDomain does not compare spellings of a domain as one")
	}
}

// Every mail server gets an international domain in letters it knows.
func TestSendable(t *testing.T) {
	for addr, want := range map[string]string{
		"ann@example.com": "ann@example.com", "Ann@Example.com": "Ann@Example.com", "ann@bücher.example": "ann@xn--bcher-kva.example",
		"Ann@BÜCHER.example": "ann@xn--bcher-kva.example", "ann@xn--bcher-kva.example": "ann@xn--bcher-kva.example",
	} {
		if got := sendable(addr); got != want {
			t.Errorf("%s: %s, want %s", addr, got, want)
		}
	}
	msg, err := Build(Config{Host: "mail.example.com", From: "vpn@bücher.example", FromName: "Büro"}, Message{To: "ann@bücher.example", ToName: "Änn", Subject: "x", Body: "y"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	head, _, _ := strings.Cut(string(msg), "\r\n\r\n")
	if !isASCII(head) || strings.Count(head, "@xn--bcher-kva.example>") != 3 {
		t.Error(head)
	}
}

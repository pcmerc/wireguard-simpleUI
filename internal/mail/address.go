package mail

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// NormalizeAddress trims and lower-cases an email address, the form in which
// accounts store and compare addresses. It refuses an address that this
// would turn into a different mailbox's spelling:
//
//   - a non-ASCII letter that lower-cases to ASCII: the dotted capital I
//     (U+0130) becomes "i", although "fİntech.example" is the domain
//     xn--fintech-7he.example, not fintech.example; the Kelvin sign
//     (U+212A) becomes "k";
//   - a domain that names another domain than its lower-cased spelling (see
//     NormalizeDomain).
//
// Control characters and invalid UTF-8 are refused too. The result is not
// otherwise validated: callers check the syntax.
func NormalizeAddress(s string) (string, bool) {
	s = strings.TrimSpace(s)
	at := strings.LastIndexByte(s, '@')
	if at < 0 {
		return strings.ToLower(s), clean(s)
	}
	if !clean(s[:at]) {
		return strings.ToLower(s), false
	}
	domain, ok := NormalizeDomain(s[at+1:])
	return strings.ToLower(s[:at]) + "@" + domain, ok
}

// SameAddress reports whether a and b are the same address once normalized.
// Unlike strings.EqualFold it does not fold letters together ("ſ" and "s",
// the Kelvin sign and "k"), and an address that does not normalize safely
// matches nothing, not even itself. An internationalized domain is the same
// in either of its spellings ("bücher.example", "xn--bcher-kva.example").
func SameAddress(a, b string) bool {
	na, okA := NormalizeAddress(a)
	nb, okB := NormalizeAddress(b)
	return okA && okB && canonicalAddress(na) == canonicalAddress(nb)
}

// SameDomain reports whether a and b are the same domain once normalized,
// in either spelling of an internationalized domain. A domain that does not
// normalize safely matches nothing.
func SameDomain(a, b string) bool {
	na, okA := NormalizeDomain(a)
	nb, okB := NormalizeDomain(b)
	return okA && okB && canonicalDomain(na) == canonicalDomain(nb)
}

// Spellings returns the ways a normalized address can be stored: the
// address itself and, for an internationalized domain, the same address
// with the domain in its other spelling (U-labels or A-labels). Both name
// one mailbox, so lookups and uniqueness checks must match either. An
// address that does not normalize safely has no other spelling.
func Spellings(addr string) []string {
	at := strings.LastIndexByte(addr, '@')
	if at < 0 {
		return []string{addr}
	}
	if d := otherDomain(addr[at+1:]); d != "" {
		return []string{addr, addr[:at+1] + d}
	}
	return []string{addr}
}

// canonicalAddress is addr with its domain in A-labels.
func canonicalAddress(addr string) string {
	at := strings.LastIndexByte(addr, '@')
	if at < 0 {
		return addr
	}
	return addr[:at+1] + canonicalDomain(addr[at+1:])
}

// sendable is addr as every mail server knows it: with an international
// domain in A-labels. Not every server takes other letters (RFC 6531).
func sendable(addr string) string {
	if n, ok := NormalizeAddress(addr); ok && !isASCII(addr) {
		return canonicalAddress(n)
	}
	return addr
}

// canonicalDomain is the normalized domain d in A-labels.
func canonicalDomain(d string) string {
	if isASCII(d) {
		return d
	}
	if a := otherDomain(d); a != "" {
		return a
	}
	return d
}

// otherDomain returns the other spelling of the normalized domain d: its
// A-labels for a domain in U-labels, and the U-labels for one in A-labels,
// or "" if it has none. Both spellings must convert into each other exactly
// and the U-label form must normalize safely, so no spelling is ever a plain
// ASCII domain of its own.
func otherDomain(d string) string {
	if !isASCII(d) {
		if n, ok := NormalizeDomain(d); !ok || n != d {
			return ""
		}
		a, err := idna.Lookup.ToASCII(d)
		if err != nil || a == d || !isASCII(a) {
			return ""
		}
		return a
	}
	if !strings.HasPrefix(d, "xn--") && !strings.Contains(d, ".xn--") {
		return ""
	}
	u, err := idna.Lookup.ToUnicode(d)
	if err != nil || isASCII(u) {
		return ""
	}
	if n, ok := NormalizeDomain(u); !ok || n != u {
		return ""
	}
	if a, err := idna.Lookup.ToASCII(u); err != nil || a != d {
		return ""
	}
	return u
}

// NormalizeDomain lower-cases a domain name, refusing one whose lower-cased
// spelling names another domain than the original does: domain names compare
// by their IDNA (UTS 46) mapping, which differs from Unicode lower-casing for
// some letters (the dotted capital I, the capital sharp s) and maps others
// (fullwidth letters) to ASCII. An ASCII domain is only lower-cased.
func NormalizeDomain(s string) (string, bool) {
	s = strings.TrimSpace(s)
	low := strings.ToLower(s)
	if !clean(s) {
		return low, false
	}
	if isASCII(s) {
		return low, true
	}
	a, err := idna.Lookup.ToASCII(s)
	if err != nil {
		return low, false
	}
	u, err := idna.Lookup.ToUnicode(a)
	return low, err == nil && u == low
}

// clean reports whether s is valid UTF-8 without control characters, and
// without a non-ASCII letter that lower-cases to ASCII.
func clean(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || (r >= utf8.RuneSelf && unicode.ToLower(r) < utf8.RuneSelf) {
			return false
		}
	}
	return true
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

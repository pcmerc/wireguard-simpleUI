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
// matches nothing, not even itself.
func SameAddress(a, b string) bool {
	na, okA := NormalizeAddress(a)
	nb, okB := NormalizeAddress(b)
	return okA && okB && na == nb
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

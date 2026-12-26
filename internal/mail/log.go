package mail

import (
	"fmt"
	"log/slog"
	"regexp"
)

// anAddress matches an email address as far as its domain. What stands
// around one, as in the answer of a mail server, or before one, as in a URL,
// is not part of it. aQuoted matches one like "jo doe"@example.com.
var (
	anAddress = regexp.MustCompile(`([^\s@<>()\[\],;:"\\/])[^\s@<>()\[\],;:"\\/]*@([^\s@])`)
	aQuoted   = regexp.MustCompile(`"[^"]*"@([^\s@])`)
)

// HideAddresses returns text with every email address in it as redact shows
// it.
func HideAddresses(text string) string {
	return anAddress.ReplaceAllString(aQuoted.ReplaceAllString(text, `"***"@$1`), "$1***@$2")
}

// HideInLog hides the email addresses in what is logged: in messages,
// values and errors, wherever they come from. An account can have one as
// its name, too. It is for slog.HandlerOptions.ReplaceAttr.
func HideInLog(_ []string, a slog.Attr) slog.Attr {
	if a.Key == "stack" { // has no values, but versions of modules after an @
		return a
	}
	var text string
	switch a.Value.Kind() {
	case slog.KindString:
		text = a.Value.String()
	case slog.KindAny:
		text = fmt.Sprint(a.Value.Any())
	default:
		return a
	}
	if h := HideAddresses(text); h != text {
		a.Value = slog.StringValue(h)
	}
	return a
}

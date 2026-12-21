package wg

import (
	"net/netip"
	"testing"
)

// An IPv4 network written as IPv6 is the IPv4 network it maps; anything
// shorter than /96 maps no IPv4 network and is refused, never stored as an
// invalid prefix or read as another network.
func TestParsePrefixMappedIPv4(t *testing.T) {
	for in, want := range map[string]string{
		"::ffff:10.8.0.5/128":  "10.8.0.5/32",
		"::ffff:10.0.0.0/104":  "10.0.0.0/8",
		"::ffff:0.0.0.0/96":    "0.0.0.0/0",
		"::ffff:10.8.0.5":      "10.8.0.5/32",
		"10.8.0.0/16":          "10.8.0.0/16",
		"fd00::/64":            "fd00::/64",
		"::ffff:192.0.2.1/120": "192.0.2.1/24",
	} {
		p, err := ParsePrefix(in)
		if err != nil || !p.IsValid() || p.String() != want {
			t.Errorf("ParsePrefix(%q) = %v, %v; want %s", in, p, err, want)
		}
	}
	for _, in := range []string{"::ffff:10.8.0.5/16", "::ffff:10.8.0.5/32", "::ffff:0.0.0.0/95"} {
		if p, err := ParsePrefix(in); err == nil {
			t.Errorf("ParsePrefix(%q) = %v, want an error", in, p)
		}
	}
	if got := MaskedStrings(mustPrefixes(t, "::ffff:10.0.0.9/104")); len(got) != 1 || got[0] != "10.0.0.0/8" {
		t.Errorf("MaskedStrings = %v", got)
	}
}

func mustPrefixes(t *testing.T, ss ...string) []netip.Prefix {
	t.Helper()
	ps, err := ParsePrefixes(ss)
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

package firewall

import "testing"

// Rules accept an IPv4 network written as IPv6 as the network it maps, and
// refuse a shorter one instead of keeping an invalid or another network.
func TestParseRuleMappedIPv4(t *testing.T) {
	for in, want := range map[string]string{
		"::ffff:10.8.0.5/128 tcp 22": "10.8.0.5/32 tcp 22",
		"::ffff:10.0.0.0/104":        "10.0.0.0/8",
	} {
		r, err := ParseRule(in)
		if err != nil || r.String() != want {
			t.Errorf("ParseRule(%q) = %q, %v; want %q", in, r.String(), err, want)
		}
	}
	for _, in := range []string{"::ffff:10.8.0.5/16 tcp 22", "::ffff:10.8.0.5/32"} {
		if r, err := ParseRule(in); err == nil {
			t.Errorf("ParseRule(%q) = %q, want an error", in, r.String())
		}
	}
}

package firewall

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func parseRules(t *testing.T, list ...string) []Rule {
	t.Helper()
	var out []Rule
	for _, s := range list {
		r, err := ParseRule(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func ruleStrings(rs []Rule) string {
	var out []string
	for _, r := range rs {
		out = append(out, r.String())
	}
	return strings.Join(out, "; ")
}

func TestIntersect(t *testing.T) {
	for _, c := range []struct {
		a, b []string
		want string
	}{
		{[]string{"10.0.0.0/8"}, []string{"10.1.2.3 tcp 443"}, "10.1.2.3/32 tcp 443"},
		{[]string{"10.0.0.0/8 tcp"}, []string{"10.1.0.0/16"}, "10.1.0.0/16 tcp"},
		{[]string{"10.0.0.0/8 tcp"}, []string{"10.1.0.0/16 udp"}, ""},
		{[]string{"10.0.0.0/8 tcp 80-443"}, []string{"10.1.0.0/16 tcp 400-500"}, "10.1.0.0/16 tcp 400-443"},
		{[]string{"10.0.0.0/8 tcp 80-443"}, []string{"10.1.0.0/16 tcp 443-500"}, "10.1.0.0/16 tcp 443"},
		{[]string{"10.0.0.0/8 tcp 80"}, []string{"10.1.0.0/16 tcp 81"}, ""},
		{[]string{"10.0.0.0/8 icmp"}, []string{"10.1.0.0/16"}, "10.1.0.0/16 icmp"},
		{[]string{"10.0.0.0/8"}, []string{"192.168.0.0/16"}, ""},
		{[]string{"0.0.0.0/0"}, []string{"fd00::/8", "10.0.0.1"}, "10.0.0.1/32"},
		{[]string{"10.0.0.0/8", "10.0.0.0/8 tcp 22"}, []string{"10.0.0.5"}, "10.0.0.5/32"},
		{[]string{"10.0.0.0/8"}, nil, ""},
		{nil, []string{"10.0.0.0/8"}, ""},
	} {
		for _, swap := range []bool{false, true} {
			a, b := parseRules(t, c.a...), parseRules(t, c.b...)
			if swap {
				a, b = b, a
			}
			got, cut := Intersect(Simplify(a), Simplify(b), 100)
			if ruleStrings(got) != c.want || cut {
				t.Errorf("%v and %v: %q (cut %t), want %q", c.a, c.b, ruleStrings(got), cut, c.want)
			}
		}
	}
}

// packet is what a rule decides about.
type packet struct {
	dst   netip.Addr
	proto string // tcp, udp, icmp or another one
	port  int
}

func allowed(rs []Rule, p packet) bool {
	return slices.ContainsFunc(rs, func(r Rule) bool {
		if !r.Dest.Contains(p.dst) || (r.Proto != "" && r.Proto != p.proto) {
			return false
		}
		return r.PortFrom == 0 || (p.port >= r.PortFrom && p.port <= max(r.PortFrom, r.PortTo))
	})
}

// Whatever the rules, the intersection allows exactly what both lists
// allow, and simplifying changes nothing.
func TestIntersectMeaning(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	addr := func() netip.Addr {
		if rng.IntN(4) == 0 {
			return netip.AddrFrom16([16]byte{0: 0xfd, 15: byte(rng.IntN(8))})
		}
		return netip.AddrFrom4([4]byte{10, 0, 0, byte(rng.IntN(8))})
	}
	protos := []string{"tcp", "udp", "icmp", "", "tcp"}
	list := func() (out []Rule) {
		for range rng.IntN(5) {
			a := addr()
			r := Rule{Dest: netip.PrefixFrom(a, a.BitLen()-rng.IntN(4)).Masked(), Proto: protos[rng.IntN(len(protos))]}
			if (r.Proto == "tcp" || r.Proto == "udp") && rng.IntN(3) > 0 {
				r.PortFrom = 1 + rng.IntN(6)
				if rng.IntN(2) == 0 {
					r.PortTo = r.PortFrom + rng.IntN(4)
				}
			}
			out = append(out, r)
		}
		return out
	}
	yes := 0
	for range 3000 {
		a, b := list(), list()
		both, cut := Intersect(a, b, 1000)
		if cut {
			t.Fatal("cut")
		}
		simple := Simplify(a)
		for range 40 {
			p := packet{addr(), []string{"tcp", "udp", "icmp", "gre"}[rng.IntN(4)], 0}
			if p.proto == "tcp" || p.proto == "udp" {
				p.port = 1 + rng.IntN(10)
			}
			want := allowed(a, p) && allowed(b, p)
			if allowed(both, p) != want {
				t.Fatalf("%q and %q make %q: wrong for %+v, want %t", ruleStrings(a), ruleStrings(b), ruleStrings(both), p, want)
			}
			if allowed(simple, p) != allowed(a, p) {
				t.Fatalf("%q simplified to %q: wrong for %+v", ruleStrings(a), ruleStrings(simple), p)
			}
			if want {
				yes++
			}
		}
	}
	if yes < 1000 {
		t.Errorf("only %d packets were allowed", yes)
	}
}

func TestSimplify(t *testing.T) {
	in := parseRules(t, "10.0.0.5 tcp 22", "10.0.0.0/8 tcp", "10.0.0.5 tcp 22-22", "10.0.0.5 udp 53", "10.0.0.0/8 tcp", "0.0.0.0/0 icmp", "fd00::1 icmp")
	if s := ruleStrings(Simplify(in)); s != "10.0.0.0/8 tcp; 10.0.0.5/32 udp 53; 0.0.0.0/0 icmp; fd00::1/128 icmp" {
		t.Errorf("%q", s)
	}
}

func TestIntersectLimit(t *testing.T) {
	a, b := parseRules(t, "10.0.0.0/8 tcp 1", "10.0.0.0/8 tcp 2"), parseRules(t, "10.0.0.1", "10.0.0.2")
	if got, cut := Intersect(a, b, 4); len(got) != 4 || cut {
		t.Errorf("exactly the limit: %q, cut %t", ruleStrings(got), cut)
	}
	if got, cut := Intersect(a, b, 3); ruleStrings(got) != "10.0.0.1/32 tcp 1; 10.0.0.2/32 tcp 1; 10.0.0.1/32 tcp 2" || !cut {
		t.Errorf("over the limit: %q, cut %t", ruleStrings(got), cut)
	}
}

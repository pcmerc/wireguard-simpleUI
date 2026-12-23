package firewall

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// flow is a packet as the guard sees it.
type flow struct {
	hook     string
	in, out  bool // from, to the interface
	src      netip.Addr
	packet   // where to
	sport    int
	conn     connState
	midStart bool // newConn that does not begin with a SYN
}

func (r gRule) matches(f flow) bool {
	switch {
	case r.notIn && f.in, r.out && !f.out:
		return false
	case r.conn == newConn && f.conn != newConn, r.conn == answer && f.conn != answer, r.conn == errorOf && f.conn != errorOf,
		r.conn == midStream && !(f.conn == newConn && f.midStart && f.proto == "tcp"):
		return false
	case r.src.IsValid() && !r.src.Contains(f.src), r.dst.IsValid() && !r.dst.Contains(f.dst):
		return false
	case r.proto != "" && r.proto != f.proto:
		return false
	}
	port := f.port
	if r.back {
		port = f.sport
	}
	return r.from == 0 || port >= r.from && port <= max(r.from, r.to)
}

// evaluate runs a packet through chains the way the kernel does. It returns
// whether it passes, how many rules it was compared with and how deep it
// was in chains.
func evaluate(t *testing.T, chains []gChain, f flow) (ok bool, compared, depth int) {
	t.Helper()
	byName := map[string]gChain{}
	for _, c := range chains {
		if _, twice := byName[c.name]; twice {
			t.Fatalf("two chains %s", c.name)
		}
		byName[c.name] = c
	}
	type place struct {
		rules []gRule
		level int
	}
	cur := place{byName[f.hook].rules, 1}
	var stack []place
	for {
		depth = max(depth, cur.level)
		if len(cur.rules) == 0 { // the end of a chain
			if len(stack) == 0 {
				return true, compared, depth
			}
			cur, stack = stack[len(stack)-1], stack[:len(stack)-1]
			continue
		}
		r := cur.rules[0]
		cur.rules = cur.rules[1:]
		compared++
		if !r.matches(f) {
			continue
		}
		switch r.verdict {
		case drop:
			return false, compared, depth
		case pass:
			cur.rules = nil
		case jump, goTo:
			c, known := byName[r.chain]
			if !known {
				t.Fatalf("no chain %q", r.chain)
			}
			if r.verdict == jump {
				stack = append(stack, cur)
			}
			cur = place{c.rules, cur.level + 1}
		}
	}
}

// clientAt returns the filtered client that has an address.
func (s *Spec) clientAt(a netip.Addr) *Client {
	var found *Client
	bits := -1
	for i := range s.Clients {
		for _, p := range s.Clients[i].Sources {
			if s.Clients[i].Filter && p.Contains(a) && p.Bits() > bits {
				found, bits = &s.Clients[i], p.Bits()
			}
		}
	}
	return found
}

// want says what the guard should do with a packet.
func (s *Spec) want(f flow) bool {
	if f.hook != guardInput && f.out && f.conn == newConn && f.midStart && f.proto == "tcp" && s.clientAt(f.dst) != nil {
		return false // not part of a connection that is known
	}
	if f.hook == guardOutput || !f.in || f.conn == errorOf {
		return true
	}
	isolated := s.ClientIsolation && f.hook == guardForward && f.out
	if f.conn == answer {
		c := s.clientAt(f.dst)
		return !isolated || c != nil && c.mayReach(packet{f.src, f.proto, f.sport})
	}
	c := s.clientAt(f.src)
	if c == nil {
		return !isolated
	}
	return f.port == 53 && (f.proto == "tcp" || f.proto == "udp") && slices.Contains(c.HostDNS, f.dst) || c.mayReach(f.packet)
}

func (c *Client) mayReach(p packet) bool {
	return len(c.Within) > 0 && !slices.ContainsFunc(c.Within, func(l []Rule) bool { return !allowed(l, p) })
}

// The guard does what it should with any packet, for any clients.
func TestGuardMeaning(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	pick := func(l []string) string { return l[rng.IntN(len(l))] }
	addr := func(v6 bool) netip.Addr {
		last, mid := byte(rng.IntN(256)), byte(rng.IntN(3))
		if v6 {
			return netip.AddrFrom16([16]byte{0: 0xfd, 7: mid, 15: last})
		}
		return netip.AddrFrom4([4]byte{10, 0, mid, last})
	}
	prefix := func(a netip.Addr, most int) netip.Prefix {
		return netip.PrefixFrom(a, a.BitLen()-rng.IntN(most+1)).Masked()
	}
	list := func() (out []Rule) {
		for range rng.IntN(4) {
			r := Rule{Dest: prefix(addr(rng.IntN(2) == 0), 12), Proto: pick([]string{"", "tcp", "udp", "icmp"})}
			if (r.Proto == "tcp" || r.Proto == "udp") && rng.IntN(2) == 0 {
				r.PortFrom = 50 + rng.IntN(6)
				r.PortTo = r.PortFrom + rng.IntN(3)
			}
			out = append(out, r)
		}
		return out
	}
	passed, dropped := 0, 0
	for round := range 400 {
		s := &Spec{Interface: "wg0", ClientIsolation: rng.IntN(2) == 0}
		shared := list()
		for i := range []int{0, 1, 3, 40, 300}[round%5] {
			c := Client{ID: fmt.Sprintf("%x", i+1), Filter: rng.IntN(3) > 0}
			for range 1 + rng.IntN(2) {
				p := addr(rng.IntN(2) == 0)
				if rng.IntN(4) == 0 {
					c.Sources = append(c.Sources, prefix(p, 14))
				} else {
					c.Sources = append(c.Sources, netip.PrefixFrom(p, p.BitLen()))
				}
			}
			for range rng.IntN(4) {
				c.Within = append(c.Within, [][]Rule{shared, list()}[rng.IntN(2)])
			}
			if rng.IntN(4) == 0 {
				c.HostDNS = append(c.HostDNS, addr(rng.IntN(2) == 0))
			}
			s.Clients = append(s.Clients, c)
		}
		// WireGuard gives a network to one client only.
		have := map[netip.Prefix]bool{}
		var known []netip.Addr
		for i := range s.Clients {
			c := &s.Clients[i]
			c.Sources = slices.DeleteFunc(c.Sources, func(p netip.Prefix) bool {
				twice := have[p]
				have[p] = true
				return twice
			})
			known = append(known, c.HostDNS...)
			for _, p := range c.Sources {
				known = append(known, p.Addr())
			}
		}
		chains := map[bool][]gChain{false: s.guard(false), true: s.guard(true)}
		for range 300 {
			v6 := rng.IntN(2) == 0
			f := flow{hook: pick([]string{guardForward, guardForward, guardInput, guardOutput}), src: addr(v6),
				conn: connState(rng.IntN(5)), midStart: rng.IntN(2) == 0}
			f.packet = packet{dst: addr(v6), proto: pick([]string{"tcp", "udp", "icmp", "gre"})}
			if f.proto == "tcp" || f.proto == "udp" {
				f.port, f.sport = 50+rng.IntN(8), 50+rng.IntN(8)
			}
			for range 2 {
				if len(known) > 0 && rng.IntN(2) == 0 {
					if a := known[rng.IntN(len(known))]; a.Is6() == v6 {
						if rng.IntN(2) == 0 {
							f.src = a
						} else {
							f.dst = a
						}
					}
				}
			}
			f.in = f.hook == guardInput || f.hook == guardForward && rng.IntN(3) > 0
			f.out = f.hook == guardOutput || f.hook == guardForward && (!f.in || rng.IntN(2) == 0)
			if f.conn == midStream { // of a rule, not of a packet
				f.conn = anyConn
			}
			if f.conn == errorOf {
				f.proto, f.port, f.sport = "icmp", 0, 0
			}
			got, _, depth := evaluate(t, chains[v6], f)
			if want := s.want(f); got != want {
				t.Fatalf("round %d: %+v passes: %t, want %t; from %+v, to %+v, isolation %t", round, f, got, want, s.clientAt(f.src), s.clientAt(f.dst), s.ClientIsolation)
			}
			if depth > maxDepth+3 {
				t.Fatalf("%d chains deep", depth)
			}
			if got {
				passed++
			} else {
				dropped++
			}
		}
	}
	if passed < 10000 || dropped < 10000 {
		t.Errorf("%d passed, %d dropped", passed, dropped)
	}
}

func manyClients(n int, own func(i int) []Rule, group []Rule) *Spec {
	s := &Spec{Interface: "wg0", ClientIsolation: true}
	a := netip.MustParseAddr("10.8.0.2")
	for i := range n {
		c := Client{ID: fmt.Sprintf("%x", i+1), Sources: []netip.Prefix{netip.PrefixFrom(a, 32)}, Filter: true, HostDNS: []netip.Addr{netip.MustParseAddr("10.8.0.1")}}
		if own != nil {
			c.Within = append(c.Within, own(i))
		}
		c.Within = append(c.Within, group)
		s.Clients = append(s.Clients, c)
		a = a.Next()
	}
	return s
}

// A packet is compared with few rules, however many clients there are.
func TestGuardIsShort(t *testing.T) {
	s := manyClients(4000, nil, parseRules(t, "192.168.1.10 tcp 443"))
	chains := s.guard(false)
	most := 0
	for i := range s.Clients {
		f := flow{hook: guardForward, in: true, src: s.Clients[i].Sources[0].Addr(), packet: packet{dst: netip.MustParseAddr("192.168.1.10"), proto: "tcp", port: 443}}
		ok, n, _ := evaluate(t, chains, f)
		if !ok {
			t.Fatalf("client %d is blocked", i)
		}
		most = max(most, n)
	}
	if most > 70 {
		t.Errorf("a packet is compared with up to %d rules", most)
	}
}

// The lists of the clients are there once, and those a client has add up.
func TestGuardSharesLists(t *testing.T) {
	var group []Rule
	for i := range 500 {
		group = append(group, parseRules(t, fmt.Sprintf("192.168.1.10 tcp %d", i+1))...)
	}
	own := parseRules(t, "192.168.0.0/16", "10.0.0.0/8")
	count := func(s *Spec) (rules int) {
		for _, c := range s.guard(false) {
			if strings.HasPrefix(c.name, guardAllow) {
				rules += len(c.rules)
			}
		}
		return rules
	}
	// Lists that say the same are the same, also when they are copies.
	if n := count(manyClients(300, func(int) []Rule { return slices.Clone(own) }, group)); n != 501+3+4 {
		t.Errorf("%d rules for 300 clients with the same lists", n)
	}
	different := func(i int) []Rule {
		return append(slices.Clone(own), parseRules(t, fmt.Sprintf("10.1.%d.%d", i/256, i%256))...)
	}
	if n := count(manyClients(300, different, group)); n != 501+300*(4+4) {
		t.Errorf("%d rules for 300 clients with rules of their own", n)
	}
}

// Whatever networks clients have, chains do not nest deeper than the
// kernel takes.
func TestLookupDepth(t *testing.T) {
	base := netip.MustParseAddr("2001:db8::")
	var leaves []leaf
	for bits := 33; bits <= 128; bits++ { // each next to the one before
		a := base.As16()
		a[(bits-1)/8] |= 0x80 >> ((bits - 1) % 8)
		leaves = append(leaves, leaf{netip.PrefixFrom(netip.AddrFrom16(a), bits), fmt.Sprintf("C%d", bits), "a"})
	}
	chains := lookup("X-", false, leaves, "")
	level := map[string]int{"X-0": 1}
	deepest := 0
	for _, c := range chains { // each comes after the one that leads to it
		deepest = max(deepest, level[c.name])
		for _, r := range c.rules {
			level[r.chain] = level[c.name] + 1
		}
	}
	if deepest != maxDepth {
		t.Errorf("%d chains deep", deepest)
	}
	for _, l := range leaves {
		if level[l.chain] == 0 {
			t.Errorf("%s is not found", l.prefix)
		}
		out := append(slices.Clone(chains), gChain{l.chain, []gRule{{verdict: drop}}})
		for _, o := range leaves {
			if o.chain != l.chain {
				out = append(out, gChain{o.chain, nil})
			}
		}
		if ok, _, _ := evaluate(t, append(out, gChain{guardForward, []gRule{{verdict: goTo, chain: "X-0"}}}), flow{hook: guardForward, src: l.prefix.Addr()}); ok {
			t.Errorf("%s leads elsewhere", l.prefix)
		}
	}
}

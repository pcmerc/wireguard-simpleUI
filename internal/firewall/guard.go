package firewall

import (
	"cmp"
	"fmt"
	"math/bits"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// The guard is what restricts clients, as chains of rules that both backends
// render. It only ever drops packets or lets them through to the rules of
// others, and it runs before those: nothing else on the host, such as the
// rules of Docker, can let through what it drops, and it does not let
// through what others drop.

// verdict is what happens to a packet that a rule matches.
type verdict int

const (
	drop verdict = iota
	pass         // back to where the last jump was, as at the end of a chain
	jump         // to the chain to, and back
	goTo         // to the chain to, whose end is the end of this one
)

// connState is what a rule asks of the connection of a packet.
type connState int

const (
	anyConn connState = iota
	// newConn is a connection that is not known yet.
	newConn
	// midStream is such a one that does not begin with a TCP SYN: part of a
	// connection that is no longer known.
	midStream
	// answer is an established connection that the other side opened.
	answer
	// opensToo is such a one that begins with a TCP SYN from here as well, as
	// no answer does.
	opensToo
	// errorOf is an ICMP error about a connection that is known.
	errorOf
)

// gRule is a rule of the guard; what is not set matches everything.
type gRule struct {
	notIn, out bool // does not come from the interface; leaves by it
	astray     bool // the host reaches the sender by another interface
	conn       connState
	src, dst   netip.Prefix
	// The connection was opened from here, or is answered from here.
	opener, answerer netip.Prefix
	proto            string
	from, to         int  // destination ports; to is 0 for a single one
	back             bool // they are the ports it comes from
	verdict          verdict
	chain            string // for jump and goTo
	client           string // whom it is about
}

type gChain struct {
	name  string
	rules []gRule
}

// Chains of the guard. guardForward, guardInput and guardOutput see the
// packets the host forwards, receives and sends, and guardArrive those that
// arrive, before it is known which they are.
const (
	guardForward = "FORWARD"
	guardInput   = "INPUT"
	guardOutput  = "OUTPUT"
	guardArrive  = "PREROUTING"

	guardFrom   = "FROM-"  // finds the client that sent a packet
	guardAllow  = "ALLOW-" // what clients may reach
	guardTo     = "TO-"    // finds the client an answer is for
	guardBack   = "BACK-"  // answers from what clients may reach
	guardLost   = "LOST-"  // finds the client of a lost connection
	guardStray  = "STRAY-" // finds the network of a client that seems to be the sender
	guardAstray = "ASTRAY" // from a client, but not by the interface
	guardError  = "ERROR-" // finds the client that sent an ICMP error
	guardParty  = "PARTY-" // errors about the connections of a client
	guardNone   = "NONE"   // nothing passes
	guardOthers = "OTHERS" // from a client that is not restricted
	guardOpen   = "OPEN"   // everything passes
)

// guard returns the chains that restrict the clients of s, for one address
// family. The four for the hooks come first; one may be empty, and no
// other is, as nftables has no empty chains.
func (s *Spec) guard(v6 bool) []gChain {
	allow, back := newLists(v6, false), newLists(v6, true)
	var from, to, lost, stray []leaf
	for _, c := range s.Clients {
		if !c.Filter {
			continue
		}
		for _, src := range c.Sources {
			if src.Addr().Is6() != v6 {
				continue
			}
			from = append(from, leaf{prefix: src.Masked(), chain: allow.client(c.Within, c.HostDNS), client: c.ID})
			lost = append(lost, leaf{prefix: src.Masked(), chain: guardNone, client: c.ID})
			if !slices.ContainsFunc(s.Networks, func(n netip.Prefix) bool { return n.Bits() <= src.Bits() && n.Contains(src.Addr()) }) {
				stray = append(stray, leaf{prefix: src.Masked(), chain: guardAstray, client: c.ID})
			}
			if s.ClientIsolation {
				to = append(to, leaf{prefix: src.Masked(), chain: back.client(c.Within, nil), client: c.ID})
			}
		}
	}
	filtered := len(from) > 0
	for _, n := range s.Networks {
		if n.Addr().Is6() == v6 {
			stray = append(stray, leaf{prefix: n.Masked(), chain: guardAstray})
		}
	}
	others := ""
	if s.ClientIsolation {
		others = guardOthers
	}
	// A client that is not restricted may have an address in a network of
	// one that is: that is no reason to restrict it.
	inside := s.inside(v6)
	for _, l := range inside {
		lost = append(lost, l)
		if s.ClientIsolation {
			to = append(to, leaf{prefix: l.prefix, chain: guardNone, client: l.client})
			l.chain = guardOthers
		}
		from = append(from, l)
	}
	errors, parties := s.errors(v6, inside)
	wrong := gRule{conn: errorOf, verdict: pass}
	if len(errors) > 0 {
		wrong.verdict, wrong.chain = goTo, guardError+"0"
	}
	forward, input, output, arrive := gChain{name: guardForward}, gChain{name: guardInput}, gChain{name: guardOutput}, gChain{name: guardArrive}
	add := func(c *gChain, rules ...gRule) { c.rules = append(c.rules, rules...) }

	if filtered && !s.anywhere {
		// What a client sends to who opened a connection to it passes. So
		// one is only opened by who can be the sender: not by a packet that
		// the client itself, or a friend, sends the server from outside in
		// the name of what it may not reach, nor by the tunnel from a network
		// that the friend has, but that the host reaches elsewhere. This
		// cannot be told when that is behind the same interface as the one
		// who sends it.
		add(&arrive, gRule{conn: newConn, astray: true, verdict: jump, chain: guardLost + "0"})
		// Nor does a client get past its rules by sending from outside, with
		// its address in the VPN, what it may not send by the interface; the
		// answers come that way. Its own answers may take another way.
		add(&arrive, gRule{conn: answer, verdict: pass}, gRule{notIn: true, verdict: goTo, chain: guardStray + "0"})
	}
	if filtered {
		// A client that lost access to a server cannot tell it to close
		// their connection, but can make this host forget it, with a RST.
		// When the server then goes on sending, that must not count as a
		// new connection towards the client, whose answers would pass. With
		// SCTP the first packet does not tell, so only the client can open
		// an association.
		for _, r := range []gRule{{out: true, conn: midStream}, {out: true, conn: newConn, proto: "sctp"}} {
			r.verdict, r.chain = jump, guardLost+"0"
			add(&forward, r)
			add(&output, r)
		}
	}
	if filtered || s.ClientIsolation {
		add(&forward, gRule{notIn: true, verdict: pass}, wrong)
		opens := gRule{conn: opensToo, verdict: goTo, chain: guardFrom + "0"}
		if filtered {
			add(&forward, opens)
			add(&input, gRule{notIn: true, verdict: pass}, wrong, opens)
		}
		if s.ClientIsolation {
			// Between clients, answers pass only from where the rules of
			// the one that opened the connection make an exception.
			answers := gRule{out: true, conn: answer, verdict: drop}
			if filtered {
				answers.verdict, answers.chain = goTo, guardTo+"0"
			}
			add(&forward, answers)
		}
		// Every packet a filtered client sends on a connection it opened
		// is checked, not only the first one: when its rules change, they
		// hold for the connections it has open too. Its answers on
		// connections opened to it pass, as opening them is not restricted.
		add(&forward, gRule{conn: answer, verdict: pass})
		if filtered {
			add(&forward, gRule{verdict: goTo, chain: guardFrom + "0"})
		} else {
			add(&forward, gRule{out: true, verdict: drop})
		}
	}
	if filtered {
		// Filtered clients reach the host itself only as their rules allow
		// (plus DNS on its addresses they use as resolvers).
		add(&input, gRule{conn: answer, verdict: pass}, gRule{verdict: goTo, chain: guardFrom + "0"})
	}

	out := []gChain{forward, input, output, arrive}
	if len(errors) > 0 {
		out = append(out, lookup(guardError, false, errors, "")...)
		out = append(out, parties...)
	}
	if !filtered {
		return out
	}
	out = append(out, lookup(guardFrom, false, from, others)...)
	out = append(out, allow.chains...)
	out = append(out, lookup(guardLost, true, lost, "")...)
	out = append(out, gChain{guardNone, []gRule{{verdict: drop}}})
	if len(inside) > 0 {
		out = append(out, gChain{guardOpen, []gRule{{verdict: pass}}})
	}
	if !s.anywhere {
		out = append(out, lookup(guardStray, false, stray, "")...)
		out = append(out, gChain{guardAstray, []gRule{{astray: true, verdict: drop}}})
	}
	if s.ClientIsolation {
		out = append(out, gChain{guardOthers, []gRule{{out: true, verdict: drop}}})
		out = append(out, lookup(guardTo, true, to, guardNone)...)
		out = append(out, back.chains...)
	}
	return out
}

// errors returns the leaves for ICMP errors, and the chains they need. A
// client may send one only about a connection it is a party of, that is to
// say to one of its networks: these errors pass whatever its rules are, so
// others would be a way to reach, and to disturb, those it must not.
func (s *Spec) errors(v6 bool, inside []leaf) ([]leaf, []gChain) {
	var leaves []leaf
	var chains []gChain
	for _, c := range s.Clients {
		if !c.Filter && !s.ClientIsolation {
			continue
		}
		var nets []netip.Prefix
		for _, src := range c.Sources {
			if src.Addr().Is6() == v6 {
				nets = append(nets, src.Masked())
			}
		}
		if len(nets) == 1 && nets[0].IsSingleIP() {
			leaves = append(leaves, leaf{prefix: nets[0], client: c.ID, party: true})
			continue
		}
		if len(nets) == 0 {
			continue
		}
		// One of its networks may have the router that sends errors about
		// the hosts of another.
		chain := gChain{name: guardParty + strconv.Itoa(len(chains))}
		for _, n := range nets {
			chain.rules = append(chain.rules, gRule{opener: n, verdict: pass}, gRule{answerer: n, verdict: pass})
			leaves = append(leaves, leaf{prefix: n, chain: chain.name, client: c.ID})
		}
		chain.rules = append(chain.rules, gRule{verdict: drop})
		chains = append(chains, chain)
	}
	if !s.ClientIsolation { // else they are there already
		leaves = append(leaves, inside...)
	}
	return leaves, chains
}

// inside returns the addresses and networks of the clients that are not
// restricted and lie in a network of one that is.
func (s *Spec) inside(v6 bool) []leaf {
	wide := map[netip.Prefix]bool{}
	var lengths []int
	for _, c := range s.Clients {
		for _, src := range c.Sources {
			if c.Filter && src.Addr().Is6() == v6 && !src.IsSingleIP() {
				wide[src.Masked()] = true
				if !slices.Contains(lengths, src.Bits()) {
					lengths = append(lengths, src.Bits())
				}
			}
		}
	}
	var out []leaf
	for _, c := range s.Clients {
		for _, src := range c.Sources {
			if c.Filter || src.Addr().Is6() != v6 {
				continue
			}
			if slices.ContainsFunc(lengths, func(n int) bool { return n < src.Bits() && wide[netip.PrefixFrom(src.Addr(), n).Masked()] }) {
				out = append(out, leaf{prefix: src.Masked(), chain: guardOpen, client: c.ID})
			}
		}
	}
	return out
}

// restricts reports whether the guard has any rule, for one address family.
func (s *Spec) restricts(v6 bool) bool {
	return s.ClientIsolation || slices.ContainsFunc(s.Clients, func(c Client) bool {
		return c.Filter && slices.ContainsFunc(c.Sources, func(p netip.Prefix) bool { return p.Addr().Is6() == v6 })
	})
}

// lists makes the chains for what clients may reach or, with back, for the
// answers from there.
type lists struct {
	v6, back bool
	chains   []gChain
	names    map[string]string // what a chain allows -> its name
	known    map[*Rule]string  // the chain of a list, which clients share
}

func newLists(v6, back bool) *lists {
	return &lists{v6: v6, back: back, names: map[string]string{}, known: map[*Rule]string{}}
}

// chain adds a chain with rules, unless there is one for the same key.
func (g *lists) chain(key string, rules func() []gRule) string {
	name, ok := g.names[key]
	if !ok {
		name = guardAllow
		if g.back {
			name = guardBack
		}
		name += strconv.Itoa(len(g.names))
		g.names[key] = name
		g.chains = append(g.chains, gChain{name, rules()})
	}
	return name
}

// client returns the chain for what every list of within allows, and DNS on
// the resolvers. Each list is there once, however many clients share it
// (those of a group do), and a packet passes one after the other, so that
// the lists of a client add up and never multiply. Only a short one that is
// the client's only list is in one chain with the DNS: the time iptables
// takes grows with the number of chains.
func (g *lists) client(within [][]Rule, resolvers []netip.Addr) string {
	dns := dnsRules(resolvers, g.v6)
	if len(dns) == 0 && len(within) == 1 {
		return g.list(within[0])
	}
	allowDNS := func() (out []gRule) {
		for _, r := range dns {
			out = append(out, g.allow(r))
		}
		return out
	}
	if len(within) == 1 && len(within[0]) <= inlineRules {
		return g.chain(fmt.Sprint(dns, g.key(within[0])), func() []gRule { return append(allowDNS(), g.rules(within[0])...) })
	}
	var all []string
	for _, l := range within {
		all = append(all, g.list(l))
	}
	return g.chain(fmt.Sprint(dns, all), func() []gRule {
		out := allowDNS()
		for _, l := range all {
			out = append(out, gRule{verdict: jump, chain: l})
		}
		if len(all) == 0 {
			return append(out, gRule{verdict: drop})
		}
		out[len(out)-1].verdict = goTo
		return out
	})
}

// inlineRules is the longest list that is copied for the clients that have
// the same resolvers, instead of being a chain of its own.
const inlineRules = 16

// rules returns the rules that let through what a list allows, and drop
// everything else.
func (g *lists) rules(list []Rule) []gRule {
	out := make([]gRule, 0, len(list)+1)
	for _, r := range list {
		if r.Dest.Addr().Is6() == g.v6 {
			out = append(out, g.allow(r))
		}
	}
	return append(out, gRule{verdict: drop})
}

// list returns the chain with the rules of a list.
func (g *lists) list(list []Rule) string {
	if len(list) > 0 {
		if name, ok := g.known[&list[0]]; ok {
			return name
		}
	}
	name := g.chain(g.key(list), func() []gRule { return g.rules(list) })
	if len(list) > 0 {
		g.known[&list[0]] = name
	}
	return name
}

// key says what a list allows.
func (g *lists) key(list []Rule) string {
	var b strings.Builder
	b.WriteString("list")
	for _, r := range list {
		if r.Dest.Addr().Is6() == g.v6 {
			b.WriteString("\n" + r.String())
		}
	}
	return b.String()
}

func (g *lists) allow(r Rule) gRule {
	out := gRule{proto: r.Proto, from: r.PortFrom, to: r.PortTo, back: g.back, verdict: pass}
	if g.back {
		out.src = r.Dest.Masked()
	} else {
		out.dst = r.Dest.Masked()
	}
	return out
}

// leaf sends the packets of an address, or of a network, to a chain.
type leaf struct {
	prefix netip.Prefix
	chain  string
	client string
	// Instead of to a chain: only about its own connections, for an address.
	party bool
}

const (
	// nodeSize is how many prefixes a chain of lookup compares a packet
	// with, at most: with fewer the packets are faster, but there are more
	// chains, and the time iptables takes to load them grows with their
	// square.
	nodeSize = 32
	// maxDepth is how many of these chains a packet passes at most, enough
	// for any addresses. The kernel takes 16 in all, and the last one could
	// have any number of rules.
	maxDepth = 10
)

// lookup returns the chains, named by a number after name and starting with
// 0, that send a packet to the chain of the longest prefix that holds its
// source (or destination) address, and to otherwise when there is none ("":
// they end). A packet is compared with a few prefixes on each level, not
// with those of every client.
func lookup(name string, byDst bool, leaves []leaf, otherwise string) []gChain {
	leaves = slices.Clone(leaves)
	slices.SortStableFunc(leaves, func(a, b leaf) int {
		return cmp.Or(a.prefix.Addr().Compare(b.prefix.Addr()), cmp.Compare(a.prefix.Bits(), b.prefix.Bits()))
	})
	// WireGuard gives an address to one client only.
	leaves = slices.CompactFunc(leaves, func(a, b leaf) bool { return a.prefix == b.prefix })
	t := &tree{name: name, byDst: byDst}
	t.build(leaves, otherwise, 1)
	return t.chains
}

type tree struct {
	name   string
	byDst  bool
	chains []gChain
}

// build adds the chain for leaves, which are sorted, and returns its name.
func (t *tree) build(leaves []leaf, otherwise string, depth int) string {
	n := len(t.chains)
	name := t.name + strconv.Itoa(n)
	t.chains = append(t.chains, gChain{name: name})

	// The leaves are split in two again and again, always the largest
	// part, until what is left fits into chains of its own. Every split
	// uses up at least one bit of the addresses, so no set of them needs
	// many levels, whatever networks clients have.
	parts := [][]leaf{leaves}
	split := func(i int) {
		a, b := halves(parts[i])
		parts[i] = a
		parts = append(parts, b)
	}
	if len(leaves) <= nodeSize || depth == maxDepth {
		parts = parts[:0]
		for i := range leaves {
			parts = append(parts, leaves[i:i+1])
		}
	}
	for len(parts) < nodeSize {
		most := 0
		for i := range parts {
			if len(parts[i]) > len(parts[most]) {
				most = i
			}
		}
		if len(leaves) == 0 || len(parts[most]) <= nodeSize {
			break
		}
		split(most)
	}
	// Small parts need no chain when there is room for them here.
	for {
		least := -1
		for i := range parts {
			if len(parts[i]) > 1 && len(parts)+len(parts[i])-1 <= nodeSize && (least < 0 || len(parts[i]) < len(parts[least])) {
				least = i
			}
		}
		if least < 0 {
			break
		}
		for len(parts[least]) > 1 {
			split(least)
		}
	}

	var entries []leaf
	for _, p := range parts {
		if len(p) == 1 {
			entries = append(entries, p[0])
		}
	}
	single := entries
	for _, p := range parts {
		if len(p) < 2 {
			continue
		}
		whole, other, best := common(p), otherwise, -1
		for _, e := range single {
			if e.prefix.Bits() > best && e.prefix.Bits() <= whole.Bits() && e.prefix.Contains(whole.Addr()) {
				best, other = e.prefix.Bits(), e.chain
			}
		}
		entries = append(entries, leaf{prefix: whole, chain: t.build(p, other, depth+1)})
	}
	// The longest first, and a part before a client with the same prefix:
	// the first match decides.
	slices.SortStableFunc(entries, func(a, b leaf) int {
		part := func(l leaf) int {
			if l.client == "" {
				return 0
			}
			return 1
		}
		return cmp.Or(cmp.Compare(b.prefix.Bits(), a.prefix.Bits()), cmp.Compare(part(a), part(b)))
	})
	c := &t.chains[n]
	for _, e := range entries {
		if e.party {
			c.rules = append(c.rules,
				gRule{src: e.prefix, opener: e.prefix, verdict: pass, client: e.client},
				gRule{src: e.prefix, answerer: e.prefix, verdict: pass, client: e.client},
				gRule{src: e.prefix, verdict: drop, client: e.client})
			continue
		}
		r := gRule{src: e.prefix, verdict: goTo, chain: e.chain, client: e.client}
		if t.byDst {
			r.src, r.dst = netip.Prefix{}, e.prefix
		}
		c.rules = append(c.rules, r)
	}
	if otherwise != "" {
		c.rules = append(c.rules, gRule{verdict: goTo, chain: otherwise})
	}
	return name
}

// halves splits leaves, which are sorted and at least two, by the first bit
// they differ in, or takes the one out that holds all the others.
func halves(leaves []leaf) (a, b []leaf) {
	whole := common(leaves)
	if leaves[0].prefix == whole {
		return leaves[1:], leaves[:1]
	}
	n := whole.Bits()
	i, _ := slices.BinarySearchFunc(leaves, 1, func(l leaf, want int) int {
		return int(l.prefix.Addr().AsSlice()[n/8]>>(7-n%8)&1) - want
	})
	return leaves[:i], leaves[i:]
}

// common returns the longest prefix that holds every one of leaves, which
// are sorted.
func common(leaves []leaf) netip.Prefix {
	first, last := leaves[0].prefix, leaves[len(leaves)-1].prefix
	a, b := first.Addr().AsSlice(), last.Addr().AsSlice()
	n := 0
	for i := range a {
		if x := a[i] ^ b[i]; x != 0 {
			n += bits.LeadingZeros8(x)
			break
		}
		n += 8
	}
	// One that is shorter than what the addresses have in common is the
	// first: it begins with the lowest address.
	return netip.PrefixFrom(first.Addr(), min(n, first.Bits(), last.Bits())).Masked()
}

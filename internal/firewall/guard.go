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
	// errorOf is an ICMP error about a connection that is known.
	errorOf
)

// gRule is a rule of the guard; what is not set matches everything.
type gRule struct {
	notIn, out bool // does not come from the interface; leaves by it
	conn       connState
	src, dst   netip.Prefix
	proto      string
	from, to   int  // destination ports; to is 0 for a single one
	back       bool // they are the ports it comes from
	verdict    verdict
	chain      string // for jump and goTo
	client     string // whom it is about
}

type gChain struct {
	name  string
	rules []gRule
}

// Chains of the guard. guardForward, guardInput and guardOutput see the
// packets the host forwards, receives and sends.
const (
	guardForward = "FORWARD"
	guardInput   = "INPUT"
	guardOutput  = "OUTPUT"

	guardFrom   = "FROM-"  // finds the client that sent a packet
	guardAllow  = "ALLOW-" // what clients may reach
	guardTo     = "TO-"    // finds the client an answer is for
	guardBack   = "BACK-"  // answers from what clients may reach
	guardLost   = "LOST-"  // finds the client of a lost connection
	guardNone   = "NONE"   // nothing passes
	guardOthers = "OTHERS" // from a client that is not restricted
)

// guard returns the chains that restrict the clients of s, for one address
// family. The three for the hooks come first; one may be empty.
func (s *Spec) guard(v6 bool) []gChain {
	allow, back := newLists(v6, false), newLists(v6, true)
	var from, to, lost []leaf
	for _, c := range s.Clients {
		if !c.Filter {
			continue
		}
		for _, src := range c.Sources {
			if src.Addr().Is6() != v6 {
				continue
			}
			from = append(from, leaf{src.Masked(), allow.client(c.Within, c.HostDNS), c.ID})
			lost = append(lost, leaf{src.Masked(), guardNone, c.ID})
			if s.ClientIsolation {
				to = append(to, leaf{src.Masked(), back.client(c.Within, nil), c.ID})
			}
		}
	}
	filtered := len(from) > 0
	forward, input, output := gChain{name: guardForward}, gChain{name: guardInput}, gChain{name: guardOutput}
	add := func(c *gChain, rules ...gRule) { c.rules = append(c.rules, rules...) }

	if filtered {
		// A client that lost access to a server cannot tell it to close
		// their connection, but can make this host forget it, with a RST.
		// When the server then goes on sending, that must not count as a
		// new connection towards the client, whose answers would pass.
		r := gRule{out: true, conn: midStream, verdict: jump, chain: guardLost + "0"}
		add(&forward, r)
		add(&output, r)
	}
	if filtered || s.ClientIsolation {
		add(&forward, gRule{notIn: true, verdict: pass}, gRule{conn: errorOf, verdict: pass})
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
		add(&input, gRule{notIn: true, verdict: pass}, gRule{conn: errorOf, verdict: pass},
			gRule{conn: answer, verdict: pass}, gRule{verdict: goTo, chain: guardFrom + "0"})
	}

	out := []gChain{forward, input, output}
	if !filtered {
		return out
	}
	others := ""
	if s.ClientIsolation {
		others = guardOthers
	}
	out = append(out, lookup(guardFrom, false, from, others)...)
	out = append(out, allow.chains...)
	out = append(out, lookup(guardLost, true, lost, "")...)
	out = append(out, gChain{guardNone, []gRule{{verdict: drop}}})
	if s.ClientIsolation {
		out = append(out, gChain{guardOthers, []gRule{{out: true, verdict: drop}}})
		out = append(out, lookup(guardTo, true, to, guardNone)...)
		out = append(out, back.chains...)
	}
	return out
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
// the lists of a client add up and never multiply.
func (g *lists) client(within [][]Rule, resolvers []netip.Addr) string {
	var all []string
	for _, l := range within {
		all = append(all, g.list(l))
	}
	dns := dnsRules(resolvers, g.v6)
	if len(dns) == 0 && len(all) == 1 {
		return all[0]
	}
	return g.chain(fmt.Sprint(dns, all), func() []gRule {
		var out []gRule
		for _, r := range dns {
			out = append(out, g.allow(r))
		}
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

// list returns the chain that lets through what a list allows, and drops
// everything else.
func (g *lists) list(list []Rule) string {
	if len(list) > 0 {
		if name, ok := g.known[&list[0]]; ok {
			return name
		}
	}
	rules := make([]gRule, 0, len(list)+1)
	var key strings.Builder
	key.WriteString("list")
	for _, r := range list {
		if r.Dest.Addr().Is6() == g.v6 {
			rules = append(rules, g.allow(r))
			key.WriteString("\n" + r.String())
		}
	}
	name := g.chain(key.String(), func() []gRule { return append(rules, gRule{verdict: drop}) })
	if len(list) > 0 {
		g.known[&list[0]] = name
	}
	return name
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
}

const (
	// nodeSize is how many rules a chain of lookup may have before it is
	// split.
	nodeSize = 16
	// maxDepth is how many chains a packet passes at most, enough for any
	// IPv4 addresses. The kernel takes 16 in all, and the last one can
	// have any number of rules.
	maxDepth = 8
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
	var entries, wide []leaf
	if len(leaves) <= nodeSize || depth == maxDepth {
		wide = slices.Clone(leaves)
	} else {
		// Of more leaves than that, no prefix they all have in common is
		// within 4 bits of the longest one.
		width := commonBits(leaves) + 4
		var branches [][]leaf
		for _, l := range leaves {
			if l.prefix.Bits() < width {
				wide = append(wide, l)
			} else if i := len(branches) - 1; i >= 0 && branch(branches[i][0], width).Contains(l.prefix.Addr()) {
				branches[i] = append(branches[i], l)
			} else {
				branches = append(branches, []leaf{l})
			}
		}
		for _, b := range branches {
			if len(b) == 1 {
				entries = append(entries, b[0])
				continue
			}
			p, other := branch(b[0], width), otherwise
			best := -1
			for _, w := range wide {
				if w.prefix.Bits() > best && w.prefix.Contains(p.Addr()) {
					best, other = w.prefix.Bits(), w.chain
				}
			}
			entries = append(entries, leaf{prefix: p, chain: t.build(b, other, depth+1)})
		}
	}
	// The longest first; within a node the first match decides.
	slices.SortStableFunc(wide, func(a, b leaf) int { return cmp.Compare(b.prefix.Bits(), a.prefix.Bits()) })
	c := &t.chains[n]
	for _, e := range append(entries, wide...) {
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

func branch(l leaf, width int) netip.Prefix {
	return netip.PrefixFrom(l.prefix.Addr(), width).Masked()
}

// commonBits returns the length of the longest prefix that holds every one
// of leaves, which are sorted.
func commonBits(leaves []leaf) int {
	first, last := leaves[0].prefix.Addr().AsSlice(), leaves[len(leaves)-1].prefix.Addr().AsSlice()
	n := 0
	for i := range first {
		if x := first[i] ^ last[i]; x != 0 {
			n += bits.LeadingZeros8(x)
			break
		}
		n += 8
	}
	for _, l := range leaves {
		n = min(n, l.prefix.Bits())
	}
	return n
}

package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// modelKernel answers the firewall commands like a kernel with the tables it
// has, and fails some of them.
type modelKernel struct {
	r     *rand.Rand
	fail  float64
	v6    bool                         // ip6tables works
	blind bool                         // it cannot tell by which interface a sender is reached
	guard map[string]*firewall.Spec    // "nft", "iptables", "ip6tables" -> whose guard is loaded
	marks map[string]map[string]string // tool -> table -> mark
	specs map[string]*firewall.Spec    // by mark
	trace []string
}

func (k *modelKernel) log(f string, a ...any) { k.trace = append(k.trace, fmt.Sprintf(f, a...)) }

func modelMark(s string) string {
	for _, p := range []string{":WGSUI-MARK-", `comment "wgsui-mark-`} {
		if _, rest, ok := strings.Cut(s, p); ok {
			return rest[:16]
		}
	}
	return ""
}

func (k *modelKernel) load(tool, table, mark string) {
	if k.marks[tool] == nil {
		k.marks[tool] = map[string]string{}
	}
	k.marks[tool][table] = mark
	if table == "mangle" || table == "nft" {
		k.guard[tool] = k.specs[mark]
	}
}

func (k *modelKernel) clear(tool string) { delete(k.marks, tool); delete(k.guard, tool) }

func (k *modelKernel) run(_ context.Context, stdin, name string, args ...string) (string, error) {
	if forLimits(stdin, args) {
		return "", errors.New("no speed limits")
	}
	oops := func() error {
		if k.r.Float64() >= k.fail {
			return nil
		}
		k.log("  FAIL %s %s", name, strings.Join(args, " "))
		if k.r.IntN(2) == 0 {
			return fmt.Errorf("%s did not finish: %w", name, context.DeadlineExceeded)
		}
		return errors.New("exit status 1")
	}
	line := strings.Join(args, " ")
	if strings.Contains(stdin, "WGSUI-TRY") || strings.HasPrefix(line, "-c ") { // changes nothing
		if k.blind {
			return "", errors.New("no such match")
		}
		return "", oops()
	}
	if k.blind && (strings.Contains(stdin, "-m rpfilter") || strings.Contains(stdin, "fib saddr")) {
		return "", errors.New("no such match")
	}
	if name == "nft" {
		if err := oops(); err != nil {
			if stdin != "" && k.r.IntN(2) == 0 { // killed after it was done
				if m := modelMark(stdin); m != "" {
					k.load("nft", "nft", m)
				}
			}
			return "", err
		}
		switch {
		case stdin == "":
			if m := k.marks["nft"]["nft"]; m != "" {
				return `comment "wgsui-mark-` + m + `"`, nil
			} else if strings.HasPrefix(line, "list") {
				return "", errors.New("no such table")
			}
			return "", nil
		case modelMark(stdin) != "":
			k.load("nft", "nft", modelMark(stdin))
		default:
			k.clear("nft")
		}
		return "", nil
	}
	tool := strings.TrimSuffix(strings.TrimSuffix(name, "-restore"), "-save")
	if tool == "ip6tables" && !k.v6 {
		return "", errors.New("no IPv6")
	}
	if strings.HasSuffix(name, "-save") {
		if err := oops(); err != nil {
			return "", err
		}
		if len(k.marks[tool]) > 0 {
			return "\n:WGSUI-X", nil
		}
		return "", nil
	}
	if stdin != "" {
		if !strings.Contains(stdin, ":WGSUI-") { // removes chains
			if err := oops(); err != nil {
				return "", err
			}
			if len(k.marks[tool]) > 0 && k.marks[tool]["jumpless"] != "" {
				k.clear(tool)
			}
			return "", nil
		}
		for _, table := range []string{"mangle", "filter", "nat"} {
			if _, t, ok := strings.Cut("\n"+stdin, "\n*"+table+"\n"); ok {
				if err := oops(); err != nil {
					return "", err
				}
				k.load(tool, table, modelMark(t))
			}
		}
		if k.r.Float64() < k.fail/2 {
			k.log("  FAIL %s killed at the end", name)
			return "", fmt.Errorf("killed: %w", context.DeadlineExceeded)
		}
		return "", nil
	}
	if err := oops(); err != nil {
		return "", err
	}
	table := args[slices.Index(args, "-t")+1]
	switch {
	case strings.Contains(line, " -D "):
		if table == "mangle" && k.marks[tool]["mangle"] != "" {
			k.clear(tool)
			return "", nil
		}
		return "", errors.New("absent")
	case strings.Contains(line, " -C "):
		if k.marks[tool][table] == "" {
			return "", errors.New("absent")
		}
	case strings.HasSuffix(line, "-S FORWARD"):
		return "", nil
	case strings.Contains(line, " -S"):
		if m := k.marks[tool][table]; m != "" {
			return "-A WGSUI-X -j WGSUI-MARK-" + m + "\n", nil
		}
	}
	return "", nil
}

// sameIn is Equal as far as the rules of one address family go.
func sameIn(c, o firewall.Client, v6 bool) bool {
	only := func(c firewall.Client) firewall.Client {
		c.Sources = slices.DeleteFunc(slices.Clone(c.Sources), func(p netip.Prefix) bool { return p.Addr().Is6() != v6 })
		return c
	}
	return only(c).Equal(only(o))
}

// share reports whether the clients have an address of a family in common.
func share(c, o firewall.Client, v6 bool) bool {
	return slices.ContainsFunc(c.Sources, func(p netip.Prefix) bool {
		return p.Addr().Is6() == v6 && slices.ContainsFunc(o.Sources, p.Overlaps)
	})
}

// Random changes on a model of the kernel's tables, with commands that fail at
// any point, and a host that removes the rules or loads a copy of earlier
// ones: after every change, each connected client has the rules it needs in
// force, for each address family it has, and no others: also one with a
// network that has the addresses of the rest.
func TestApplierModel(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.DiscardHandler)
	const rounds = 200
	found := map[string]int{}
	keys := make([]string, 5)
	for i := range keys {
		kp, _ := wg.GenerateKeyPair()
		keys[i] = kp.Public
	}
	server, _ := wg.GenerateKeyPair()
	for seed := range rounds {
		r := rand.New(rand.NewPCG(uint64(seed), 7))
		dev, _ := wg.NewDevice("mock", "wg0", filepath.Join(t.TempDir(), "run"), false, log)
		k := &modelKernel{r: r, v6: r.IntN(3) > 0, blind: r.IntN(4) == 0, guard: map[string]*firewall.Spec{}, marks: map[string]map[string]string{}, specs: map[string]*firewall.Spec{}}
		a := &Applier{Device: dev, Firewall: firewall.NewManager(k.run, log)}
		serverV6 := r.IntN(2) == 0
		both := r.IntN(3) == 0 // backends change
		wide := r.IntN(2) == 0
		var want *firewall.Spec
		var plan *Plan
		type saved struct {
			tool  string
			marks map[string]string
			guard *firewall.Spec
		}
		var copies []saved
		check := func(when string) {
			ps, _ := dev.Peers(ctx)
			for i, key := range keys {
				if !slices.ContainsFunc(ps, func(p wg.PeerStat) bool { return p.PublicKey == key }) {
					continue
				}
				j := slices.IndexFunc(want.Clients, func(c firewall.Client) bool { return c.ID == fmt.Sprintf("a%d", i) })
				if j < 0 {
					found[when+": connected though not wanted"]++
					continue
				}
				c := want.Clients[j]
				if !c.Filter && !want.ClientIsolation {
					continue
				}
				for _, v6 := range []bool{false, true} {
					if !slices.ContainsFunc(c.Sources, func(p netip.Prefix) bool { return p.Addr().Is6() == v6 }) {
						continue
					}
					ok := false
					for _, g := range []*firewall.Spec{k.guard["nft"], k.guard[map[bool]string{false: "iptables", true: "ip6tables"}[v6]]} {
						ok = ok || g != nil && (g.ClientIsolation || !want.ClientIsolation) &&
							slices.ContainsFunc(g.Clients, func(o firewall.Client) bool { return sameIn(c, o, v6) }) &&
							!slices.ContainsFunc(g.Clients, func(o firewall.Client) bool { return o.ID != c.ID && share(c, o, v6) })
					}
					if !ok {
						what := fmt.Sprintf("%s: connected without its rules (server IPv6 %t, ip6tables works %t, backends change %t)", when, serverV6, k.v6, both)
						if found[what]++; found[what] == 1 {
							t.Errorf("seed %d, client %s, IPv6 %t: %s\n%s", seed, c.ID, v6, what, strings.Join(k.trace, "\n"))
						}
					}
				}
			}
		}
		for range 12 {
			k.fail = []float64{0, 0, 0.05, 0.3}[r.IntN(4)]
			switch n := r.IntN(11); {
			case want == nil || n < 5:
				p := &Plan{Networks: []netip.Prefix{netip.MustParsePrefix("10.8.0.1/24")}, Backend: firewall.BackendIPTables}
				if serverV6 {
					p.Networks = append(p.Networks, netip.MustParsePrefix("fd00::1/64"))
				}
				if both && r.IntN(2) == 0 {
					p.Backend = firewall.BackendNFTables
				}
				p.Device.ListenPort = 51820
				p.Spec = &firewall.Spec{ListenPort: 51820, Networks: maskAll(p.Networks), ClientIsolation: r.IntN(4) == 0}
				desc := fmt.Sprintf("Apply %s isolation=%t", p.Backend, p.Spec.ClientIsolation)
				for i, key := range keys {
					if r.IntN(4) == 0 {
						continue
					}
					src := []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 8, 0, byte(i + 2)}), 32)}
					if i >= 3 || i == 2 && r.IntN(2) == 0 { // some have IPv6
						src = append(src, netip.MustParsePrefix(fmt.Sprintf("fd9%d::/64", i)))
					}
					if i == 0 && wide {
						src = append(src, netip.MustParsePrefix("10.8.0.0/28"), netip.MustParsePrefix("fd92::/14"))
					}
					c := firewall.Client{ID: fmt.Sprintf("a%d", i), Sources: src, Filter: r.IntN(3) > 0}
					port := 0
					if c.Filter {
						port = 1 + r.IntN(2)
						c.Within = [][]firewall.Rule{{{Dest: netip.MustParsePrefix("192.0.2.1/32"), Proto: "tcp", PortFrom: port}, {Dest: netip.MustParsePrefix("2001:db8::1/128"), Proto: "tcp", PortFrom: port}}}
					}
					desc += fmt.Sprintf(" a%d(filter=%t port=%d v6=%t)", i, c.Filter, port, len(src) > 1)
					p.Spec.Clients = append(p.Spec.Clients, c)
					p.Device.Peers = append(p.Device.Peers, wg.ServerPeer{PublicKey: key, AllowedIPs: src})
					p.PeerIDs = append(p.PeerIDs, c.ID)
				}
				p.separate(log)
				want, plan = p.Spec, p
				// Every spec that Apply can render, by its mark.
				for bits := 0; bits < 1<<len(want.Clients); bits++ {
					s := *want
					s.Interface, s.Clients = "wg0", nil
					for i, c := range want.Clients {
						if bits>>i&1 == 1 {
							s.Clients = append(s.Clients, c)
						}
					}
					for _, anywhere := range []bool{false, true} {
						as := s.AsAnywhere(anywhere)
						_, m := firewall.RenderNFTables(as)
						k.specs[m] = &s
						for _, v6 := range []bool{false, true} {
							_, m := firewall.RenderIPTables(as, v6, nil)
							if old := k.specs[m]; old == nil || len(old.Clients) < len(s.Clients) {
								k.specs[m] = &s
							}
						}
					}
				}
				k.log("%s", desc)
				err := a.Apply(ctx, p, server.Private)
				k.log("  -> %v", err)
				check("after Apply")
			case n < 7:
				k.log("RestoreRules")
				gone, err := a.RestoreRules(ctx)
				k.log("  -> gone=%t %v", gone, err)
				if k.fail == 0 {
					check("after RestoreRules")
				}
			case n < 8:
				k.log("KeepPeers")
				keep := slices.DeleteFunc(slices.Clone(plan.Device.Peers), func(wg.ServerPeer) bool { return r.IntN(3) == 0 })
				if err := a.KeepPeers(ctx, keep); err != nil {
					t.Fatal(err)
				}
				check("after KeepPeers")
			case n < 9:
				for tool, m := range k.marks {
					copies = append(copies, saved{tool, maps.Clone(m), k.guard[tool]})
				}
			case n < 10 && len(copies) > 0:
				c := copies[r.IntN(len(copies))]
				k.log("the host loads a copy of %s", c.tool)
				k.marks[c.tool], k.guard[c.tool] = maps.Clone(c.marks), c.guard
				k.fail = 0
				gone, err := a.RestoreRules(ctx)
				k.log("RestoreRules -> gone=%t %v", gone, err)
				check("after a copy and RestoreRules")
			default:
				tool := []string{"iptables", "ip6tables", "nft"}[r.IntN(3)]
				k.log("the host flushes %s", tool)
				k.clear(tool)
				k.fail = 0
				gone, err := a.RestoreRules(ctx)
				k.log("RestoreRules -> gone=%t %v", gone, err)
				check("after a flush and RestoreRules")
			}
		}
	}
	for _, w := range slices.Sorted(maps.Keys(found)) {
		t.Errorf("%d times: %s", found[w], w)
	}
}

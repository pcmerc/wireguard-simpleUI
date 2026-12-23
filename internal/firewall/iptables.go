package firewall

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// Chain names owned by wireguard-simpleUI.
const (
	chainForward = "WGSUI-FORWARD"
	chainInput   = "WGSUI-INPUT"
	chainPost    = "WGSUI-POSTROUTING"
	// chainAllow begins the names of the chains with what filtered clients
	// may reach; a number follows, from 0 without gaps.
	chainAllow = "WGSUI-ALLOW-"
)

// IPTables implements Backend with iptables-restore/ip6tables-restore.
// Each apply replaces the contents of the WGSUI-* chains atomically per
// table (--noflush keeps every other chain untouched) and makes sure a
// single jump rule exists in FORWARD, INPUT and POSTROUTING.
type IPTables struct {
	run Runner
}

func (*IPTables) Name() string { return BackendIPTables }

type family struct {
	bin, restore string
	v6           bool
}

var (
	fam4 = family{bin: "iptables", restore: "iptables-restore", v6: false}
	fam6 = family{bin: "ip6tables", restore: "ip6tables-restore", v6: true}
)

func (b *IPTables) Apply(ctx context.Context, s *Spec) error {
	if err := s.Validate(); err != nil {
		return err
	}
	lists, _ := s.allowLists()
	for _, f := range []family{fam4, fam6} {
		script := RenderIPTables(s, f.v6)
		if _, err := b.run(ctx, script, f.restore, "-w", "--noflush"); err != nil {
			if f.v6 {
				// IPv6 may be disabled on the host; only fail if IPv6 is in
				// use by the server or by any client (routed networks).
				if !s.usesIPv6() {
					continue
				}
			}
			return fmt.Errorf("firewall: %s: %w", f.restore, err)
		}
		hooks := []struct{ table, chain, target string }{
			{"filter", "FORWARD", chainForward},
			{"filter", "INPUT", chainInput},
			{"nat", "POSTROUTING", chainPost},
		}
		for _, h := range hooks {
			if _, err := b.run(ctx, "", f.bin, "-w", "-t", h.table, "-C", h.chain, "-j", h.target); err != nil {
				if _, err := b.run(ctx, "", f.bin, "-w", "-t", h.table, "-I", h.chain, "1", "-j", h.target); err != nil {
					return fmt.Errorf("firewall: insert %s jump: %w", h.chain, err)
				}
			}
		}
		b.removeAllowChains(ctx, f, len(lists))
	}
	return nil
}

// removeAllowChains removes the chains of allow lists from number n on,
// which nothing refers to any more. One that stays is not used.
func (b *IPTables) removeAllowChains(ctx context.Context, f family, n int) {
	out, err := b.run(ctx, "", f.bin, "-w", "-S")
	if err != nil {
		return
	}
	for line := range strings.Lines(out) {
		num, ok := strings.CutPrefix(strings.TrimSpace(line), "-N "+chainAllow)
		if i, err := strconv.Atoi(num); !ok || err != nil || i < n {
			continue
		}
		_, _ = b.run(ctx, "", f.bin, "-w", "-F", chainAllow+num)
		_, _ = b.run(ctx, "", f.bin, "-w", "-X", chainAllow+num)
	}
}

func (b *IPTables) Cleanup(ctx context.Context, _ string) error {
	for _, f := range []family{fam4, fam6} {
		for _, h := range []struct{ table, chain, target string }{
			{"filter", "FORWARD", chainForward},
			{"filter", "INPUT", chainInput},
			{"nat", "POSTROUTING", chainPost},
		} {
			for i := 0; i < 10; i++ { // remove duplicate jumps too
				if _, err := b.run(ctx, "", f.bin, "-w", "-t", h.table, "-D", h.chain, "-j", h.target); err != nil {
					break
				}
			}
			_, _ = b.run(ctx, "", f.bin, "-w", "-t", h.table, "-F", h.target)
			_, _ = b.run(ctx, "", f.bin, "-w", "-t", h.table, "-X", h.target)
		}
		b.removeAllowChains(ctx, f, 0)
	}
	return nil
}

// RenderIPTables renders the iptables-restore input for one address family.
func RenderIPTables(s *Spec, v6 bool) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	nets4, nets6 := split(s.Networks)
	nets := nets4
	if v6 {
		nets = nets6
	}
	icmp := "icmp"
	if v6 {
		icmp = "ipv6-icmp"
	}
	iface := s.Interface

	w("*filter")
	w(":%s - [0:0]", chainForward)
	w(":%s - [0:0]", chainInput)
	lists, listOf := s.allowLists()
	for i := range lists {
		w(":%s%d - [0:0]", chainAllow, i)
	}
	for i, l := range lists {
		for _, r := range l.rules(v6) {
			w("-A %s%d -d %s%s -j ACCEPT", chainAllow, i, r.Dest.Masked(), iptMatch(r, icmp))
		}
		w("-A %s%d -j DROP", chainAllow, i)
	}
	// Every packet a filtered client sends on a connection it opened is
	// checked, not only the first one: when its rules change, they hold for
	// the connections it has open too. Its answers on connections opened to
	// it pass, as opening them is not restricted.
	filtered := func(chain string) {
		w("-A %s -i %s -m conntrack --ctstate RELATED -j ACCEPT", chain, iface)
		w("-A %s -i %s -m conntrack --ctstate ESTABLISHED --ctdir REPLY -j ACCEPT", chain, iface)
		for i, c := range s.Clients {
			n, ok := listOf[i]
			if !ok {
				continue
			}
			src4, src6 := split(c.Sources)
			srcs := src4
			if v6 {
				srcs = src6
			}
			for _, src := range srcs {
				w("-A %s -i %s -s %s -m comment --comment wgsui-%s -j %s%d", chain, iface, src, c.ID, chainAllow, n)
			}
		}
	}
	if s.OpenListenPort && s.ListenPort > 0 {
		w("-A %s -p udp --dport %d -m comment --comment wgsui-listen -j ACCEPT", chainInput, s.ListenPort)
	}
	// Filtered clients reach the server itself only as their rules allow
	// (plus DNS on server addresses they use as resolvers).
	if s.hasFiltered() {
		filtered(chainInput)
		w("-A %s -i %s -m conntrack --ctstate ESTABLISHED -j ACCEPT", chainInput, iface)
	}
	// Return traffic for established flows.
	w("-A %s ! -i %s -o %s -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", chainForward, iface, iface)
	// Per-client filtering: allowed destinations, then drop.
	filtered(chainForward)
	if s.ClientIsolation {
		w("-A %s -i %s -o %s -j DROP", chainForward, iface, iface)
	}
	w("-A %s -i %s -j ACCEPT", chainForward, iface)
	w("COMMIT")

	w("*nat")
	w(":%s - [0:0]", chainPost)
	if s.NAT {
		for _, n := range nets {
			if s.WANInterface != "" {
				w("-A %s -s %s -o %s -j MASQUERADE", chainPost, n, s.WANInterface)
			} else {
				w("-A %s -s %s ! -o %s -j MASQUERADE", chainPost, n, iface)
			}
		}
	}
	w("COMMIT")
	return b.String()
}

func iptMatch(r Rule, icmp string) string {
	switch r.Proto {
	case "tcp", "udp":
		if r.PortFrom > 0 {
			return fmt.Sprintf(" -p %s --dport %s", r.Proto, r.portSpec(":"))
		}
		return " -p " + r.Proto
	case "icmp":
		return " -p " + icmp
	}
	return ""
}

package firewall

import (
	"context"
	"fmt"
	"strings"
)

// Chain names owned by wireguard-simpleUI.
const (
	chainForward = "WGSUI-FORWARD"
	chainInput   = "WGSUI-INPUT"
	chainPost    = "WGSUI-POSTROUTING"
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
	}
	return nil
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
	if s.OpenListenPort && s.ListenPort > 0 {
		w("-A %s -p udp --dport %d -m comment --comment wgsui-listen -j ACCEPT", chainInput, s.ListenPort)
	}
	// Filtered clients reach the server itself only as their rules allow
	// (plus DNS on server addresses they use as resolvers).
	if s.hasFiltered() {
		w("-A %s -i %s -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", chainInput, iface)
	}
	iptClientRules(w, s, chainInput, v6, icmp)
	// Return traffic for established flows.
	w("-A %s -o %s -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", chainForward, iface)
	w("-A %s -i %s -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", chainForward, iface)
	// Per-client filtering: allowed destinations, then drop.
	iptClientRules(w, s, chainForward, v6, icmp)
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

// iptClientRules writes the per-client allow rules followed by a drop.
func iptClientRules(w func(string, ...any), s *Spec, chain string, v6 bool, icmp string) {
	iface := s.Interface
	for _, c := range s.Clients {
		if !c.Filter {
			continue
		}
		src4, src6 := split(c.Sources)
		srcs := src4
		if v6 {
			srcs = src6
		}
		for _, src := range srcs {
			for _, r := range append(rulesFor(c.Allow, v6), c.dnsRules(v6)...) {
				w("-A %s -i %s -s %s -d %s%s -m comment --comment wgsui-%s -j ACCEPT",
					chain, iface, src, r.Dest.Masked(), iptMatch(r, icmp), c.ID)
			}
			w("-A %s -i %s -s %s -m comment --comment wgsui-%s -j DROP", chain, iface, src, c.ID)
		}
	}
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

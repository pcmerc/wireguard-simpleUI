package firewall

import (
	"context"
	"fmt"
	"strings"
)

// nftTable is the table owned by wireguard-simpleUI.
const nftTable = "wgsimpleui"

// nftAllow begins the names of the chains with what filtered clients may
// reach; a number follows.
const nftAllow = "allow"

// NFTables implements Backend by atomically replacing the "inet wgsimpleui"
// table with a single `nft -f -` transaction.
//
// Note: in nftables an accept verdict only ends evaluation of the current
// base chain. If another table (for example Docker's iptables-nft rules with
// a DROP policy) drops forwarded packets, the host must allow WireGuard
// traffic there too. Drop verdicts (client filtering, isolation) are final.
type NFTables struct {
	run Runner
}

func (*NFTables) Name() string { return BackendNFTables }

func (b *NFTables) Apply(ctx context.Context, s *Spec) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if _, err := b.run(ctx, RenderNFTables(s), "nft", "-f", "-"); err != nil {
		return fmt.Errorf("firewall: nft: %w", err)
	}
	return nil
}

func (b *NFTables) Cleanup(ctx context.Context, _ string) error {
	// "table ...; delete table ..." succeeds whether or not the table exists.
	_, err := b.run(ctx, "table inet "+nftTable+"\ndelete table inet "+nftTable+"\n", "nft", "-f", "-")
	return err
}

// RenderNFTables renders the complete nft script.
func RenderNFTables(s *Spec) string {
	var b strings.Builder
	w := func(indent int, format string, a ...any) {
		b.WriteString(strings.Repeat("\t", indent))
		fmt.Fprintf(&b, format+"\n", a...)
	}
	iface := quote(s.Interface)

	// Create-then-delete makes the replacement idempotent; the whole file
	// is applied as one atomic transaction.
	w(0, "table inet %s", nftTable)
	w(0, "delete table inet %s", nftTable)
	w(0, "table inet %s {", nftTable)

	lists, listOf := s.allowLists()
	for i, l := range lists {
		w(1, "chain %s%d {", nftAllow, i)
		for _, v6 := range []bool{false, true} {
			fam, icmp := "ip", "icmp"
			if v6 {
				fam, icmp = "ip6", "ipv6-icmp"
			}
			for _, r := range l.rules(v6) {
				w(2, "%s daddr %s%s accept", fam, r.Dest.Masked(), nftMatch(r, icmp))
			}
		}
		w(2, "drop")
		w(1, "}")
	}
	// Every packet a filtered client sends on a connection it opened is
	// checked, not only the first one: when its rules change, they hold for
	// the connections it has open too. Its answers on connections opened to
	// it pass, as opening them is not restricted.
	filtered := func() {
		w(2, "iifname %s ct state related accept", iface)
		w(2, "iifname %s ct state established ct direction reply accept", iface)
		for i, c := range s.Clients {
			n, ok := listOf[i]
			if !ok {
				continue
			}
			for _, src := range c.Sources {
				fam := "ip"
				if src.Addr().Is6() {
					fam = "ip6"
				}
				w(2, "iifname %s %s saddr %s jump %s%d comment \"wgsui-%s\"", iface, fam, src.Masked(), nftAllow, n, c.ID)
			}
		}
	}

	w(1, "chain input {")
	w(2, "type filter hook input priority filter; policy accept;")
	if s.OpenListenPort && s.ListenPort > 0 {
		w(2, "udp dport %d accept comment \"wgsui-listen\"", s.ListenPort)
	}
	// Filtered clients reach the server itself only as their rules allow
	// (plus DNS on server addresses they use as resolvers).
	if s.hasFiltered() {
		filtered()
		w(2, "iifname %s ct state established accept", iface)
	}
	w(1, "}")

	w(1, "chain forward {")
	w(2, "type filter hook forward priority filter - 5; policy accept;")
	w(2, "iifname != %s oifname %s ct state related,established accept", iface, iface)
	filtered()
	if s.ClientIsolation {
		w(2, "iifname %s oifname %s drop", iface, iface)
	}
	w(2, "iifname %s accept", iface)
	w(1, "}")

	w(1, "chain postrouting {")
	w(2, "type nat hook postrouting priority srcnat; policy accept;")
	if s.NAT {
		for _, n := range s.Networks {
			fam := "ip"
			if n.Addr().Is6() {
				fam = "ip6"
			}
			if s.WANInterface != "" {
				w(2, "%s saddr %s oifname %s masquerade", fam, n.Masked(), quote(s.WANInterface))
			} else {
				w(2, "%s saddr %s oifname != %s masquerade", fam, n.Masked(), iface)
			}
		}
	}
	w(1, "}")
	w(0, "}")
	return b.String()
}

func nftMatch(r Rule, icmp string) string {
	switch r.Proto {
	case "tcp", "udp":
		if r.PortFrom > 0 {
			return fmt.Sprintf(" %s dport %s", r.Proto, r.portSpec("-"))
		}
		return fmt.Sprintf(" meta l4proto %s", r.Proto)
	case "icmp":
		return " meta l4proto " + icmp
	}
	return ""
}

// quote wraps an already validated interface name in double quotes.
func quote(s string) string { return `"` + s + `"` }

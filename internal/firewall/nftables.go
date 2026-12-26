package firewall

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// nftTable is the table owned by wireguard-simpleUI.
const nftTable = "wgsimpleui"

// NFTables implements Backend by atomically replacing the "inet wgsimpleui"
// table with a single `nft -f -` transaction.
//
// Note: in nftables an accept verdict only ends evaluation of the current
// base chain. If another table (for example Docker's iptables-nft rules with
// a DROP policy) drops forwarded packets, the host must allow WireGuard
// traffic there too. Drop verdicts, which are all the guard has, are final.
type NFTables struct {
	run      Runner
	marked   marks
	anywhere bool // see Spec
}

// nftMark begins the comment that is the mark, in the chain forward.
const nftMark = `comment "wgsui-mark-`

func (*NFTables) Name() string { return BackendNFTables }

func (b *NFTables) Apply(ctx context.Context, s *Spec) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if b.anywhere && s.NeedsFiltering() {
		b.anywhere = b.noOrigin(ctx) // still
	}
	err := b.load(ctx, s)
	if err != nil && !b.anywhere && s.NeedsFiltering() && !errors.Is(err, context.DeadlineExceeded) && b.noOrigin(ctx) {
		b.anywhere = true
		err = b.load(ctx, s)
	}
	return err
}

func (b *NFTables) load(ctx context.Context, s *Spec) error {
	script, mark := RenderNFTables(s.AsAnywhere(b.anywhere))
	b.marked.applying(mark)
	if _, err := b.run(ctx, script, "nft", "-f", "-"); err != nil {
		return fmt.Errorf("firewall: nft: %w", err)
	}
	b.marked.applied(mark)
	return nil
}

func (b *NFTables) lacksOrigin() bool { return b.anywhere }

// noOrigin reports whether the kernel, or nft, cannot tell by which interface
// a sender is reached, but could do the rest of a rule.
func (b *NFTables) noOrigin(ctx context.Context) bool {
	_, err := b.run(ctx, "table inet "+nftTable+"-try {\n\tchain arrive {\n\t\t"+nftArrive+"\n\t\t"+nftAstray+" drop\n\t}\n}\n", "nft", "-c", "-f", "-")
	return err != nil && !errors.Is(err, context.DeadlineExceeded)
}

const (
	// After the addresses of a forwarded port were translated.
	nftArrive = "type filter hook prerouting priority dstnat + 10; policy accept;"
	nftAstray = "fib saddr . mark . iif oif missing"
)

// InPlace reports whether the table is there, and is the one applied last.
func (b *NFTables) InPlace(ctx context.Context, _ *Spec) (v4, v6 bool) {
	out, err := b.forward(ctx)
	in := err == nil && b.marked.in(out, nftMark)
	return in, in
}

// Present reports whether the host has the table.
func (b *NFTables) Present(ctx context.Context) (bool, error) {
	out, err := b.forward(ctx)
	switch {
	case err == nil:
		return true, nil
	case strings.Contains(out, noTable), errors.Is(err, exec.ErrNotFound):
		return false, nil
	}
	return false, fmt.Errorf("firewall: %w", err)
}

// noTable is what nft says of a table that is not there.
const noTable = "No such file or directory"

// forward lists the chain forward. Listing one chain is fast; for a list of
// the tables nft reads all their rules.
func (b *NFTables) forward(ctx context.Context) (string, error) {
	return b.run(ctx, "", "nft", "list", "chain", "inet", nftTable, "forward")
}

func (b *NFTables) Cleanup(ctx context.Context) error {
	// "table ...; delete table ..." succeeds whether or not the table exists.
	_, err := b.run(ctx, "table inet "+nftTable+"\ndelete table inet "+nftTable+"\n", "nft", "-f", "-")
	return err
}

// RenderNFTables renders the complete nft script, and returns the mark that
// the table has.
func RenderNFTables(s *Spec) (script, mark string) {
	mark = markOf(renderNFTables(s, ""))
	return renderNFTables(s, mark), mark
}

func renderNFTables(s *Spec, mark string) string {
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

	// The guard has chains of its own for each address family.
	used := map[string]bool{}
	for _, v6 := range []bool{false, true} {
		for _, c := range s.guard(v6) {
			if len(c.rules) == 0 {
				continue
			}
			used[nftName(c.name, v6)] = true
			w(1, "chain %s {", nftName(c.name, v6))
			for _, r := range c.rules {
				w(2, "%s", nftRule(r, iface, v6))
			}
			w(1, "}")
		}
	}
	guard := func(hook string) {
		for _, v6 := range []bool{false, true} {
			if name := nftName(hook, v6); used[name] {
				w(2, "meta nfproto %s jump %s", map[bool]string{false: "ipv4", true: "ipv6"}[v6], name)
			}
		}
	}

	if used[nftName(guardArrive, false)] || used[nftName(guardArrive, true)] {
		w(1, "chain arrive {")
		w(2, nftArrive)
		guard(guardArrive)
		w(1, "}")
	}

	w(1, "chain input {")
	w(2, "type filter hook input priority filter; policy accept;")
	guard(guardInput)
	if s.OpenListenPort && s.ListenPort > 0 {
		w(2, "udp dport %d accept comment \"wgsui-listen\"", s.ListenPort)
	}
	w(1, "}")

	w(1, "chain output {")
	w(2, "type filter hook output priority filter; policy accept;")
	guard(guardOutput)
	w(1, "}")

	w(1, "chain forward {")
	w(2, "type filter hook forward priority filter - 5; policy accept;")
	guard(guardForward)
	w(2, "continue %s%s\"", nftMark, mark)
	w(1, "}")

	w(1, "chain postrouting {")
	w(2, "type nat hook postrouting priority srcnat; policy accept;")
	if s.NAT {
		for _, n := range s.Networks {
			fam := "ip"
			if n.Addr().Is6() {
				fam = "ip6"
			}
			out := "!= " + iface
			if s.WANInterface != "" {
				out = quote(s.WANInterface)
			}
			for _, p := range s.natPorts() {
				w(2, "%s saddr %s oifname %s udp sport %d-%d masquerade to :%d-%d", fam, n.Masked(), out, p.from, p.to, p.min, p.max)
			}
			w(2, "%s saddr %s oifname %s masquerade", fam, n.Masked(), out)
		}
	}
	w(1, "}")
	w(0, "}")
	return b.String()
}

// nftName returns the name of a chain of the guard in the table, which
// holds those of both address families.
func nftName(name string, v6 bool) string {
	fam := "v4_"
	if v6 {
		fam = "v6_"
	}
	return fam + strings.ReplaceAll(strings.ToLower(name), "-", "_")
}

func nftRule(r gRule, iface string, v6 bool) string {
	var m []string
	add := func(format string, a ...any) { m = append(m, fmt.Sprintf(format, a...)) }
	fam, icmp := "ip", "icmp"
	if v6 {
		fam, icmp = "ip6", "ipv6-icmp"
	}
	if r.notIn {
		add("iifname != %s", iface)
	}
	if r.out {
		add("oifname %s", iface)
	}
	switch r.conn {
	case newConn:
		add("ct state new")
	case midStream:
		add("ct state new tcp flags & (syn|ack) != syn")
	case answer:
		add("ct state established ct direction reply")
	case opensToo:
		add("ct state established ct direction reply tcp flags & (syn|ack) == syn")
	case errorOf:
		add("ct state related meta l4proto %s", icmp)
	}
	if r.astray {
		add(nftAstray)
	}
	if r.opener.IsValid() {
		add("ct original %s saddr %s", fam, r.opener)
	}
	if r.answerer.IsValid() {
		add("ct reply %s saddr %s", fam, r.answerer)
	}
	if r.src.IsValid() {
		add("%s saddr %s", fam, r.src)
	}
	if r.dst.IsValid() {
		add("%s daddr %s", fam, r.dst)
	}
	port := "dport"
	if r.back {
		port = "sport"
	}
	switch {
	case r.proto == "icmp":
		add("meta l4proto %s", icmp)
	case r.proto != "" && r.from == 0:
		add("meta l4proto %s", r.proto)
	case r.proto != "" && r.to > r.from:
		add("%s %s %d-%d", r.proto, port, r.from, r.to)
	case r.proto != "":
		add("%s %s %d", r.proto, port, r.from)
	}
	switch r.verdict {
	case pass:
		add("return")
	case jump:
		add("jump %s", nftName(r.chain, v6))
	case goTo:
		add("goto %s", nftName(r.chain, v6))
	default:
		add("drop")
	}
	if r.client != "" {
		add("comment \"wgsui-%s\"", r.client)
	}
	return strings.Join(m, " ")
}

// quote wraps an already validated interface name in double quotes.
func quote(s string) string { return `"` + s + `"` }

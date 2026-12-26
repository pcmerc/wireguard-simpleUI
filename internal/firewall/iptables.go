package firewall

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
)

// iptPrefix begins the names of the chains owned by wireguard-simpleUI.
const iptPrefix = "WGSUI-"

// IPTables implements Backend with iptables-restore/ip6tables-restore.
//
// The guard is in the mangle table, which a packet passes before the filter
// table: Docker and others put their rules on top of that one, and what
// they accept there would never reach a guard below them. The filter table
// has what forwards the clients' packets where the host's own rules do not;
// what they send to the host itself is left to those. A host whose kernel
// has no mangle table can have clients, but not restrict them.
//
// Each apply replaces the contents of the WGSUI-* chains and adds the jumps
// to them that are missing (--noflush keeps every other chain untouched),
// atomically per table, the guard first.
type IPTables struct {
	run      Runner
	marked   [2]marks // the marks of each address family
	anywhere [2]bool  // see Spec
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

func (f family) index() int {
	if f.v6 {
		return 1
	}
	return 0
}

// iptHook is a chain of the kernel and the table it is in; the chain with
// iptPrefix before its name holds the rules for it.
type iptHook struct{ table, chain string }

var (
	iptTables = []string{"mangle", "filter", "nat"} // in the order they are loaded
	iptHooks  = []iptHook{
		{"mangle", guardForward}, {"mangle", guardInput}, {"mangle", guardOutput}, {"mangle", guardArrive},
		{"filter", "FORWARD"}, {"filter", "INPUT"}, {"nat", "POSTROUTING"},
	}
	// iptMarked is the chain of each table that has the mark.
	iptMarked = map[string]string{"mangle": guardForward, "filter": "FORWARD", "nat": "POSTROUTING"}
)

// iptMark begins the names of the empty chains that are the marks.
const iptMark = iptPrefix + "MARK-"

func (b *IPTables) Apply(ctx context.Context, s *Spec) error {
	if err := s.Validate(); err != nil {
		return err
	}
	for _, f := range []family{fam4, fam6} {
		if err := b.applyFamily(ctx, s, f); err != nil {
			// IPv6 may be disabled on the host. But rules of before that
			// restrict clients do not stay without a word.
			if f.v6 && !s.needsIPv6() {
				if there, lerr := b.hasChains(ctx, f); !there && !errors.Is(lerr, context.DeadlineExceeded) {
					continue
				}
			}
			if f.v6 {
				return fmt.Errorf("%w: %w", ErrIPv6, err)
			}
			return err
		}
	}
	return nil
}

func (b *IPTables) applyFamily(ctx context.Context, s *Spec, f family) error {
	var missing []iptHook
	for _, h := range iptHooks {
		if _, err := b.run(ctx, "", f.bin, "-w", "-t", h.table, "-C", h.chain, "-j", iptPrefix+h.chain); errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("firewall: %w", err) // the next would wait as long
		} else if err != nil {
			missing = append(missing, h)
		}
	}
	noTable := false // nothing to restrict, and no table for it
	if !s.restricts(f.v6) {
		_, err := b.run(ctx, "", f.bin, "-w", "-t", iptTables[0], "-S", guardForward)
		noTable = err != nil
	}
	var tables []string
	script := ""
	load := func() error {
		var mark string
		tables, mark = RenderIPTables(s.AsAnywhere(b.anywhere[f.index()]), f.v6, missing)
		if script = strings.Join(tables, ""); noTable {
			script = strings.Join(tables[1:], "")
		}
		marked := &b.marked[f.index()]
		marked.applying(mark)
		if _, err := b.run(ctx, script, f.restore, "-w", "--noflush"); err != nil {
			return fmt.Errorf("firewall: %s: %w", f.restore, err)
		}
		marked.applied(mark)
		return nil
	}
	anywhere := &b.anywhere[f.index()]
	if *anywhere && s.restricts(f.v6) {
		*anywhere = b.noOrigin(ctx, f) // still
	}
	err := load()
	if err != nil && !*anywhere && s.restricts(f.v6) && !errors.Is(err, context.DeadlineExceeded) && b.noOrigin(ctx, f) {
		*anywhere = true
		err = load()
	}
	if err != nil {
		*anywhere = false // that is not all that is missing
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, tidyTimeout+timeLimit(len(script))-commandTimeout)
	defer cancel()
	for i, table := range iptTables {
		if errors.Is(b.removeChains(ctx, f, table, tables[i]), context.DeadlineExceeded) {
			break // the next would wait as long
		}
	}
	return nil
}

func (b *IPTables) lacksOrigin() bool { return b.anywhere[0] || b.anywhere[1] }

// noOrigin reports whether the kernel, or iptables, cannot tell by which
// interface a sender is reached, but could load the rest of a rule.
func (b *IPTables) noOrigin(ctx context.Context, f family) bool {
	const try, table = iptPrefix + "TRY", "*mangle\n"
	_, err := b.run(ctx, table+":"+try+" - [0:0]\n-A "+try+" "+iptAstray+" -j DROP\nCOMMIT\n"+table+"-F "+try+"\n-X "+try+"\nCOMMIT\n", f.restore, "-w", "--noflush")
	return err != nil && !errors.Is(err, context.DeadlineExceeded)
}

// iptAstray is there for the first chain only that a packet passes, which is
// before the addresses of a forwarded port are translated.
const iptAstray = "-m rpfilter --validmark --invert"

// removeChains removes the chains of a table that script, which was
// applied, does not have; nothing refers to them any more. One that stays
// is not used.
func (b *IPTables) removeChains(ctx context.Context, f family, table, script string) error {
	used := map[string]bool{}
	for line := range strings.Lines(script) {
		if name, ok := strings.CutPrefix(line, ":"); ok {
			name, _, _ = strings.Cut(name, " ")
			used[name] = true
		}
	}
	out, err := b.run(ctx, "", f.bin, "-w", "-t", table, "-S")
	if err != nil {
		return err
	}
	var flush, remove strings.Builder
	for line := range strings.Lines(out) {
		name, ok := strings.CutPrefix(strings.TrimSpace(line), "-N ")
		if !ok || !strings.HasPrefix(name, iptPrefix) || used[name] {
			continue
		}
		fmt.Fprintf(&flush, "-F %s\n", name)
		fmt.Fprintf(&remove, "-X %s\n", name)
	}
	if flush.Len() > 0 {
		_, err = b.run(ctx, "*"+table+"\n"+flush.String()+remove.String()+"COMMIT\n", f.restore, "-w", "--noflush")
	}
	return err
}

// InPlace reports whether the jumps to the chains that restrict clients and
// let them through are there, and the chains are those applied last.
func (b *IPTables) InPlace(ctx context.Context, s *Spec) (v4, v6 bool) {
	return b.familyInPlace(ctx, s, fam4), !s.needsIPv6() || b.familyInPlace(ctx, s, fam6)
}

func (b *IPTables) familyInPlace(ctx context.Context, s *Spec, f family) bool {
	for _, h := range iptHooks {
		if h.table == iptTables[0] && !s.restricts(f.v6) {
			continue
		}
		if _, err := b.run(ctx, "", f.bin, "-w", "-t", h.table, "-C", h.chain, "-j", iptPrefix+h.chain); err != nil {
			return false
		}
		if iptMarked[h.table] != h.chain {
			continue
		}
		out, err := b.run(ctx, "", f.bin, "-w", "-t", h.table, "-S", iptPrefix+h.chain)
		if err != nil || !b.marked[f.index()].in(out, "-j "+iptMark) {
			return false
		}
	}
	return true
}

// Present reports whether the host has chains of an earlier run. It looks
// only at the tables that are in use, and does not make the kernel load any.
func (b *IPTables) Present(ctx context.Context) (bool, error) {
	var unknown error
	for _, f := range []family{fam4, fam6} {
		if there, err := b.hasChains(ctx, f); there {
			return true, nil
		} else if err != nil {
			unknown = err
		}
	}
	return false, unknown
}

func (b *IPTables) hasChains(ctx context.Context, f family) (bool, error) {
	out, err := b.run(ctx, "", f.bin+"-save")
	if errors.Is(err, exec.ErrNotFound) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("firewall: %w", err)
	}
	return strings.Contains(out, "\n:"+iptPrefix), nil
}

func (b *IPTables) Cleanup(ctx context.Context) error {
	for _, f := range []family{fam4, fam6} {
		for _, h := range slices.Backward(iptHooks) { // the guard last
			for i := 0; i < 10; i++ { // remove duplicate jumps too
				if _, err := b.run(ctx, "", f.bin, "-w", "-t", h.table, "-D", h.chain, "-j", iptPrefix+h.chain); errors.Is(err, context.DeadlineExceeded) {
					return fmt.Errorf("firewall: %w", err) // the next would wait as long
				} else if err != nil {
					break
				}
			}
		}
		for _, table := range iptTables {
			if err := b.removeChains(ctx, f, table, ""); errors.Is(err, context.DeadlineExceeded) {
				return fmt.Errorf("firewall: %w", err)
			}
		}
	}
	return nil
}

// RenderIPTables renders the input for iptables-restore for one address
// family, for each of iptTables, with the jumps to add, and returns the mark
// that they have.
func RenderIPTables(s *Spec, v6 bool, jumps []iptHook) (tables []string, mark string) {
	for i, render := range []func(func(string, ...any), *Spec, bool){renderGuard, renderFilter, renderNAT} {
		var b strings.Builder
		w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
		w("*%s", iptTables[i])
		render(w, s, v6)
		tables = append(tables, b.String())
	}
	mark = markOf(tables...)
	for i, table := range iptTables {
		var b strings.Builder
		w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
		w(":%s%s - [0:0]", iptMark, mark)
		w("-A %s%s -j %s%s", iptPrefix, iptMarked[table], iptMark, mark)
		for _, h := range jumps {
			if h.table != table {
				continue
			}
			if h.chain == guardArrive {
				// After the marks that the host's own rules set: they can
				// choose the interface by which a sender is reached.
				w("-A %s -j %s%s", h.chain, iptPrefix, h.chain)
			} else {
				w("-I %s 1 -j %s%s", h.chain, iptPrefix, h.chain)
			}
		}
		w("COMMIT")
		tables[i] += b.String()
	}
	return tables, mark
}

func renderChains(w func(string, ...any), chains []gChain, iface string, v6 bool) {
	for _, c := range chains {
		w(":%s%s - [0:0]", iptPrefix, c.name)
	}
	for _, c := range chains {
		for _, r := range c.rules {
			w("-A %s%s%s", iptPrefix, c.name, iptRule(r, iface, v6))
		}
	}
}

func renderGuard(w func(string, ...any), s *Spec, v6 bool) {
	renderChains(w, s.guard(v6), s.Interface, v6)
}

func renderFilter(w func(string, ...any), s *Spec, _ bool) {
	const forward, input = iptPrefix + "FORWARD", iptPrefix + "INPUT"
	iface := s.Interface
	w(":%s - [0:0]", forward)
	w(":%s - [0:0]", input)
	// Nothing else is accepted here: which services of the host clients
	// reach is up to its own rules, as it is with nftables.
	if s.OpenListenPort && s.ListenPort > 0 {
		w("-A %s -p udp --dport %d -m comment --comment wgsui-listen -j ACCEPT", input, s.ListenPort)
	}
	// Return traffic for established flows.
	w("-A %s ! -i %s -o %s -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT", forward, iface, iface)
	w("-A %s -i %s -j ACCEPT", forward, iface)
}

func renderNAT(w func(string, ...any), s *Spec, v6 bool) {
	const post = iptPrefix + "POSTROUTING"
	w(":%s - [0:0]", post)
	if !s.NAT {
		return
	}
	nets, nets6 := split(s.Networks)
	if v6 {
		nets = nets6
	}
	out := "! -o " + s.Interface
	if s.WANInterface != "" {
		out = "-o " + s.WANInterface
	}
	for _, n := range nets {
		for _, p := range s.natPorts() {
			w("-A %s -s %s %s -p udp --sport %d:%d -j MASQUERADE --to-ports %d-%d", post, n, out, p.from, p.to, p.min, p.max)
		}
		w("-A %s -s %s %s -j MASQUERADE", post, n, out)
	}
}

func iptRule(r gRule, iface string, v6 bool) string {
	var b strings.Builder
	add := func(format string, a ...any) { fmt.Fprintf(&b, " "+format, a...) }
	icmp := "icmp"
	if v6 {
		icmp = "ipv6-icmp"
	}
	if r.notIn {
		add("! -i %s", iface)
	}
	if r.out {
		add("-o %s", iface)
	}
	if r.src.IsValid() {
		add("-s %s", r.src)
	}
	if r.dst.IsValid() {
		add("-d %s", r.dst)
	}
	switch r.conn {
	case newConn:
		add("-m conntrack --ctstate NEW")
	case midStream:
		add("-p tcp ! --tcp-flags SYN,ACK SYN -m conntrack --ctstate NEW")
	case answer:
		add("-m conntrack --ctstate ESTABLISHED --ctdir REPLY")
	case opensToo:
		add("-p tcp --tcp-flags SYN,ACK SYN -m conntrack --ctstate ESTABLISHED --ctdir REPLY")
	case errorOf:
		add("-p %s -m conntrack --ctstate RELATED", icmp)
	}
	if r.astray {
		add(iptAstray)
	}
	if r.opener.IsValid() {
		add("-m conntrack --ctorigsrc %s", r.opener)
	}
	if r.answerer.IsValid() {
		add("-m conntrack --ctreplsrc %s", r.answerer)
	}
	port := "--dport"
	if r.back {
		port = "--sport"
	}
	switch {
	case r.proto == "icmp":
		add("-p %s", icmp)
	case r.proto != "" && r.from == 0:
		add("-p %s", r.proto)
	case r.proto != "" && r.to > r.from:
		add("-p %s %s %d:%d", r.proto, port, r.from, r.to)
	case r.proto != "":
		add("-p %s %s %d", r.proto, port, r.from)
	}
	if r.client != "" {
		add("-m comment --comment wgsui-%s", r.client)
	}
	switch r.verdict {
	case pass:
		add("-j RETURN")
	case jump:
		add("-j %s%s", iptPrefix, r.chain)
	case goTo:
		add("-g %s%s", iptPrefix, r.chain)
	default:
		add("-j DROP")
	}
	return b.String()
}

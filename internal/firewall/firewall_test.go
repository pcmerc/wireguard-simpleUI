package firewall

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestParseRule(t *testing.T) {
	good := map[string]string{
		"192.168.1.0/24":         "192.168.1.0/24",
		"192.168.1.7/24 tcp 443": "192.168.1.0/24 tcp 443",
		"10.0.0.1 udp 1000-2000": "10.0.0.1/32 udp 1000-2000",
		"fd00::/8 icmp":          "fd00::/8 icmp",
		"10.0.0.0/8 any":         "10.0.0.0/8",
		"10.0.0.0/8 TCP 22":      "10.0.0.0/8 tcp 22",
		"::ffff:10.1.1.1 tcp 80": "10.1.1.1/32 tcp 80",
	}
	for in, want := range good {
		r, err := ParseRule(in)
		if err != nil || r.String() != want {
			t.Errorf("ParseRule(%q) = %q, %v; want %q", in, r.String(), err, want)
		}
	}
	for _, bad := range []string{"", "x", "10.0.0.0/8 icmp 22", "10.0.0.0/8 sctp", "10.0.0.0/8 tcp 0", "10.0.0.0/8 tcp 70000",
		"10.0.0.0/8 tcp 20-10", "10.0.0.0/8 tcp 22 extra", "fe80::1%eth0", "10.0.0.0/8;drop", "10.0.0.0/8 tcp 22;reboot"} {
		if _, err := ParseRule(bad); err == nil {
			t.Errorf("ParseRule(%q) accepted", bad)
		}
	}
}

func spec(t *testing.T) *Spec {
	t.Helper()
	r1, _ := ParseRule("192.168.1.0/24 tcp 80-443")
	r2, _ := ParseRule("fd00::1 icmp")
	return &Spec{
		Interface: "wg0", ListenPort: 51820, NAT: true, ClientIsolation: true, OpenListenPort: true,
		Networks: []netip.Prefix{netip.MustParsePrefix("10.8.0.0/24"), netip.MustParsePrefix("fd42::/64")},
		Clients: []Client{
			{ID: "abc123", Sources: []netip.Prefix{netip.MustParsePrefix("10.8.0.2/32"), netip.MustParsePrefix("fd42::2/128")}, Filter: true, Within: [][]Rule{{r1, r2}}},
			{ID: "def456", Sources: []netip.Prefix{netip.MustParsePrefix("10.8.0.3/32")}},
		},
	}
}

func TestSpecValidate(t *testing.T) {
	s := spec(t)
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, mut := range []func(*Spec){
		func(s *Spec) { s.Interface = "wg0; flush ruleset" },
		func(s *Spec) { s.Interface = "" },
		func(s *Spec) { s.WANInterface = "eth0\"" },
		func(s *Spec) { s.Clients[0].ID = "ABC\n" },
		func(s *Spec) { s.Clients[0].Within[0][0].Proto = "gre" },
		func(s *Spec) { s.ListenPort = 70000 },
	} {
		s := spec(t)
		mut(s)
		if s.Validate() == nil {
			t.Errorf("invalid spec accepted: %+v", s)
		}
	}
}

func TestRenderIPTables(t *testing.T) {
	s := spec(t)
	jumps := []iptHook{{"mangle", "FORWARD"}, {"filter", "INPUT"}}
	v4 := RenderIPTables(s, false, jumps)
	if len(v4) != len(iptTables) {
		t.Fatalf("%d tables", len(v4))
	}
	for i, table := range v4 {
		if !strings.HasPrefix(table, "*"+iptTables[i]+"\n") || !strings.HasSuffix(table, "\nCOMMIT\n") || strings.Count(table, "COMMIT") != 1 {
			t.Errorf("table %s:\n%s", iptTables[i], table)
		}
	}
	guard, filter, nat := v4[0], v4[1], v4[2]
	mustContain(t, guard,
		":WGSUI-FORWARD - [0:0]\n",
		"-A WGSUI-FORWARD -o wg0 -p tcp ! --tcp-flags SYN,ACK SYN -m conntrack --ctstate NEW -j WGSUI-LOST-0\n",
		"-A WGSUI-FORWARD ! -i wg0 -j RETURN\n",
		"-A WGSUI-FORWARD -o wg0 -m conntrack --ctstate NEW -p sctp -j WGSUI-LOST-0\n",
		"-A WGSUI-FORWARD -p icmp -m conntrack --ctstate RELATED -g WGSUI-ERROR-0\n",
		"-A WGSUI-ERROR-0 -s 10.8.0.2/32 -m conntrack --ctorigsrc 10.8.0.2/32 -m comment --comment wgsui-abc123 -j RETURN\n"+
			"-A WGSUI-ERROR-0 -s 10.8.0.2/32 -m conntrack --ctreplsrc 10.8.0.2/32 -m comment --comment wgsui-abc123 -j RETURN\n"+
			"-A WGSUI-ERROR-0 -s 10.8.0.2/32 -m comment --comment wgsui-abc123 -j DROP\n",
		"-A WGSUI-FORWARD -m conntrack --ctstate ESTABLISHED --ctdir REPLY -j RETURN\n",
		"-A WGSUI-FORWARD -g WGSUI-FROM-0\n",
		"-A WGSUI-FROM-0 -s 10.8.0.2/32 -m comment --comment wgsui-abc123 -g WGSUI-ALLOW-0\n",
		"-A WGSUI-ALLOW-0 -d 192.168.1.0/24 -p tcp --dport 80:443 -j RETURN\n-A WGSUI-ALLOW-0 -j DROP\n",
		"-A WGSUI-OTHERS -o wg0 -j DROP\n",
		"-A WGSUI-FORWARD -o wg0 -m conntrack --ctstate ESTABLISHED --ctdir REPLY -g WGSUI-TO-0\n",
		"-A WGSUI-BACK-0 -s 192.168.1.0/24 -p tcp --sport 80:443 -j RETURN\n-A WGSUI-BACK-0 -j DROP\n",
		"-I FORWARD 1 -j WGSUI-FORWARD\n")
	mustNotContain(t, guard, "ACCEPT", "fd42", "fd00", "FROM-0 -s 10.8.0.3", "-I INPUT")
	mustContain(t, filter,
		"-A WGSUI-INPUT -p udp --dport 51820 -m comment --comment wgsui-listen -j ACCEPT\n",
		"-A WGSUI-INPUT -i wg0 -j WGSUI-FROM-0\n",
		"-A WGSUI-FROM-0 -s 10.8.0.2/32 -m comment --comment wgsui-abc123 -g WGSUI-PASSED\n",
		"-A WGSUI-PASSED -j ACCEPT\n",
		"-A WGSUI-FORWARD ! -i wg0 -o wg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n",
		"-A WGSUI-FORWARD -i wg0 -j ACCEPT\n",
		"-I INPUT 1 -j WGSUI-INPUT\n")
	mustNotContain(t, filter, "10.8.0.3", "def456", "-I FORWARD")
	mustContain(t, nat, "-A WGSUI-POSTROUTING -s 10.8.0.0/24 ! -o wg0 -j MASQUERADE\n")
	mustNotContain(t, nat, "-I ")

	v6 := strings.Join(RenderIPTables(s, true, nil), "")
	mustContain(t, v6, "-d fd00::1/128 -p ipv6-icmp -j RETURN", "-p ipv6-icmp -m conntrack --ctstate RELATED", "-s fd42::/64 ! -o wg0 -j MASQUERADE")
	mustNotContain(t, v6, "10.8.0", "-I ")

	// Without a filtered client the host's own rules decide what reaches it.
	s.NAT, s.Clients[0].Filter = false, false
	all := strings.Join(RenderIPTables(s, false, nil), "")
	mustNotContain(t, all, "MASQUERADE", "WGSUI-INPUT -i wg0", "-d 10.8.0.2", "WGSUI-FROM")
	mustContain(t, all, "-A WGSUI-FORWARD -o wg0 -j DROP\n") // isolation
	s.ClientIsolation = false
	mustNotContain(t, strings.Join(RenderIPTables(s, false, nil), ""), "DROP")
}

func TestRenderNFTables(t *testing.T) {
	s := spec(t)
	out := RenderNFTables(s)
	mustContain(t, out,
		"table inet wgsimpleui\ndelete table inet wgsimpleui\n",
		"\tchain v4_allow_0 {\n\t\tip daddr 192.168.1.0/24 tcp dport 80-443 return\n\t\tdrop\n\t}\n",
		"\tchain v6_allow_0 {\n\t\tip6 daddr fd00::1/128 meta l4proto ipv6-icmp return\n\t\tdrop\n\t}\n",
		"\tchain v4_from_0 {\n\t\tip saddr 10.8.0.2/32 goto v4_allow_0 comment \"wgsui-abc123\"\n\t\tgoto v4_others\n\t}\n",
		"\t\tip6 saddr fd42::2/128 goto v6_allow_0 comment \"wgsui-abc123\"\n",
		"\tchain v4_others {\n\t\toifname \"wg0\" drop\n\t}\n",
		"\t\toifname \"wg0\" ct state new tcp flags & (syn|ack) != syn jump v4_lost_0\n",
		"\t\toifname \"wg0\" ct state established ct direction reply goto v4_to_0\n",
		"\tchain v4_back_0 {\n\t\tip saddr 192.168.1.0/24 tcp sport 80-443 return\n\t\tdrop\n\t}\n",
		"\t\tct state established ct direction reply return\n",
		"\t\toifname \"wg0\" ct state new meta l4proto sctp jump v4_lost_0\n",
		"\t\tct state related meta l4proto ipv6-icmp goto v6_error_0\n",
		"\t\tct original ip saddr 10.8.0.2/32 ip saddr 10.8.0.2/32 return comment \"wgsui-abc123\"\n",
		"\t\tct reply ip6 saddr fd42::2/128 ip6 saddr fd42::2/128 return comment \"wgsui-abc123\"\n",
		"\t\ttype filter hook input priority filter; policy accept;\n\t\tmeta nfproto ipv4 jump v4_input\n\t\tmeta nfproto ipv6 jump v6_input\n",
		"\t\ttype filter hook output priority filter; policy accept;\n\t\tmeta nfproto ipv4 jump v4_output\n",
		"\t\ttype filter hook forward priority filter - 5; policy accept;\n\t\tmeta nfproto ipv4 jump v4_forward\n",
		`ip saddr 10.8.0.0/24 oifname != "wg0" masquerade`,
		`udp dport 51820 accept`)
	if strings.Count(out, "{") != strings.Count(out, "}") {
		t.Fatal("unbalanced braces")
	}
	s.ClientIsolation, s.OpenListenPort, s.NAT = false, false, false
	out = RenderNFTables(s)
	mustNotContain(t, out, "masquerade", "dport 51820", "others", "10.8.0.3", "def456")
	s.Clients[0].Filter = false
	mustNotContain(t, RenderNFTables(s), "drop", "jump", "goto")
}

type recorder struct{ calls []string }

func (r *recorder) run(_ context.Context, stdin, name string, args ...string) (string, error) {
	r.calls = append(r.calls, name+" "+strings.Join(args, " ")+"\n"+stdin)
	return "", nil
}

func TestManagerApply(t *testing.T) {
	rec := &recorder{}
	m := NewManager(rec.run, nil)
	if err := m.Apply(context.Background(), BackendNFTables, spec(t)); err != nil {
		t.Fatal(err)
	}
	if name, _ := m.Status(); name != BackendNFTables {
		t.Fatalf("status %q", name)
	}
	bad := spec(t)
	bad.Interface = "bad iface"
	if err := m.Apply(context.Background(), BackendNFTables, bad); err == nil {
		t.Fatal("invalid spec must not be applied")
	}
	if _, err := New("pf", rec.run); err == nil {
		t.Fatal("unknown backend accepted")
	}
}

func mustContain(t *testing.T, s string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			t.Errorf("missing %q in:\n%s", sub, s)
		}
	}
}

func mustNotContain(t *testing.T, s string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			t.Errorf("unexpected %q in:\n%s", sub, s)
		}
	}
}

// failing runs commands like recorder but fails every command whose name,
// alone or with its arguments, is in fail.
type failing struct {
	recorder
	fail map[string]bool
	have map[string]string // what a command prints
}

func (f *failing) run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	f.recorder.run(ctx, stdin, name, args...)
	if f.fail[name] || f.fail[name+" "+strings.Join(args, " ")] {
		return "", errors.New(name + " failed")
	}
	return f.have[name], nil
}

func TestManagerSwitchKeepsOldRulesOnFailure(t *testing.T) {
	ctx := context.Background()
	f := &failing{fail: map[string]bool{}}
	m := NewManager(f.run, nil)
	if err := m.Apply(ctx, BackendIPTables, spec(t)); err != nil {
		t.Fatal(err)
	}
	f.have = map[string]string{"iptables-save": "*mangle\n:FORWARD ACCEPT [0:0]\n:WGSUI-FORWARD - [0:0]\nCOMMIT\n"}
	f.calls, f.fail["nft"] = nil, true
	if err := m.Apply(ctx, BackendNFTables, spec(t)); err == nil {
		t.Fatal("failed apply reported success")
	}
	for _, c := range f.calls {
		if strings.Contains(c, " -D ") || strings.Contains(c, "-F ") || strings.Contains(c, "-X ") {
			t.Fatalf("old backend cleaned up before the new one applied: %s", c)
		}
	}
	if name, err := m.Status(); name != BackendIPTables || err == nil {
		t.Fatalf("status %q, %v", name, err)
	}
	// Once the new backend applies, the old one is removed.
	f.calls, f.fail["nft"] = nil, false
	if err := m.Apply(ctx, BackendNFTables, spec(t)); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(f.calls, func(c string) bool { return strings.Contains(c, "-D FORWARD -j WGSUI-FORWARD") }) {
		t.Fatalf("old iptables rules not removed: %v", f.calls)
	}
	if name, _ := m.Status(); name != BackendNFTables {
		t.Fatalf("status %q", name)
	}
}

// Rules of another backend that an earlier run, or a switch that failed,
// left are removed once the new ones are in place.
func TestManagerRemovesOtherRules(t *testing.T) {
	ctx := context.Background()
	const table = "nft list chain inet wgsimpleui forward"
	f := &failing{fail: map[string]bool{}, have: map[string]string{}}
	removed := func() bool {
		return slices.ContainsFunc(f.calls, func(c string) bool { return strings.Contains(c, "delete table inet wgsimpleui") })
	}
	m := NewManager(f.run, nil)
	f.fail["iptables-restore"] = true
	if err := m.Apply(ctx, BackendIPTables, spec(t)); err == nil || removed() {
		t.Fatalf("removed before the new rules are in place (%v)", err)
	}
	f.fail["iptables-restore"] = false
	if err := m.Apply(ctx, BackendIPTables, spec(t)); err != nil || !removed() {
		t.Fatalf("left in place (%v)", err)
	}
	// They are still there, so the next change tries again.
	f.calls = nil
	if err := m.Apply(ctx, BackendIPTables, spec(t)); err != nil || !removed() {
		t.Fatalf("not tried again (%v)", err)
	}
	f.calls, f.fail[table] = nil, true
	if err := m.Apply(ctx, BackendIPTables, spec(t)); err != nil || removed() {
		t.Fatalf("removed what is not there (%v)", err)
	}
	f.calls = nil
	if err := m.Apply(ctx, BackendIPTables, spec(t)); err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(f.calls, func(c string) bool { return strings.HasPrefix(c, "nft") }) {
		t.Error("looks for them again on every change")
	}
	// What a failed switch may have left goes as well.
	f.fail["ip6tables-restore"] = true
	n := NewManager(f.run, nil)
	if err := n.Apply(ctx, BackendNFTables, spec(t)); err != nil {
		t.Fatal(err)
	}
	if err := n.Apply(ctx, BackendIPTables, spec(t)); err == nil {
		t.Fatal("failure ignored")
	}
	f.calls, f.have["iptables-save"] = nil, "*filter\n:WGSUI-FORWARD - [0:0]\nCOMMIT\n"
	if err := n.Apply(ctx, BackendNFTables, spec(t)); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(f.calls, func(c string) bool { return strings.Contains(c, "-D FORWARD -j WGSUI-FORWARD") }) {
		t.Error("the rules of the failed switch stay")
	}
}

// The manager notices when something else has removed its rules.
func TestManagerGone(t *testing.T) {
	ctx := context.Background()
	f := &failing{fail: map[string]bool{}}
	m := NewManager(f.run, nil)
	if m.Gone(ctx) {
		t.Error("gone before any were applied")
	}
	if err := m.Apply(ctx, BackendNFTables, spec(t)); err != nil {
		t.Fatal(err)
	}
	if m.Gone(ctx) {
		t.Error("gone although they are there")
	}
	f.fail["nft list chain inet wgsimpleui forward"] = true
	if !m.Gone(ctx) {
		t.Error("nftables: not noticed")
	}

	if err := m.Apply(ctx, BackendIPTables, spec(t)); err != nil {
		t.Fatal(err)
	}
	if m.Gone(ctx) {
		t.Error("gone although the jumps are there")
	}
	f.fail["ip6tables"] = true
	if !m.Gone(ctx) {
		t.Error("iptables: not noticed")
	}
	stopped, cancel := context.WithCancel(ctx)
	cancel()
	if m.Gone(stopped) {
		t.Error("gone when it could not look")
	}
}

func TestManagerNoneRefusesFiltering(t *testing.T) {
	m := NewManager((&recorder{}).run, nil)
	if err := m.Apply(context.Background(), BackendNone, spec(t)); !errors.Is(err, ErrNoBackend) {
		t.Fatalf("got %v, want ErrNoBackend", err)
	}
	s := spec(t)
	s.ClientIsolation = false
	s.Clients[0].Filter = false
	if err := m.Apply(context.Background(), BackendNone, s); err != nil {
		t.Fatalf("unfiltered spec: %v", err)
	}
}

func TestIPTablesIPv6FailureWithIPv6Clients(t *testing.T) {
	f := &failing{fail: map[string]bool{"ip6tables-restore": true}}
	s := spec(t)
	s.Networks = s.Networks[:1] // server is IPv4 only...
	b := &IPTables{run: f.run}
	if err := b.Apply(context.Background(), s); err == nil {
		t.Fatal("ip6tables failure ignored although a client has IPv6 sources")
	}
	s.Clients[0].Sources = s.Clients[0].Sources[:1] // ...and so are the clients
	if err := b.Apply(context.Background(), s); err != nil {
		t.Fatalf("IPv4-only spec: %v", err)
	}
}

// kernel answers iptables commands like one with the chains and jumps it
// has, and records what is loaded.
type kernel struct {
	have   map[string]string // table -> output of iptables -S
	loaded []string
	order  []string
	lacks  string // a table that it does not support
}

func (k *kernel) run(_ context.Context, stdin, name string, args ...string) (string, error) {
	if strings.HasPrefix(name, "ip6") {
		return "", errors.New("no IPv6")
	}
	if k.lacks != "" && (strings.Contains(stdin, "*"+k.lacks+"\n") || slices.Contains(args, k.lacks)) {
		return "", errors.New("table does not exist")
	}
	if name == "iptables-restore" {
		k.loaded = append(k.loaded, stdin)
		k.order = append(k.order, "load")
		return "", nil
	}
	table, rest := args[2], strings.Join(args[3:], " ")
	switch {
	case rest == "-S", rest == "-S FORWARD":
		return k.have[table], nil
	case strings.HasPrefix(rest, "-C "):
		if !strings.Contains(k.have[table], "-A "+rest[3:]+"\n") {
			return "", errors.New("no such rule")
		}
	case strings.HasPrefix(rest, "-D "):
		rule := "-A " + rest[3:] + "\n"
		if !strings.Contains(k.have[table], rule) {
			return "", errors.New("no such rule")
		}
		k.have[table] = strings.Replace(k.have[table], rule, "", 1)
		k.order = append(k.order, table+" "+rest)
	default:
		return "", errors.New("unexpected " + rest)
	}
	return "", nil
}

// Everything is loaded in one step, with the jumps that are missing; then
// the chains that are not used any more are removed, and no others.
func TestIPTablesApply(t *testing.T) {
	s := spec(t)
	s.Networks, s.Clients[0].Sources = s.Networks[:1], s.Clients[0].Sources[:1]
	k := &kernel{have: map[string]string{
		"mangle": "-P FORWARD ACCEPT\n-N DOCKER\n-N WGSUI-ALLOW-0\n-N WGSUI-ALLOW-7\n-N WGSUI-FORWARD\n-A FORWARD -j WGSUI-FORWARD\n-A WGSUI-ALLOW-7 -j DROP\n",
		"filter": "-N DOCKER-USER\n-N WGSUI-FORWARD\n-N WGSUI-FROM-9\n-A FORWARD -j DOCKER-USER\n-A FORWARD -j WGSUI-FORWARD\n",
	}}
	b := &IPTables{run: k.run}
	if err := b.Apply(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if len(k.loaded) != 3 {
		t.Fatalf("%d loads: %q", len(k.loaded), k.loaded)
	}
	mustContain(t, k.loaded[0], "*mangle\n", "*filter\n", "*nat\n",
		"-I INPUT 1 -j WGSUI-INPUT\n", "-I OUTPUT 1 -j WGSUI-OUTPUT\n", "-I POSTROUTING 1 -j WGSUI-POSTROUTING\n")
	mustNotContain(t, k.loaded[0], "-I FORWARD")
	if i, j := strings.Index(k.loaded[0], "*mangle"), strings.Index(k.loaded[0], "*filter"); i > j {
		t.Error("clients are let through before they are restricted")
	}
	if want := "*mangle\n-F WGSUI-ALLOW-7\n-X WGSUI-ALLOW-7\nCOMMIT\n"; k.loaded[1] != want {
		t.Errorf("mangle: %q, want %q", k.loaded[1], want)
	}
	if want := "*filter\n-F WGSUI-FROM-9\n-X WGSUI-FROM-9\nCOMMIT\n"; k.loaded[2] != want {
		t.Errorf("filter: %q, want %q", k.loaded[2], want)
	}

	// The guard goes last, when nothing lets clients through any more.
	k.loaded, k.order = nil, nil
	if err := b.Cleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(k.order, "; "); got != "filter -D FORWARD -j WGSUI-FORWARD; mangle -D FORWARD -j WGSUI-FORWARD; load; load" {
		t.Errorf("order %s", got)
	}
	if got := strings.Join(k.loaded, ""); got != "*mangle\n-F WGSUI-ALLOW-0\n-F WGSUI-ALLOW-7\n-F WGSUI-FORWARD\n-X WGSUI-ALLOW-0\n-X WGSUI-ALLOW-7\n-X WGSUI-FORWARD\nCOMMIT\n"+
		"*filter\n-F WGSUI-FORWARD\n-F WGSUI-FROM-9\n-X WGSUI-FORWARD\n-X WGSUI-FROM-9\nCOMMIT\n" {
		t.Errorf("cleanup loads %s", got)
	}
}

// A host without the mangle table can have clients, but not restrict them.
func TestIPTablesWithoutMangle(t *testing.T) {
	s := spec(t)
	s.Networks, s.Clients[0].Sources = s.Networks[:1], s.Clients[0].Sources[:1]
	k := &kernel{have: map[string]string{}, lacks: "mangle"}
	b := &IPTables{run: k.run}
	if err := b.Apply(context.Background(), s); err == nil {
		t.Fatal("clients are not restricted, and nobody is told")
	}
	s.ClientIsolation, s.Clients[0].Filter = false, false
	if err := b.Apply(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	mustContain(t, strings.Join(k.loaded, ""), "*filter\n", "*nat\n", "MASQUERADE")
	// With the table, an empty guard replaces the one that was there.
	k.lacks, k.loaded = "", nil
	if err := b.Apply(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	mustContain(t, k.loaded[0], "*mangle\n:WGSUI-FORWARD - [0:0]\n")
}

// A client that is not restricted stays so inside the network of one that
// is, and gets no more than others that are not.
func TestIPTablesUnrestrictedInside(t *testing.T) {
	s := spec(t)
	s.Clients[0].Sources = append(s.Clients[0].Sources, netip.MustParsePrefix("10.8.0.0/28"))
	tables := RenderIPTables(s, false, nil)
	mustContain(t, tables[0], "-A WGSUI-FROM-0 -s 10.8.0.3/32 -m comment --comment wgsui-def456 -g WGSUI-OTHERS\n")
	mustContain(t, tables[1], ":WGSUI-OPEN - [0:0]\n", "-A WGSUI-FROM-0 -s 10.8.0.3/32 -m comment --comment wgsui-def456 -g WGSUI-OPEN\n")
	mustNotContain(t, tables[1], "-A WGSUI-OPEN")
}

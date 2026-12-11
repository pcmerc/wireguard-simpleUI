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
			{ID: "abc123", Sources: []netip.Prefix{netip.MustParsePrefix("10.8.0.2/32"), netip.MustParsePrefix("fd42::2/128")}, Filter: true, Allow: []Rule{r1, r2}},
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
		func(s *Spec) { s.Clients[0].Allow[0].Proto = "gre" },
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
	v4 := RenderIPTables(s, false)
	mustContain(t, v4,
		"*filter", ":WGSUI-FORWARD - [0:0]",
		"-A WGSUI-INPUT -p udp --dport 51820",
		"-A WGSUI-FORWARD -i wg0 -s 10.8.0.2/32 -d 192.168.1.0/24 -p tcp --dport 80:443 -m comment --comment wgsui-abc123 -j ACCEPT",
		"-A WGSUI-FORWARD -i wg0 -s 10.8.0.2/32 -m comment --comment wgsui-abc123 -j DROP",
		"-A WGSUI-FORWARD -i wg0 -o wg0 -j DROP",
		"-A WGSUI-POSTROUTING -s 10.8.0.0/24 ! -o wg0 -j MASQUERADE",
		"COMMIT")
	mustNotContain(t, v4, "fd42", "fd00", "def456")
	// accept for the filtered client must precede its drop, and isolation must
	// come after per-client rules.
	order(t, v4, "--dport 80:443", "wgsui-abc123 -j DROP", "-o wg0 -j DROP", "-i wg0 -j ACCEPT")

	v6 := RenderIPTables(s, true)
	mustContain(t, v6, "-d fd00::1/128 -p ipv6-icmp", "-s fd42::/64 ! -o wg0 -j MASQUERADE")
	mustNotContain(t, v6, "10.8.0")

	s.NAT = false
	mustNotContain(t, RenderIPTables(s, false), "MASQUERADE")
}

func TestRenderNFTables(t *testing.T) {
	s := spec(t)
	out := RenderNFTables(s)
	mustContain(t, out,
		"table inet wgsimpleui\ndelete table inet wgsimpleui\n",
		"type filter hook forward priority filter - 5;",
		`iifname "wg0" ip saddr 10.8.0.2/32 ip daddr 192.168.1.0/24 tcp dport 80-443 accept comment "wgsui-abc123"`,
		`iifname "wg0" ip saddr 10.8.0.2/32 drop comment "wgsui-abc123"`,
		`ip6 daddr fd00::1/128 meta l4proto ipv6-icmp accept`,
		`iifname "wg0" oifname "wg0" drop`,
		`ip saddr 10.8.0.0/24 oifname != "wg0" masquerade`,
		`udp dport 51820 accept`)
	order(t, out, "tcp dport 80-443 accept", `saddr 10.8.0.2/32 drop`, `oifname "wg0" drop`, `iifname "wg0" accept`)
	if strings.Count(out, "{") != strings.Count(out, "}") {
		t.Fatal("unbalanced braces")
	}
	s.ClientIsolation, s.OpenListenPort, s.NAT = false, false, false
	out = RenderNFTables(s)
	mustNotContain(t, out, "masquerade", "dport 51820", `oifname "wg0" drop`)
}

type recorder struct{ calls []string }

func (r *recorder) run(_ context.Context, stdin, name string, args ...string) (string, error) {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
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

func order(t *testing.T, s string, subs ...string) {
	t.Helper()
	last := -1
	for _, sub := range subs {
		i := strings.Index(s, sub)
		if i < 0 || i < last {
			t.Errorf("%q out of order", sub)
			return
		}
		last = i
	}
}

// failing runs commands like recorder but fails every command whose name is
// in fail.
type failing struct {
	recorder
	fail map[string]bool
}

func (f *failing) run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	f.recorder.run(ctx, stdin, name, args...)
	if f.fail[name] {
		return "", errors.New(name + " failed")
	}
	return "", nil
}

func TestManagerSwitchKeepsOldRulesOnFailure(t *testing.T) {
	ctx := context.Background()
	f := &failing{fail: map[string]bool{}}
	m := NewManager(f.run, nil)
	if err := m.Apply(ctx, BackendIPTables, spec(t)); err != nil {
		t.Fatal(err)
	}
	f.calls, f.fail["nft"] = nil, true
	if err := m.Apply(ctx, BackendNFTables, spec(t)); err == nil {
		t.Fatal("failed apply reported success")
	}
	for _, c := range f.calls {
		if strings.Contains(c, " -D ") || strings.Contains(c, " -F ") || strings.Contains(c, " -X ") {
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
	if !slices.ContainsFunc(f.calls, func(c string) bool { return strings.Contains(c, "-X "+chainForward) }) {
		t.Fatalf("old iptables chains not removed: %v", f.calls)
	}
	if name, _ := m.Status(); name != BackendNFTables {
		t.Fatalf("status %q", name)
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

// Filtered clients must not reach services on the server itself beyond
// their rules; DNS on a server address they use as resolver stays open.
func TestFilteredClientsRestrictedOnInput(t *testing.T) {
	s := spec(t)
	s.Clients[0].HostDNS = []netip.Addr{netip.MustParseAddr("10.8.0.1"), netip.MustParseAddr("fd42::1")}

	v4 := RenderIPTables(s, false)
	mustContain(t, v4,
		"-A WGSUI-INPUT -i wg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-A WGSUI-INPUT -i wg0 -s 10.8.0.2/32 -d 192.168.1.0/24 -p tcp --dport 80:443 -m comment --comment wgsui-abc123 -j ACCEPT",
		"-A WGSUI-INPUT -i wg0 -s 10.8.0.2/32 -d 10.8.0.1/32 -p udp --dport 53 -m comment --comment wgsui-abc123 -j ACCEPT",
		"-A WGSUI-INPUT -i wg0 -s 10.8.0.2/32 -d 10.8.0.1/32 -p tcp --dport 53 -m comment --comment wgsui-abc123 -j ACCEPT",
		"-A WGSUI-INPUT -i wg0 -s 10.8.0.2/32 -m comment --comment wgsui-abc123 -j DROP")
	order(t, v4, "-A WGSUI-INPUT -p udp --dport 51820", "WGSUI-INPUT -i wg0 -m conntrack", "WGSUI-INPUT -i wg0 -s 10.8.0.2/32 -m comment --comment wgsui-abc123 -j DROP", "*nat")
	mustNotContain(t, v4, "WGSUI-INPUT -i wg0 -s 10.8.0.3") // unfiltered client
	mustContain(t, RenderIPTables(s, true), "-A WGSUI-INPUT -i wg0 -s fd42::2/128 -d fd42::1/128 -p udp --dport 53")

	nft := RenderNFTables(s)
	input := nft[:strings.Index(nft, "chain forward")]
	mustContain(t, input,
		`iifname "wg0" ct state related,established accept`,
		`iifname "wg0" ip saddr 10.8.0.2/32 ip daddr 10.8.0.1/32 udp dport 53 accept comment "wgsui-abc123"`,
		`iifname "wg0" ip saddr 10.8.0.2/32 drop comment "wgsui-abc123"`,
		`iifname "wg0" ip6 saddr fd42::2/128 drop comment "wgsui-abc123"`)

	// No filtered client: the input chain is unchanged.
	s.Clients[0].Filter = false
	if strings.Contains(RenderIPTables(s, false), "WGSUI-INPUT -i wg0") {
		t.Fatal("input rules without filtered clients")
	}
}

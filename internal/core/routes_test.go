package core

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// onHost makes the service one that manages the interface of a host in
// 10.0.1.0/24, which sends what is for tunnel through a tunnel already.
func onHost(t *testing.T, svc *Service, ipv6 bool, tunnel string) {
	t.Helper()
	nets, tun, has6 := hostNetworks, tunnelled, ipv6Available
	t.Cleanup(func() { hostNetworks, tunnelled, ipv6Available = nets, tun, has6 })
	hostNetworks = func(string, string) ([]netip.Prefix, error) {
		return []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("10.0.1.0/24")}, nil
	}
	tunnelled = func(_ context.Context, a netip.Addr, _, _ string) bool { return a.String() == tunnel }
	ipv6Available = func() bool { return ipv6 }
	svc.Cfg.WireGuard.Implementation, svc.Cfg.WireGuard.ManageInterface = "wireguard", true
}

// A route does not cut the host off from what it needs.
func TestRoutingCutsOff(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	onHost(t, svc, false, "192.168.9.5")
	svc.Cfg.Database.Driver, svc.Cfg.Database.DSN = "postgres", "postgres://u:p@10.0.2.7:5432/db"
	rt := svc.Routing(ctx, []netip.Addr{netip.MustParseAddr("::ffff:10.5.5.5")}, "")
	for n, want := range map[string]string{
		"10.5.0.0/16":    "10.5.5.5",
		"10.0.2.0/24":    "10.0.2.7",
		"10.0.0.0/15":    "10.0.2.7",
		"10.6.0.0/16":    "",
		"192.168.9.0/24": "",
	} {
		a, cut := rt.CutsOff(netip.MustParsePrefix(n))
		if cut != (want != "") || cut && a.String() != want {
			t.Errorf("%s cuts off %v, want %q", n, a, want)
		}
	}
	// One in a network of the host goes there anyway.
	if a, cut := svc.Routing(ctx, []netip.Addr{netip.MustParseAddr("10.0.1.9")}, "").CutsOff(netip.MustParsePrefix("10.0.0.0/23")); cut {
		t.Errorf("%v is on the same network", a)
	}
	// What goes through a tunnel already may go on to.
	if a, cut := svc.Routing(ctx, []netip.Addr{netip.MustParseAddr("192.168.9.5")}, "").CutsOff(netip.MustParsePrefix("192.168.9.0/24")); cut {
		t.Errorf("%v is behind a client", a)
	}
	// The network of the VPN goes before one of the host that is as large.
	for n, want := range map[string]string{
		"10.5.0.1/16":    "10.5.5.5",
		"10.0.2.1/28":    "10.0.2.7",
		"10.0.1.1/24":    "",
		"192.168.9.1/24": "",
	} {
		a, cut := rt.CutsOffVPN(netip.MustParsePrefix(n))
		if cut != (want != "") || cut && a.String() != want {
			t.Errorf("a VPN in %s cuts off %v, want %q", n, a, want)
		}
	}
	near := svc.Routing(ctx, []netip.Addr{netip.MustParseAddr("10.0.1.9")}, "")
	for n, want := range map[string]bool{"10.0.1.1/24": true, "10.0.0.1/23": false} {
		if _, cut := near.CutsOffVPN(netip.MustParsePrefix(n)); cut != want {
			t.Errorf("a VPN in %s, from the network of the host: %t", n, cut)
		}
	}
	for n, want := range map[string]bool{"192.168.9.0/24": true, "10.0.1.128/25": false, "10.0.2.0/24": false, "64.0.0.0/2": false, "fd00:9::/64": false} {
		if got := rt.can(netip.MustParsePrefix(n)); got != want {
			t.Errorf("a route to %s: %t", n, got)
		}
	}
	// Where the database is, may not be known.
	ended, cancel := context.WithCancel(ctx)
	cancel()
	svc.Cfg.Database.DSN = "postgres://u:p@db.example.invalid:5432/db"
	if rt.Unknown || !svc.Routing(ended, nil, "").Unknown {
		t.Error("a database whose address is not known")
	}
	// Without a route of this server's, nothing is cut off.
	svc.Cfg.WireGuard.ManageInterface = false
	if _, cut := svc.Routing(ctx, []netip.Addr{netip.MustParseAddr("10.5.5.5")}, "").CutsOff(netip.MustParsePrefix("10.5.0.0/16")); cut {
		t.Error("cut off without managing the interface")
	}
}

// Taking over a server makes no route that cannot be, or that would cut
// this server off, and not more than the settings can hold.
func TestTakeOverLeavesRoutesOut(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	onHost(t, svc, false, "")
	conf := fmt.Sprintf("[Interface]\nAddress = 10.7.0.1/20\nPrivateKey = %s\nListenPort = 51820\n", genKeys(t).Private)
	peer := func(nets ...string) {
		conf += fmt.Sprintf("[Peer]\nPublicKey = %s\nAllowedIPs = %s\n", genKeys(t).Public, strings.Join(nets, ", "))
	}
	peer("10.7.0.2/32", "192.168.9.0/24", "10.0.1.64/26", "10.5.0.0/16", "fd00:9::/64")
	for i := range 6 {
		var nets []string
		for j := range 50 {
			nets = append(nets, fmt.Sprintf("172.%d.%d.0/24", 16+i, j))
		}
		peer(nets...)
	}
	from := []netip.Addr{netip.MustParseAddr("10.5.5.5")}
	p, err := svc.PlanTakeOver(ctx, &TakeOverFile{Data: []byte(conf)}, false, from)
	if err != nil || len(p.Problems) > 0 {
		t.Fatalf("%v %v", err, p.Problems)
	}
	if got := wg.Strings(p.Peers[0].NoRoute); !slices.Equal(got, []string{"10.0.1.64/26", "10.5.0.0/16", "fd00:9::/64"}) {
		t.Errorf("no route: %v", got)
	}
	if n := len(p.Peers[5].NoRoute) + len(p.Peers[6].NoRoute); n != 300+1-maxRoutedNetworks {
		t.Errorf("%d too many", n)
	}
	_, cs, err := svc.TakeOver(ctx, &TakeOverFile{Data: []byte(conf)}, takeAll(p), false, from, "", "")
	if err != nil || len(cs) != 7 {
		t.Fatalf("%v, %d clients", err, len(cs))
	}
	st, err := svc.Settings(ctx)
	if err != nil || len(st.RoutedNetworks) != maxRoutedNetworks || slices.Contains(st.RoutedNetworks, "10.5.0.0/16") {
		t.Errorf("%v, %d routes", err, len(st.RoutedNetworks))
	}
	// The client is known by its networks nonetheless, and its page says
	// which have no route: those that an administrator can add.
	if got := svc.WithoutRoute(&st, cs[0]); !slices.Equal(got, []string{"10.0.1.64/26", "10.5.0.0/16", "fd00:9::/64"}) {
		t.Errorf("without a route: %v", got)
	}
	svc.Cfg.WireGuard.ManageInterface = false
	if got := svc.WithoutRoute(&st, cs[0]); got != nil {
		t.Errorf("without managing the interface: %v", got)
	}
}

// The network of a server that is taken over does not cut this one off.
func TestTakeOverCutsOff(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	onHost(t, svc, false, "")
	conf := func(addr string) []byte {
		return fmt.Appendf(nil, "[Interface]\nAddress = %s\nPrivateKey = %s\nListenPort = 51820\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.5.0.2/32\n", addr, genKeys(t).Private, genKeys(t).Public)
	}
	problems := func(addr, from string) []Note {
		t.Helper()
		p, err := svc.PlanTakeOver(ctx, &TakeOverFile{Data: conf(addr)}, false, []netip.Addr{netip.MustParseAddr(from)})
		if err != nil {
			t.Fatal(err)
		}
		return p.Problems
	}
	if got := problems("10.5.0.1/16", "10.5.5.5"); len(got) != 1 || got[0].Key != "settings.err_routed_cut" {
		t.Errorf("the administrator is in its network: %v", got)
	}
	if got := problems("10.5.0.1/16", "10.6.5.5"); len(got) != 0 {
		t.Errorf("the administrator is elsewhere: %v", got)
	}
	svc.Cfg.Database.Driver, svc.Cfg.Database.DSN = "postgres", "postgres://u:p@10.5.2.7:5432/db"
	if got := problems("10.5.0.1/16", "10.6.5.5"); len(got) != 1 || got[0].Key != "settings.err_routed_cut" {
		t.Errorf("the database is in its network: %v", got)
	}
	// What goes to the server that is taken over goes on to do so.
	c := conf("10.5.0.1/16")
	tunnelled = func(_ context.Context, a netip.Addr, _, public string) bool {
		return public != "" && strings.HasPrefix(a.String(), "10.5.")
	}
	if p, err := svc.PlanTakeOver(ctx, &TakeOverFile{Data: c}, false, []netip.Addr{netip.MustParseAddr("10.5.0.2")}); err != nil || len(p.Problems) != 0 {
		t.Errorf("connected through it: %v %v", err, p.Problems)
	}
}

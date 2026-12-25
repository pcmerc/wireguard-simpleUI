package core

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

func noteKeys(p *TakeOverPlan) []string {
	var out []string
	for _, n := range p.Problems {
		out = append(out, n.Key)
	}
	return out
}

func takeAll(p *TakeOverPlan) []TakeOverChoice {
	out := make([]TakeOverChoice, len(p.Peers))
	for i, peer := range p.Peers {
		out[i] = TakeOverChoice{Take: true, Name: peer.Name}
	}
	return out
}

// The devices connect to the old server's port. This one can listen on
// another that it leads to, as in a container.
func TestTakeOverPort(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	conf := fmt.Sprintf("[Interface]\nAddress = 10.7.0.1/24\nPrivateKey = %s\nListenPort = 51999\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.7.0.2/32\n", genKeys(t).Private, genKeys(t).Public)
	set, err := svc.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	own := set.ListenPort
	for _, c := range []struct {
		endpoint string
		keep     bool
		port     int
		want     string
	}{
		{"vpn.example.com", false, 51999, "vpn.example.com"},
		{"vpn.example.com:51820", false, 51999, "vpn.example.com:51999"},
		{"vpn.example.com", true, own, "vpn.example.com:51999"},
		{"[2001:db8::1]:51820", true, own, "[2001:db8::1]:51999"},
		{"2001:db8::1", true, own, "[2001:db8::1]:51999"},
		{"", true, own, ""},
	} {
		if _, _, err := svc.UpdateSettings(ctx, func(s *Settings) error { s.Endpoint = c.endpoint; return nil }); err != nil {
			t.Fatalf("%s: %v", c.endpoint, err)
		}
		p, err := svc.PlanTakeOver(ctx, &TakeOverFile{Data: []byte(conf)}, c.keep, nil)
		if err != nil || len(p.Problems) > 0 {
			t.Fatalf("%s: %v %v", c.endpoint, err, p.Problems)
		}
		if p.Port != 51999 || p.After.ListenPort != c.port || p.After.Endpoint != c.want {
			t.Errorf("%s keep=%t: %d %d %s", c.endpoint, c.keep, p.Port, p.After.ListenPort, p.After.Endpoint)
		}
	}
	p, clients, err := svc.TakeOver(ctx, &TakeOverFile{Data: []byte(conf)}, []TakeOverChoice{{Take: true}}, true, nil, "", "")
	if err != nil || len(clients) != 1 || !p.NewKey {
		t.Fatalf("take over: %v %v", err, p)
	}
	if set, _ = svc.Settings(ctx); set.ListenPort != own || set.Addresses[0] != "10.7.0.1/24" {
		t.Errorf("settings: %+v", set)
	}
}

func TestTakeOver(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	server, alice, bob, office := genKeys(t), genKeys(t), genKeys(t), genKeys(t)
	psk := wg.GeneratePresharedKey()
	conf := fmt.Sprintf(`[Interface]
Address = 10.7.0.1/24, fd00:7::1/64
PrivateKey = %s
ListenPort = 51821
MTU = 1380
PostUp = iptables -A FORWARD -i wg0 -j ACCEPT

### Client alice
[Peer]
PublicKey = %s
PresharedKey = %s
AllowedIPs = 10.7.0.2/32, fd00:7::2/128

[Peer]
# bob
PublicKey = %s
AllowedIPs = 10.7.0.3/32

[Peer]
# office
PublicKey = %s
AllowedIPs = 192.168.9.7/24
Endpoint = 192.0.2.1:51820
`, server.Private, alice.Public, psk, bob.Public, office.Public)
	p, err := svc.PlanTakeOver(ctx, &TakeOverFile{Data: []byte(conf)}, false, nil)
	if err != nil || len(p.Problems) > 0 {
		t.Fatalf("plan: %v %+v", err, p)
	}
	if !p.NewKey || p.PublicKey != server.Public || p.After.ListenPort != 51821 || p.After.MTU != 1380 ||
		strings.Join(p.After.Addresses, " ") != "10.7.0.1/24 fd00:7::1/64" || !slices.Equal(p.Ignored, []string{"PostUp"}) {
		t.Errorf("plan: %+v", p)
	}
	if len(p.Peers) != 3 || p.Peers[0].Name != "alice" || !p.Peers[0].PSK || p.Peers[1].Name != "bob" || !p.Peers[2].Endpoint || len(p.Peers[2].Addresses) != 0 {
		t.Fatalf("peers: %+v", p.Peers)
	}
	// Planning changed nothing.
	if k, _ := svc.ServerPublicKey(ctx); k == server.Public {
		t.Fatal("the plan changed the key")
	}

	// All or nothing: an unknown group writes neither key nor settings.
	if p, _, err := svc.TakeOver(ctx, &TakeOverFile{Data: []byte(conf)}, takeAll(p), false, nil, "nope", "admin"); !errors.Is(err, ErrTakeOver) || !slices.Equal(noteKeys(p), []string{"takeover.err_group"}) {
		t.Fatalf("unknown group: %v", err)
	}
	if k, _ := svc.ServerPublicKey(ctx); k == server.Public {
		t.Fatal("a refused take-over changed the key")
	}
	if s, _ := svc.Settings(ctx); s.ListenPort == 51821 {
		t.Fatal("a refused take-over changed the settings")
	}
	if p, _, err := svc.TakeOver(ctx, &TakeOverFile{Data: []byte(conf)}, make([]TakeOverChoice, 3), false, nil, "", "admin"); !errors.Is(err, ErrTakeOver) || !slices.Equal(noteKeys(p), []string{"takeover.err_none_chosen"}) {
		t.Fatalf("nothing chosen: %v", err)
	}
	if p, _, err := svc.TakeOver(ctx, &TakeOverFile{Data: []byte(conf)}, make([]TakeOverChoice, 2), false, nil, "", "admin"); !errors.Is(err, ErrTakeOver) || !slices.Equal(noteKeys(p), []string{"takeover.err_changed"}) {
		t.Fatalf("choices for another plan: %v", err)
	}

	// Bob is left out, and the office gets an address nobody in the file has.
	choices := takeAll(p)
	choices[1].Take = false
	choices[0].Name = " Alice's phone "
	choices[2].Name = ""
	_, clients, err := svc.TakeOver(ctx, &TakeOverFile{Data: []byte(conf)}, choices, false, nil, "", "admin")
	if err != nil || len(clients) != 2 {
		t.Fatalf("take over: %v %+v", err, clients)
	}
	if err := svc.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	a, o := clients[0], clients[1]
	if a.Name != "Alice's phone" || a.PublicKey != alice.Public || a.Managed() || a.KeyPending || !a.Enabled || strings.Join(a.Addresses, " ") != "10.7.0.2/32 fd00:7::2/128" || a.CreatedBy != "admin" {
		t.Errorf("alice: %+v", a)
	}
	if o.Name != "office" || strings.Join(o.Addresses, " ") != "10.7.0.4/32 fd00:7::3/128" || strings.Join(o.RoutedIPs, " ") != "192.168.9.0/24" {
		t.Errorf("office: %+v", o)
	}
	if priv, err := svc.serverPrivateKey(ctx); err != nil || priv != server.Private {
		t.Errorf("server key: %v", err)
	}
	// What the interface gets is what the devices know.
	snap, priv, err := svc.ownSnapshot(ctx)
	if err != nil || priv != server.Private || snap.ListenPort != 51821 || len(snap.Peers) != 2 {
		t.Fatalf("snapshot: %v %+v", err, snap)
	}
	for _, sp := range snap.Peers {
		if sp.PublicKey == alice.Public && sp.PresharedKey != psk {
			t.Error("alice's preshared key changed")
		}
	}
	// Neither key is stored in the clear.
	raw, _, _ := svc.Store.GetSetting(ctx, settingServerPrivate)
	stored, _ := svc.Store.GetClient(ctx, a.ID)
	if strings.Contains(raw, server.Private) || stored.PresharedKey == "" || strings.Contains(stored.PresharedKey, psk) {
		t.Error("a key is stored in the clear")
	}

	// Once more: only who is missing, and no settings.
	if _, _, err := svc.UpdateSettings(ctx, func(s *Settings) error { s.ListenPort = 51900; return nil }); err != nil {
		t.Fatal(err)
	}
	p, err = svc.PlanTakeOver(ctx, &TakeOverFile{Data: []byte(conf)}, false, nil)
	if err != nil || len(p.Problems) > 0 || p.NewKey || !p.Peers[0].Known || p.Peers[1].Known || !p.Peers[2].Known {
		t.Fatalf("second plan: %v %+v", err, p)
	}
	_, clients, err = svc.TakeOver(ctx, &TakeOverFile{Data: []byte(conf)}, takeAll(p), false, nil, "", "admin")
	if err != nil || len(clients) != 1 || clients[0].PublicKey != bob.Public {
		t.Fatalf("second: %v %+v", err, clients)
	}
	if s, _ := svc.Settings(ctx); s.ListenPort != 51900 {
		t.Errorf("port %d after adding clients", s.ListenPort)
	}

	// Another server's key would cut off the clients that are here now.
	other := strings.ReplaceAll(conf, server.Private, genKeys(t).Private)
	if p, _, err := svc.TakeOver(ctx, &TakeOverFile{Data: []byte(other)}, takeAll(p), false, nil, "", "admin"); !errors.Is(err, ErrTakeOver) || !slices.Equal(noteKeys(p), []string{"takeover.err_clients"}) {
		t.Errorf("another server: %v", err)
	}
}

func TestTakeOverProblems(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	server, a, b := genKeys(t), genKeys(t), genKeys(t)
	iface := func(rest string) string { return "[Interface]\nPrivateKey = " + server.Private + "\n" + rest }
	peer := func(k, ips string) string { return "[Peer]\nPublicKey = " + k + "\nAllowedIPs = " + ips + "\n" }
	port := "ListenPort = 51820\n"
	net := port + "Address = 10.7.0.1/24\n"
	var some []string
	for i := range 65 {
		some = append(some, fmt.Sprintf(", 172.16.%d.0/24", i))
	}
	for name, c := range map[string]struct {
		conf string
		want []string
	}{
		"not a configuration": {"hello", []string{"takeover.err_no_server", "takeover.err_line"}},
		"no peers":            {iface(net), []string{"takeover.err_no_peers"}},
		"a client's":          {iface("Address = 10.7.0.2/32\n") + peer(a.Public, "0.0.0.0/0, ::/0") + "Endpoint = 192.0.2.1:51820\n", []string{"takeover.err_client_config"}},
		"no port":             {iface("Address = 10.7.0.1/24\n") + peer(a.Public, "10.7.0.2/32"), []string{"takeover.err_missing"}},
		"no address":          {iface(port) + peer(a.Public, "10.7.0.2/32"), []string{"takeover.err_no_address"}},
		"host address":        {iface(port+"Address = 10.7.0.1\n") + peer(a.Public, "10.7.0.2/32"), []string{"takeover.err_address_net"}},
		"two networks":        {iface(net+"Address = 10.8.0.1/24\n") + peer(a.Public, "10.7.0.2/32"), []string{"takeover.err_settings"}},
		"MTU":                 {iface(net+"MTU = 100\n") + peer(a.Public, "10.7.0.2/32"), []string{"takeover.err_settings"}},
		"amnezia":             {iface(net+"Jc = 4\nJmin = 40\nJmax = 70\n") + peer(a.Public, "10.7.0.2/32"), []string{"takeover.err_amnezia"}},
		"same key":            {iface(net) + peer(a.Public, "10.7.0.2/32") + peer(a.Public, "10.7.0.3/32"), []string{"takeover.err_key_twice"}},
		"server's key":        {iface(net) + peer(server.Public, "10.7.0.2/32"), []string{"takeover.err_key_server"}},
		"same address":        {iface(net) + peer(a.Public, "10.7.0.2/32") + peer(b.Public, "10.7.0.2/32"), []string{"takeover.err_address_taken"}},
		"server's address":    {iface(net) + peer(a.Public, "10.7.0.1/32"), []string{"takeover.err_address_taken"}},
		"two addresses":       {iface(net) + peer(a.Public, "10.7.0.2/32, 10.7.0.3/32"), []string{"takeover.err_address_more"}},
		"whole VPN":           {iface(net) + peer(a.Public, "10.7.0.2/24"), []string{"takeover.err_network_vpn"}},
		"everything":          {iface(net) + peer(a.Public, "10.7.0.2/32, 0.0.0.0/0"), []string{"takeover.err_network_vpn"}},
		"same network":        {iface(net) + peer(a.Public, "10.7.0.2/32, 192.168.0.0/16") + peer(b.Public, "10.7.0.3/32, 192.168.9.0/24"), []string{"takeover.err_network_taken"}},
		"network and part":    {iface(net) + peer(a.Public, "192.168.9.0/24") + peer(b.Public, "192.168.0.0/24, 192.168.0.0/16"), []string{"takeover.err_network_taken"}},
		"too many networks":   {iface(net) + peer(a.Public, "10.7.0.2/32"+strings.Join(some, "")) + peer(b.Public, "10.7.0.3/32"), []string{"takeover.err_networks_many"}},
		"twice in one":        {iface(net) + peer(a.Public, "10.7.0.2/32, 10.7.0.2/32, 192.168.9.0/24, 192.168.9.1/24"), nil},
	} {
		p, err := svc.PlanTakeOver(ctx, &TakeOverFile{Data: []byte(c.conf)}, false, nil)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := noteKeys(p); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, p.Problems, c.want)
		}
	}
	// The address pool runs out for a peer that needs one.
	full := iface(port+"Address = 10.7.0.1/30\n") + peer(a.Public, "10.7.0.2/32") + peer(b.Public, "192.168.9.0/24")
	p, err := svc.PlanTakeOver(ctx, &TakeOverFile{Data: []byte(full)}, false, nil)
	if err != nil || len(p.Problems) > 0 {
		t.Fatalf("%v %v", err, p.Problems)
	}
	if p, _, err := svc.TakeOver(ctx, &TakeOverFile{Data: []byte(full)}, takeAll(p), false, nil, "", ""); !errors.Is(err, ErrTakeOver) || !slices.Equal(noteKeys(p), []string{"takeover.err_no_free"}) {
		t.Errorf("no free address: %v", err)
	}
	if cs, _ := svc.Store.ListClients(ctx, storeAll); len(cs) != 0 {
		t.Errorf("%d clients after refusals", len(cs))
	}
	var many strings.Builder
	many.WriteString(iface(net))
	for range MaxTakeOverPeers + 1 {
		many.WriteString(peer(a.Public, "10.7.0.2/32"))
	}
	if p, _ := svc.PlanTakeOver(ctx, &TakeOverFile{Data: []byte(many.String())}, false, nil); !slices.Equal(noteKeys(p), []string{"takeover.err_too_many"}) {
		t.Errorf("too many: %v", noteKeys(p))
	}
}

// The transaction itself refuses what no longer is as planned, also when
// another server that uses the database changed it.
func TestTakeOverStore(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	raw, had, _ := svc.Store.GetSetting(ctx, settingsKey)
	own, _ := svc.ServerPublicKey(ctx)
	base := func() *store.TakeOver {
		return &store.TakeOver{Name: settingsKey, Old: raw, Had: had, Settings: raw, KeyName: settingServerPublic, KeyWas: own,
			Keys:    map[string]string{settingServerPublic: "new"},
			Clients: []*store.Client{{ID: "a", Name: "a", PublicKey: "a"}, {ID: "b", Name: "b", PublicKey: "b"}}}
	}
	for name, f := range map[string]func(*store.TakeOver){
		"settings":  func(o *store.TakeOver) { o.Old += " " },
		"key":       func(o *store.TakeOver) { o.KeyWas = "x" },
		"no longer": func(o *store.TakeOver) { o.Had = false },
	} {
		o := base()
		f(o)
		if err := svc.Store.TakeOverServer(ctx, o); !errors.Is(err, store.ErrChanged) {
			t.Errorf("%s: %v", name, err)
		}
	}
	o := base()
	o.Clients[1].PublicKey = "a"
	if err := svc.Store.TakeOverServer(ctx, o); !errors.Is(err, store.ErrConflict) {
		t.Errorf("same key: %v", err)
	}
	if k, _ := svc.ServerPublicKey(ctx); k != own {
		t.Errorf("the key changed to %q", k)
	}
	if cs, _ := svc.Store.ListClients(ctx, storeAll); len(cs) != 0 {
		t.Errorf("%d clients", len(cs))
	}
	if _, err := svc.CreateClient(ctx, ClientInput{Name: "own", Enabled: true, Keepalive: -1}, ""); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.TakeOverServer(ctx, base()); !errors.Is(err, store.ErrChanged) {
		t.Errorf("with a client: %v", err)
	}
	// Clients are only added to the ones there were.
	o = base()
	o.Keys, o.Settings = nil, ""
	if err := svc.Store.TakeOverServer(ctx, o); !errors.Is(err, store.ErrChanged) {
		t.Errorf("a client that was not known: %v", err)
	}
	if o.Known, _ = svc.Store.ListClients(ctx, storeAll); len(o.Known) != 1 {
		t.Fatal("no client")
	}
	if err := svc.Store.TakeOverServer(ctx, o); err != nil {
		t.Errorf("the client was known: %v", err)
	}
}

// Networks behind the peers get routes, with those that are taken over.
func TestTakeOverRoutes(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	server, a, b, c := genKeys(t), genKeys(t), genKeys(t), genKeys(t)
	conf := fmt.Sprintf("[Interface]\nAddress = 10.0.0.1/24\nPrivateKey = %s\nListenPort = 51820\n", server.Private)
	for i, k := range []string{a.Public, b.Public, c.Public} {
		conf += fmt.Sprintf("[Peer]\nPublicKey = %s\nAllowedIPs = %s\n", k, []string{"10.0.0.2/32, 192.168.9.0/24", "10.0.1.7/32", "10.0.0.4/32, 64.0.0.0/2"}[i])
	}
	p, err := svc.PlanTakeOver(ctx, &TakeOverFile{Data: []byte(conf)}, false, nil)
	if err != nil || len(p.Problems) > 0 {
		t.Fatalf("%v %v", err, p.Problems)
	}
	if len(p.Peers[0].NoRoute) != 0 || len(p.Peers[2].NoRoute) != 1 {
		t.Errorf("without a route: %v %v", p.Peers[0].NoRoute, p.Peers[2].NoRoute)
	}
	routes := func() string {
		t.Helper()
		snap, _, err := svc.ownSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := PlanFromSnapshot(snap, "wireguard", time.Now(), svc.Log)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(wg.Strings(plan.Routes), " ")
	}
	ch := takeAll(p)
	ch[1].Take = false
	if _, _, err = svc.TakeOver(ctx, &TakeOverFile{Data: []byte(conf)}, ch, false, nil, "", ""); err != nil || routes() != "192.168.9.0/24" {
		t.Fatalf("%v, routes %s", err, routes())
	}
	// The device whose address is not in the VPN's network needs one too.
	ch = make([]TakeOverChoice, 3)
	ch[1].Take = true
	p, cs, err := svc.TakeOver(ctx, &TakeOverFile{Data: []byte(conf)}, ch, false, nil, "", "")
	if err != nil || len(cs) != 1 || p.NewKey || routes() != "10.0.1.7/32 192.168.9.0/24" {
		t.Fatalf("%v %v, routes %s", err, cs, routes())
	}
	// A second click takes nothing over, and is no mistake.
	if _, cs, err := svc.TakeOver(ctx, &TakeOverFile{Data: []byte(conf)}, ch, false, nil, "", ""); err != nil || len(cs) != 0 {
		t.Errorf("again: %v %v", err, cs)
	}
	// A worker gets no routes, and neither does a server that is turned off.
	w := mkLocation(t, svc, "b", "")
	if snap, err := svc.LocationSnapshot(ctx, w); err != nil || len(snap.Routes) != 0 {
		t.Errorf("a worker's routes: %v", err)
	}
	if err := svc.SaveMainLocation(ctx, locVersion(t, svc, store.MainLocation), "", false, []string{""}, 24); err != nil || routes() != "" {
		t.Errorf("turned off: %v, routes %s", err, routes())
	}
	if p, _ := svc.PlanTakeOver(ctx, &TakeOverFile{Data: []byte(conf)}, false, nil); !slices.Equal(noteKeys(p), []string{"takeover.err_main_off"}) {
		t.Errorf("turned off: %v", p.Problems)
	}
	svc.Cfg.Cluster.Mode = "" // where it counts as well
	if p, _ := svc.PlanTakeOver(ctx, &TakeOverFile{Data: []byte(conf)}, false, nil); !slices.Equal(noteKeys(p), []string{"takeover.err_main_off"}) || routes() != "" {
		t.Errorf("a server by itself: %v", p.Problems)
	}
}

// The clients of the group must be able to use this server.
func TestTakeOverGroupLocation(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	g := mkGroup(t, svc, "away")
	if err := svc.SaveMainLocation(ctx, locVersion(t, svc, store.MainLocation), "", true, []string{""}, 24); err != nil {
		t.Fatal(err)
	}
	conf := []byte(fmt.Sprintf("[Interface]\nAddress = 10.0.0.1/24\nPrivateKey = %s\nListenPort = 51820\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.0.0.2/32\n", genKeys(t).Private, genKeys(t).Public))
	one := []TakeOverChoice{{Take: true}}
	if p, _, err := svc.TakeOver(ctx, &TakeOverFile{Data: conf}, one, false, nil, g.ID, ""); !errors.Is(err, ErrTakeOver) || !slices.Equal(noteKeys(p), []string{"takeover.err_group_location"}) {
		t.Errorf("a group without the location: %v", err)
	}
	if _, cs, err := svc.TakeOver(ctx, &TakeOverFile{Data: conf}, one, false, nil, "", ""); err != nil || len(cs) != 1 {
		t.Errorf("no group: %v", err)
	}
}

// A server whose address is the one of its network gets another one there.
func TestTakeOverNetworkAddress(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	conf := fmt.Sprintf("[Interface]\nAddress = 10.252.1.0/24\nPrivateKey = %s\nListenPort = 51820\n", genKeys(t).Private)
	for i := 1; i <= 3; i++ {
		conf += fmt.Sprintf("[Peer]\nPublicKey = %s\nAllowedIPs = 10.252.1.%d/32\n", genKeys(t).Public, i)
	}
	p, err := svc.PlanTakeOver(ctx, &TakeOverFile{Data: []byte(conf)}, false, nil)
	if err != nil || len(p.Problems) > 0 || p.After.Addresses[0] != "10.252.1.4/24" || !slices.Equal(p.OwnAddress, []string{"10.252.1.0"}) {
		t.Fatalf("%v %v %v %v", err, p.Problems, p.After.Addresses, p.OwnAddress)
	}
	if _, cs, err := svc.TakeOver(ctx, &TakeOverFile{Data: []byte(conf)}, takeAll(p), false, nil, "", ""); err != nil || len(cs) != 3 {
		t.Errorf("%v", err)
	}
	svc = mainService(t)
	for addr, want := range map[string]string{"10.252.1.0/30": "takeover.err_no_free_server", "10.252.1.0/31": "takeover.err_settings"} {
		c := strings.ReplaceAll(conf, "10.252.1.0/24", addr)
		if p, err := svc.PlanTakeOver(ctx, &TakeOverFile{Data: []byte(c)}, false, nil); err != nil || !slices.Contains(noteKeys(p), want) {
			t.Errorf("%s: %v %v", addr, err, p.Problems)
		}
	}
}

// Many networks are compared in time.
// Only the usual table gets the routes, whatever it is called.
func TestTakeOverTable(t *testing.T) {
	svc := mainService(t)
	onHost(t, svc, false, "")
	for table, usual := range map[string]bool{"auto": true, "main": true, "254": true, "off": false, "1234": false} {
		conf := fmt.Sprintf("[Interface]\nAddress = 10.7.0.1/24\nPrivateKey = %s\nListenPort = 51820\nTable = %s\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.7.0.2/32, 192.168.9.0/24\n", genKeys(t).Private, table, genKeys(t).Public)
		p, err := svc.PlanTakeOver(context.Background(), &TakeOverFile{Data: []byte(conf)}, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		if (p.Table == "") != usual || (len(p.NoRoute()) == 0) != usual {
			t.Errorf("%s: table %q, no route to %v", table, p.Table, p.NoRoute())
		}
	}
}

func TestTakeOverManyNetworks(t *testing.T) {
	svc := mainService(t)
	var conf strings.Builder
	fmt.Fprintf(&conf, "[Interface]\nAddress = 10.7.0.1/20\nPrivateKey = %s\nListenPort = 51820\n", genKeys(t).Private)
	for i := range 500 {
		fmt.Fprintf(&conf, "[Peer]\nPublicKey = %s\nAllowedIPs = ", genKeys(t).Public)
		for j := range 64 {
			n := i*64 + j
			fmt.Fprintf(&conf, "11.%d.%d.%d/32,", n>>16, n>>8&255, n&255)
		}
		conf.WriteString("\n")
	}
	from := time.Now()
	p, err := svc.PlanTakeOver(context.Background(), &TakeOverFile{Data: []byte(conf.String())}, false, nil)
	if err != nil || len(p.Problems) > 0 || len(p.Peers) != 500 {
		t.Fatalf("%v %v", err, p.Problems)
	}
	if d := time.Since(from); d > 5*time.Second {
		t.Errorf("it took %s", d)
	}
}

// What a client has here meanwhile does not keep others from being taken over.
func TestTakeOverTaken(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	conf := fmt.Sprintf("[Interface]\nAddress = 10.8.0.1/24\nPrivateKey = %s\nListenPort = 51820\n", genKeys(t).Private)
	peer := func(nets string) {
		conf += fmt.Sprintf("[Peer]\nPublicKey = %s\nAllowedIPs = %s\n", genKeys(t).Public, nets)
	}
	peer("10.8.0.2/32")
	for _, nets := range []string{"10.8.0.5/32, 172.16.0.0/16", "10.8.0.6/32, 172.16.1.0/24", "10.8.0.7/32, 172.17.0.0/16", "10.8.0.8/32, 192.168.9.0/24"} {
		peer(nets)
	}
	file := &TakeOverFile{Data: []byte(conf)}
	if p, _ := svc.PlanTakeOver(ctx, file, false, nil); !slices.Equal(noteKeys(p), []string{"takeover.err_network_taken"}) {
		t.Fatalf("two peers with the same network: %v", p.Problems)
	}
	one := &TakeOverFile{Data: []byte(conf[:strings.Index(conf, "[Peer]")] + "[Peer]\nPublicKey = " + genKeys(t).Public + "\nAllowedIPs = 10.8.0.9/32\n")}
	if _, _, err := svc.TakeOver(ctx, one, make([]TakeOverChoice, 1), false, nil, "", ""); !errors.Is(err, ErrTakeOver) {
		t.Fatal(err)
	}
	if _, cs, err := svc.TakeOver(ctx, one, []TakeOverChoice{{Take: true}}, false, nil, "", ""); err != nil || len(cs) != 1 {
		t.Fatal(err)
	}
	for addr, nets := range map[string][]string{"10.8.0.2/32": nil, "10.8.0.20/32": {"172.16.1.128/25"}} {
		if _, err := svc.CreateClientNoSync(ctx, ClientInput{Name: addr, Enabled: true, Keepalive: -1, Addresses: []string{addr}, RoutedIPs: nets}, ""); err != nil {
			t.Fatal(err)
		}
	}
	p, err := svc.PlanTakeOver(ctx, file, false, nil)
	if err != nil || len(p.Problems) > 0 || p.NewKey {
		t.Fatalf("%v %v", err, p.Problems)
	}
	var got []string
	for _, peer := range p.Peers {
		s := ""
		if peer.Taken != nil {
			s = strings.TrimSpace(fmt.Sprintln(peer.Taken.Args...))
		}
		got = append(got, s)
	}
	want := []string{"5 10.8.0.2", "8 172.16.0.0/16 172.16.1.128/25", "11 172.16.1.0/24 172.16.1.128/25", "", ""}
	if !slices.Equal(got, want) {
		t.Errorf("taken: %q", got)
	}
	all := takeAll(p)
	if p, _, err := svc.TakeOver(ctx, file, all, false, nil, "", ""); !errors.Is(err, ErrTakeOver) || !slices.Equal(noteKeys(p), []string{"takeover.err_address_taken"}) {
		t.Errorf("one that a client has the address of: %v", err)
	}
	all[0].Take, all[1].Take, all[2].Take = false, false, false
	if _, cs, err := svc.TakeOver(ctx, file, all, false, nil, "", ""); err != nil || len(cs) != 2 {
		t.Errorf("the others: %v, %d", err, len(cs))
	}
}

// What was shown is confirmed once, and makes no route that it said there
// would not be.
func TestTakeOverOnce(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	onHost(t, svc, false, "")
	conf := fmt.Sprintf("[Interface]\nAddress = 10.7.0.1/24\nPrivateKey = %s\nListenPort = 51820\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.7.0.2/32, 10.5.0.0/16, 192.168.9.0/24\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.7.0.3/32\n",
		genKeys(t).Private, genKeys(t).Public, genKeys(t).Public)
	f := &TakeOverFile{Data: []byte(conf), ID: "a"}
	p, err := svc.PlanTakeOver(ctx, f, false, []netip.Addr{netip.MustParseAddr("10.5.5.5")})
	if err != nil || !slices.Equal(wg.Strings(p.NoRoute()), []string{"10.5.0.0/16"}) {
		t.Fatalf("%v %v", err, p.NoRoute())
	}
	f.NoRoute = p.NoRoute()
	// A choice that is refused can be corrected.
	if _, _, err := svc.TakeOver(ctx, f, make([]TakeOverChoice, 2), false, nil, "", ""); !errors.Is(err, ErrTakeOver) {
		t.Fatal(err)
	}
	if _, _, err := svc.TakeOver(ctx, f, takeAll(p), false, nil, "missing", ""); !errors.Is(err, ErrTakeOver) {
		t.Fatal(err)
	}
	other := []netip.Addr{netip.MustParseAddr("10.6.5.5")}
	_, cs, err := svc.TakeOver(ctx, f, takeAll(p), false, other, "", "")
	if err != nil || len(cs) != 2 {
		t.Fatal(err)
	}
	if st, _ := svc.Settings(ctx); !slices.Equal(st.RoutedNetworks, []string{"192.168.9.0/24"}) {
		t.Errorf("routes: %v", st.RoutedNetworks)
	}
	if _, cs, err := svc.TakeOver(ctx, f, takeAll(p), false, other, "", ""); err != nil || len(cs) != 0 {
		t.Errorf("a double click: %v", err)
	}
	if err := svc.Store.DeleteClient(ctx, cs[1]); err != nil {
		t.Fatal(err)
	}
	p, _, err = svc.TakeOver(ctx, f, takeAll(p), false, other, "", "")
	if !errors.Is(err, ErrTakeOver) || !p.Used || !slices.Equal(noteKeys(p), []string{"takeover.err_used"}) {
		t.Errorf("again, without one of the clients: %v %v", err, p.Problems)
	}
	if n, _ := svc.Store.ListClients(ctx, storeAll); len(n) != 1 {
		t.Errorf("%d clients", len(n))
	}
	f = &TakeOverFile{Data: f.Data, ID: "b"}
	if _, cs, err := svc.TakeOver(ctx, f, takeAll(p), false, other, "", ""); err != nil || len(cs) != 1 {
		t.Errorf("another preview: %v", err)
	}
}

// The VPN is not most of the internet, and its network is best not one that
// the host is in.
func TestTakeOverServerNetwork(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	onHost(t, svc, false, "")
	for addr, want := range map[string]string{
		"10.7.0.1/24": "", "130.0.0.1/1": "takeover.err_address_large", "10.0.1.1/24": "takeover.warn_shared",
		"10.0.1.129/25": "takeover.warn_shared", "10.0.0.1/8": "takeover.warn_shared",
	} {
		conf := fmt.Sprintf("[Interface]\nAddress = %s\nPrivateKey = %s\nListenPort = 51820\n[Peer]\nPublicKey = %s\n", addr, genKeys(t).Private, genKeys(t).Public)
		p, err := svc.PlanTakeOver(ctx, &TakeOverFile{Data: []byte(conf)}, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		got := strings.Join(noteKeys(p), " ")
		for _, n := range p.Warnings {
			got += n.Key
		}
		if got != want {
			t.Errorf("%s: %s", addr, got)
		}
	}
	// So with the settings, but one from before stays.
	set := func(addrs ...string) error {
		_, _, err := svc.UpdateSettings(ctx, func(s *Settings) error { s.Addresses = addrs; return nil })
		return err
	}
	if err := set("130.0.0.1/1"); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("a large network: %v", err)
	}
	st, _ := svc.Settings(ctx)
	st.Addresses = []string{"130.0.0.1/1"}
	raw, err := encodeSettings(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.SetSetting(ctx, settingsKey, raw); err != nil {
		t.Fatal(err)
	}
	if err := set("130.0.0.1/1", "fd00::1/64"); err != nil {
		t.Errorf("one from before: %v", err)
	}
	if err := set("130.0.0.1/1", "e000::1/3"); err == nil {
		t.Error("a large IPv6 network")
	}
}

// Servers that share a database do not give two clients the same address.
func TestClientAddressesTwoServers(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	other := &Service{Cfg: svc.Cfg, Store: svc.Store, Box: svc.Box, Device: svc.Device, Collector: svc.Collector, Firewall: svc.Firewall, Log: svc.Log}
	var wait sync.WaitGroup
	for _, s := range []*Service{svc, other} {
		wait.Go(func() {
			for i := range 25 {
				c, err := s.CreateClientNoSync(ctx, ClientInput{Name: "new", Enabled: true, Keepalive: -1}, "")
				if err != nil {
					t.Error(err)
				} else if i == 24 {
					in := InputFromClient(c)
					in.Addresses, in.Version = nil, store.ClientVersion(c, nil)
					if err := s.UpdateClient(ctx, c, in); err != nil {
						t.Error(err)
					}
				}
			}
		})
	}
	wait.Wait()
	cs, err := svc.Store.ListClients(ctx, storeAll)
	if err != nil || len(cs) != 50 {
		t.Fatalf("%v, %d clients", err, len(cs))
	}
	seen := map[string]bool{}
	for _, c := range cs {
		if len(c.Addresses) == 0 || seen[c.Addresses[0]] || c.CreatedAt == 0 {
			t.Fatalf("%v: twice, or incomplete", c.Addresses)
		}
		seen[c.Addresses[0]] = true
	}
}

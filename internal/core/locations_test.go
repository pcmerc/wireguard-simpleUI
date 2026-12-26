package core

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

func mainService(t *testing.T) *Service {
	t.Helper()
	var fail atomic.Bool
	svc := syncService(t, &fail)
	svc.Cfg.Cluster.Mode = config.ModeMain
	return svc
}

func mkClient(t *testing.T, svc *Service, name, group string) *store.Client {
	t.Helper()
	c, err := svc.CreateClient(context.Background(), ClientInput{Name: name, Enabled: true, Keepalive: -1, GroupID: group, PresharedKey: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func mkGroup(t *testing.T, svc *Service, name string) *store.Group {
	t.Helper()
	g := &store.Group{Name: name, ClientQuota: -1}
	if err := svc.Store.CreateGroup(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	return g
}

func mkLocation(t *testing.T, svc *Service, name string, groups ...string) *store.Location {
	t.Helper()
	ctx := context.Background()
	s, _ := svc.Settings(ctx)
	ls := NewLocationSettings(s)
	ls.Endpoint = strings.ToLower(name) + ".example.com"
	l, err := svc.CreateLocation(ctx, name, true, ls, groups)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// join joins a worker to l and returns the location as stored.
func join(t *testing.T, svc *Service, l *store.Location, pin string) *store.Location {
	t.Helper()
	ctx := context.Background()
	secret, _, err := svc.CreateJoinToken(ctx, l)
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := wg.GenerateKeyPair()
	got, err := svc.JoinLocation(ctx, JoinRequest{Secret: secret, Pin: pin, PublicKey: kp.Public, Implementation: "wireguard", Version: "0.7.0"}, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func pinOf(s string) string { return strings.Repeat(s, 64/len(s)) }

func peerKeys(s *Snapshot) []string {
	var out []string
	for _, p := range s.Peers {
		out = append(out, p.PublicKey)
	}
	slices.Sort(out)
	return out
}

func keys(clients ...*store.Client) []string {
	var out []string
	for _, c := range clients {
		out = append(out, c.PublicKey)
	}
	slices.Sort(out)
	return out
}

func locIDs(ls []LocationInfo) []string {
	var out []string
	for _, l := range ls {
		out = append(out, l.ID)
	}
	return out
}

// A standalone server has no workers, and serves the clients that may use it:
// the data may be that of a distributed one, and what a client may use does
// not depend on the mode.
func TestStandaloneLocations(t *testing.T) {
	ctx := context.Background()
	var fail atomic.Bool
	svc := syncService(t, &fail)
	g := mkGroup(t, svc, "staff")
	c, d := mkClient(t, svc, "laptop", g.ID), mkClient(t, svc, "desktop", "")
	check := func(what string, restricted bool, serves ...bool) {
		t.Helper()
		if err := svc.apply(ctx); err != nil {
			t.Fatal(err)
		}
		if got := livePeers(t, svc, c, d); !slices.Equal(got, serves) {
			t.Errorf("%s: serves %v, want %v", what, got, serves)
		}
		if got, err := MainRestricted(ctx, svc.Cfg, svc.Store); got != restricted || err != nil {
			t.Errorf("%s: restricted %t %v", what, got, err)
		}
		for i, c := range []*store.Client{c, d} {
			var want []string
			if serves[i] {
				want = []string{store.MainLocation}
			}
			if locs, err := svc.ClientLocations(ctx, c); err != nil || !slices.Equal(locIDs(locs), want) {
				t.Errorf("%s: %s has %v, want %v (%v)", what, c.Name, locIDs(locs), want, err)
			}
			if _, err := svc.ClientConfig(ctx, c, store.MainLocation); serves[i] && err != nil || !serves[i] && !errors.Is(err, ErrLocation) {
				t.Errorf("%s: configuration of %s: %v", what, c.Name, err)
			}
		}
	}
	check("new", false, true, true)
	assign := func(groups ...string) {
		t.Helper()
		if err := svc.Store.SetLocationGroups(ctx, store.MainLocation, groups); err != nil {
			t.Fatal(err)
		}
	}
	assign("")
	check("without staff", true, false, true)
	assign(g.ID)
	check("without those that have no group", true, true, false)
	assign(g.ID, "")
	check("all again", false, true, true)
	if _, _, err := svc.saveSettings(ctx, func(s *Settings) error { s.MainLocationOff = true; return nil }, nil); err != nil {
		t.Fatal(err)
	}
	check("main location off", true, false, false)
	if _, _, err := svc.saveSettings(ctx, func(s *Settings) error { s.MainLocationOff = false; return nil }, nil); err != nil {
		t.Fatal(err)
	}
	// A client that is narrowed to a worker is not served here, and neither
	// does its key count as one of this server.
	svc.Cfg.Cluster.Mode = config.ModeMain
	fra := mkLocation(t, svc, "fra", g.ID)
	if err := svc.SetClientLocations(ctx, c, []string{fra.ID}); err != nil {
		t.Fatal(err)
	}
	if yes, err := MainRestricted(ctx, svc.Cfg, svc.Store); yes || err != nil {
		t.Errorf("a main server: %t %v", yes, err)
	}
	svc.Cfg.Cluster.Mode = ""
	check("narrowed to a worker", true, false, true)
	if _, err := svc.CreateLocation(ctx, "fra", true, LocationSettings{}, nil); err == nil {
		t.Fatal("a standalone server created a location")
	}
	if _, err := svc.JoinLocation(ctx, JoinRequest{Secret: make([]byte, JoinSecretLen)}, ""); !errors.Is(err, ErrJoin) {
		t.Fatalf("join on a standalone server: %v", err)
	}
	if _, err := svc.WorkerByPin(ctx, pinOf("a")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("worker on a standalone server: %v", err)
	}
}

// Clients get the locations of their group, narrowed by their own list;
// the main server serves only the clients that may use it.
func TestLocationAssignments(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	g1, g2 := mkGroup(t, svc, "g1"), mkGroup(t, svc, "g2")
	fra := mkLocation(t, svc, "Frankfurt", g1.ID)
	a, b, c, d := mkClient(t, svc, "a", g1.ID), mkClient(t, svc, "b", g2.ID), mkClient(t, svc, "c", ""), mkClient(t, svc, "d", g1.ID)
	if err := svc.SetClientLocations(ctx, d, []string{store.MainLocation}); err != nil {
		t.Fatal(err)
	}
	if got := livePeers(t, svc, a, b, c, d); slices.Contains(got, false) {
		t.Fatalf("main peers %v", got)
	}
	snap, err := svc.LocationSnapshot(ctx, fra)
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Enabled || !slices.Equal(peerKeys(snap), keys(a)) {
		t.Fatalf("Frankfurt serves %v, want only a", peerKeys(snap))
	}
	for _, x := range []struct {
		c    *store.Client
		want []string
	}{{a, []string{"main", fra.ID}}, {b, []string{"main"}}, {c, []string{"main"}}, {d, []string{"main"}}} {
		locs, err := svc.ClientLocations(ctx, x.c)
		if err != nil || !slices.Equal(locIDs(locs), x.want) {
			t.Errorf("%s: locations %v, want %v (%v)", x.c.Name, locIDs(locs), x.want, err)
		}
	}
	if err := svc.SetClientLocations(ctx, d, []string{"nope"}); err == nil {
		t.Fatal("an unknown location was accepted")
	}

	// The clients without a group get the locations of group "".
	if err := svc.UpdateLocation(ctx, fra, locVersion(t, svc, fra.ID), "Frankfurt", true, mustSettings(t, fra), []string{g1.ID, ""}); err != nil {
		t.Fatal(err)
	}
	snap, _ = svc.LocationSnapshot(ctx, fra)
	if !slices.Equal(peerKeys(snap), keys(a, c)) {
		t.Fatalf("Frankfurt serves %v, want a and c", peerKeys(snap))
	}

	// Switching the main location off makes the main server control-only.
	if err := svc.SaveMainLocation(ctx, locVersion(t, svc, store.MainLocation), "Zurich", false, []string{g1.ID, g2.ID, ""}, 24); err != nil {
		t.Fatal(err)
	}
	if got := livePeers(t, svc, a, b, c, d); slices.Contains(got, true) {
		t.Fatalf("a control-only main server kept peers: %v", got)
	}
	if _, err := svc.ClientConfig(ctx, a, store.MainLocation); !errors.Is(err, ErrLocation) {
		t.Fatalf("config of a switched-off main server: %v", err)
	}
	if err := svc.SaveMainLocation(ctx, locVersion(t, svc, store.MainLocation), "Zurich", true, []string{g2.ID}, 24); err != nil {
		t.Fatal(err)
	}
	if got := livePeers(t, svc, a, b, c, d); !slices.Equal(got, []bool{false, true, false, false}) {
		t.Fatalf("main peers with only g2 assigned: %v", got)
	}
	if err := svc.SaveMainLocation(ctx, locVersion(t, svc, store.MainLocation), "frankfurt", true, nil, 24); err == nil {
		t.Fatal("the main server took the name of another location")
	}
	if err := svc.SaveMainLocation(ctx, locVersion(t, svc, store.MainLocation), "Zurich", true, []string{"no-such-group"}, 24); err == nil {
		t.Fatal("an unknown group was accepted")
	}
	if err := svc.SaveMainLocation(ctx, locVersion(t, svc, store.MainLocation), "Zurich", true, nil, 0); err == nil {
		t.Fatal("an offline limit of 0 hours was accepted")
	}

	// A disabled location serves nobody and offers no configs.
	if err := svc.UpdateLocation(ctx, fra, locVersion(t, svc, fra.ID), "Frankfurt", false, mustSettings(t, fra), []string{g1.ID}); err != nil {
		t.Fatal(err)
	}
	snap, _ = svc.LocationSnapshot(ctx, fra)
	if snap.Enabled || len(snap.Peers) != 0 {
		t.Fatalf("a disabled location serves %v", peerKeys(snap))
	}
	if _, err := svc.ClientConfig(ctx, a, fra.ID); !errors.Is(err, ErrLocation) {
		t.Fatalf("config of a disabled location: %v", err)
	}

	// Deleting a group moves its clients to the clients without a group,
	// which may now use no location: the main server has only g2.
	if _, err := svc.DeleteGroup(ctx, g1.ID); err != nil {
		t.Fatal(err)
	}
	a, _ = svc.Store.GetClient(ctx, a.ID)
	if locs, err := svc.ClientLocations(ctx, a); err != nil || len(locs) != 0 {
		t.Fatalf("locations after the group was deleted: %v %v", locIDs(locs), err)
	}
}

// Deleting a location or a group never lets a client use a location it
// may not use now.
func TestDeleteKeepsLocations(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	g := mkGroup(t, svc, "staff")
	empty := mkGroup(t, svc, "contractors")
	fra := mkLocation(t, svc, "Frankfurt", g.ID, "")
	ams := mkLocation(t, svc, "Amsterdam", "")
	if err := svc.Store.SetLocationGroups(ctx, store.MainLocation, []string{g.ID, ""}); err != nil {
		t.Fatal(err)
	}
	only := mkClient(t, svc, "only-frankfurt", g.ID)
	if err := svc.SetClientLocations(ctx, only, []string{fra.ID}); err != nil {
		t.Fatal(err)
	}
	both := mkClient(t, svc, "both", g.ID)
	if err := svc.SetClientLocations(ctx, both, []string{fra.ID, store.MainLocation}); err != nil {
		t.Fatal(err)
	}
	all := mkClient(t, svc, "group-default", g.ID)
	stuck := mkClient(t, svc, "no-location", empty.ID)
	ids := func(c *store.Client) []string {
		t.Helper()
		c, err := svc.Store.GetClient(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		locs, err := svc.ClientLocations(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		out := locIDs(locs)
		slices.Sort(out)
		return out
	}
	sorted := func(s ...string) []string { slices.Sort(s); return s }

	// A client narrowed to the location alone keeps it from being deleted.
	var we *WidenError
	if err := svc.DeleteLocation(ctx, fra); !errors.As(err, &we) || !slices.Equal(we.Clients, []string{"only-frankfurt"}) {
		t.Fatalf("deleting a location a client is narrowed to: %v", err)
	}
	if _, err := svc.Store.GetLocation(ctx, fra.ID); err != nil {
		t.Fatalf("the location was deleted: %v", err)
	}
	if got := ids(only); !slices.Equal(got, []string{fra.ID}) {
		t.Fatalf("locations of the narrowed client: %v", got)
	}

	// Deleting a group whose clients may use no location is refused: as
	// clients without a group they would gain all of its locations.
	if _, err := svc.DeleteGroup(ctx, empty.ID); !errors.As(err, &we) || !slices.Equal(we.Clients, []string{"no-location"}) {
		t.Fatalf("deleting a group without locations: %v", err)
	}
	if _, err := svc.Store.GetGroup(ctx, empty.ID); err != nil {
		t.Fatalf("the group was deleted: %v", err)
	}
	if got := ids(stuck); len(got) != 0 {
		t.Fatalf("locations of a client whose group has none: %v", got)
	}

	// Deleting the group keeps each client's locations: the clients
	// without a group may also use Amsterdam, which none of them may now.
	before := map[string][]string{}
	for _, c := range []*store.Client{only, both, all} {
		before[c.ID] = ids(c)
	}
	if !slices.Equal(before[all.ID], sorted(store.MainLocation, fra.ID)) {
		t.Fatalf("locations of the group's clients: %v", before[all.ID])
	}
	if _, err := svc.DeleteGroup(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	for _, c := range []*store.Client{only, both, all} {
		if got := ids(c); !slices.Equal(got, before[c.ID]) {
			t.Fatalf("%s: locations %v after the group was deleted, %v before", c.Name, got, before[c.ID])
		}
	}
	snap, err := svc.LocationSnapshot(ctx, ams)
	if err != nil || len(snap.Peers) != 0 {
		t.Fatalf("Amsterdam serves %v %v", peerKeys(snap), err)
	}

	// A location can be deleted once no client is narrowed to it alone.
	if err := svc.SetClientLocations(ctx, only, []string{fra.ID, store.MainLocation}); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteLocation(ctx, fra); err != nil {
		t.Fatal(err)
	}
	if got := ids(only); !slices.Equal(got, []string{store.MainLocation}) {
		t.Fatalf("locations after the location was deleted: %v", got)
	}
}

// locVersion is the version of the location id as its page would send it now.
func locVersion(t *testing.T, svc *Service, id string) string {
	t.Helper()
	li, err := svc.Location(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return li.Version()
}

func mustSettings(t *testing.T, l *store.Location) LocationSettings {
	t.Helper()
	li, err := workerInfo(l, nil)
	if err != nil {
		t.Fatal(err)
	}
	return li.Settings
}

// A client's config for a worker location has that location's key,
// endpoint and settings, and a preshared key of its own that the worker's
// snapshot shares.
func TestLocationConfig(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	g := mkGroup(t, svc, "staff")
	fra := mkLocation(t, svc, "Frankfurt", g.ID)
	c := mkClient(t, svc, "laptop", g.ID)
	if _, err := svc.ClientConfig(ctx, c, fra.ID); !errors.Is(err, ErrLocationNotReady) {
		t.Fatalf("config before the worker joined: %v", err)
	}
	ls := mustSettings(t, fra)
	ls.DNS, ls.AllowedIPs, ls.MTU, ls.ListenPort = []string{"9.9.9.9"}, []string{"192.168.50.0/24"}, 1380, 51999
	if err := svc.UpdateLocation(ctx, fra, locVersion(t, svc, fra.ID), "Frankfurt", true, ls, []string{g.ID}); err != nil {
		t.Fatal(err)
	}
	fra = join(t, svc, fra, pinOf("ab"))

	main, err := svc.ClientConfig(ctx, c, store.MainLocation)
	if err != nil {
		t.Fatal(err)
	}
	at, err := svc.ClientConfig(ctx, c, fra.ID)
	if err != nil {
		t.Fatal(err)
	}
	field := func(conf, key string) string {
		for _, line := range strings.Split(conf, "\n") {
			if k, v, ok := strings.Cut(line, " = "); ok && k == key {
				return v
			}
		}
		return ""
	}
	serverPub, _ := svc.ServerPublicKey(ctx)
	if field(main, "PublicKey") != serverPub || field(main, "Endpoint") != "vpn.example.com:51820" {
		t.Fatalf("main config:\n%s", main)
	}
	if field(at, "PublicKey") != fra.PublicKey || field(at, "Endpoint") != "frankfurt.example.com:51999" ||
		field(at, "DNS") != "9.9.9.9" || field(at, "AllowedIPs") != "192.168.50.0/24" || field(at, "MTU") != "1380" {
		t.Fatalf("Frankfurt config:\n%s", at)
	}
	if field(at, "PrivateKey") != field(main, "PrivateKey") || field(at, "Address") != field(main, "Address") {
		t.Fatal("a client must keep its key and address at every location")
	}
	if field(at, "PresharedKey") == "" || field(at, "PresharedKey") == field(main, "PresharedKey") {
		t.Fatal("each location needs its own preshared key")
	}
	snap, err := svc.LocationSnapshot(ctx, fra)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Peers) != 1 || snap.Peers[0].PresharedKey != field(at, "PresharedKey") || snap.ListenPort != 51999 || snap.MTU != 1380 {
		t.Fatalf("snapshot %+v", snap)
	}
	// The snapshot holds no client private key.
	for _, p := range snap.Peers {
		if strings.Contains(p.PublicKey+p.PresharedKey, field(main, "PrivateKey")) {
			t.Fatal("a snapshot holds a private key")
		}
	}
	if snap.OfflineLimit != 24*3600 {
		t.Fatalf("offline limit %d", snap.OfflineLimit)
	}

	if got := ConfigFilenameAt(c, LocationInfo{Main: true}); got != "laptop.conf" {
		t.Errorf("main filename %q", got)
	}
	for name, want := range map[string]string{"Frankfurt am Main": "laptop-Frankf.conf", "": "laptop-loc.conf"} {
		if got := ConfigFilenameAt(c, LocationInfo{Name: name}); got != want {
			t.Errorf("filename at %q: %q, want %q", name, got, want)
		}
	}
	long := &store.Client{Name: "a-very-long-client-name"}
	if got := ConfigFilenameAt(long, LocationInfo{Name: "Frankfurt"}); len(strings.TrimSuffix(got, ".conf")) != 15 {
		t.Errorf("long filename %q", got)
	}
}

func TestJoin(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	fra := mkLocation(t, svc, "Frankfurt")
	secret, exp, err := svc.CreateJoinToken(ctx, fra)
	if err != nil || len(secret) != JoinSecretLen || time.Until(exp) < 23*time.Hour {
		t.Fatalf("token %x %v %v", secret, exp, err)
	}
	kp, _ := wg.GenerateKeyPair()
	ok := JoinRequest{Secret: secret, Pin: pinOf("a1"), PublicKey: kp.Public, Implementation: "wireguard", Version: "0.7.0"}
	for name, r := range map[string]JoinRequest{
		"bad key":     {Secret: secret, Pin: ok.Pin, PublicKey: "x", Implementation: "wireguard", Version: "1"},
		"bad pin":     {Secret: secret, Pin: "zz", PublicKey: kp.Public, Implementation: "wireguard", Version: "1"},
		"bad impl":    {Secret: secret, Pin: ok.Pin, PublicKey: kp.Public, Implementation: "x;y", Version: "1"},
		"bad version": {Secret: secret, Pin: ok.Pin, PublicKey: kp.Public, Implementation: "wireguard", Version: "<script>"},
	} {
		if _, err := svc.JoinLocation(ctx, r, ""); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	wrong := ok
	wrong.Secret = secure.RandomBytes(JoinSecretLen)
	if _, err := svc.JoinLocation(ctx, wrong, ""); !errors.Is(err, ErrJoin) {
		t.Fatalf("wrong secret: %v", err)
	}
	l, err := svc.JoinLocation(ctx, ok, "192.0.2.1")
	if err != nil || l.ID != fra.ID || l.PublicKey != kp.Public {
		t.Fatalf("join: %+v %v", l, err)
	}
	if _, err := svc.JoinLocation(ctx, ok, ""); !errors.Is(err, ErrJoin) {
		t.Fatalf("a token worked twice: %v", err)
	}
	if got, err := svc.WorkerByPin(ctx, ok.Pin); err != nil || got.ID != fra.ID {
		t.Fatalf("worker by pin: %v %v", got, err)
	}
	// A new worker with a new token replaces the old one.
	join(t, svc, l, pinOf("b2"))
	if _, err := svc.WorkerByPin(ctx, ok.Pin); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the replaced worker is still known: %v", err)
	}
	entries, _, _ := svc.Store.ListAudit(ctx, store.AuditFilter{Query: "location.joined"}, 10, 0)
	if len(entries) != 2 {
		t.Fatalf("audit: %d entries", len(entries))
	}
	// A deleted location's worker is refused.
	if err := svc.DeleteLocation(ctx, l); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.WorkerByPin(ctx, pinOf("b2")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("worker of a deleted location: %v", err)
	}
}

func TestLocationValidation(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	s, _ := svc.Settings(ctx)
	good := NewLocationSettings(s)
	good.Endpoint = "fra.example.com"
	mkLocation(t, svc, "Frankfurt")
	for name, c := range map[string]struct {
		name string
		mod  func(*LocationSettings)
	}{
		"no name":       {"", nil},
		"control chars": {"a\x00b", nil},
		"long name":     {strings.Repeat("x", 65), nil},
		"same name":     {"FRANKFURT", nil},
		"no endpoint":   {"x", func(l *LocationSettings) { l.Endpoint = "" }},
		"bad endpoint":  {"x", func(l *LocationSettings) { l.Endpoint = "a b; rm" }},
		"bad port":      {"x", func(l *LocationSettings) { l.ListenPort = 0 }},
		"bad dns":       {"x", func(l *LocationSettings) { l.DNS = []string{"not dns!"} }},
		"bad allowed":   {"x", func(l *LocationSettings) { l.AllowedIPs = []string{"10.0.0.0/33"} }},
		"bad mtu":       {"x", func(l *LocationSettings) { l.MTU = 100 }},
		"bad backend":   {"x", func(l *LocationSettings) { l.FirewallBackend = "pf" }},
		"bad wan":       {"x", func(l *LocationSettings) { l.WANInterface = "eth0;reboot" }},
		"isolation":     {"x", func(l *LocationSettings) { l.FirewallBackend, l.ClientIsolation = firewall.BackendNone, true }},
	} {
		ls := good
		if c.mod != nil {
			c.mod(&ls)
		}
		if _, err := svc.CreateLocation(ctx, c.name, true, ls, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := svc.CreateLocation(ctx, "Paris", true, good, []string{"missing"}); err == nil {
		t.Error("an unknown group was accepted")
	}
}

func TestPlanFromSnapshot(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	now := time.Now()
	kp1, _ := wg.GenerateKeyPair()
	kp2, _ := wg.GenerateKeyPair()
	base := func() *Snapshot {
		return &Snapshot{
			Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/24"}, FirewallBackend: "nftables",
			Peers: []SnapshotPeer{
				{ID: "a1", PublicKey: kp1.Public, AllowedIPs: []string{"10.8.0.2/32"}, Filter: true, Allow: []string{"192.168.1.0/24 tcp 443", "junk"}, HostDNS: []string{"10.8.0.1"}},
				{ID: "b2", PublicKey: kp2.Public, AllowedIPs: []string{"10.8.0.3/32"}},
			},
		}
	}
	p, err := PlanFromSnapshot(base(), "wireguard", now, log)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Device.Peers) != 2 || len(p.Spec.Clients) != 2 || len(p.Spec.Clients[0].Within) != 1 || len(p.Spec.Clients[0].Within[0]) != 1 || len(p.Spec.Clients[0].HostDNS) != 1 || p.Device.Amnezia != nil {
		t.Fatalf("plan %+v", p)
	}
	for name, mod := range map[string]func(*Snapshot){
		"expired":       func(s *Snapshot) { s.Peers[1].ExpiresAt = now.Unix() },
		"bad id":        func(s *Snapshot) { s.Peers[1].ID = "B 2" },
		"bad key":       func(s *Snapshot) { s.Peers[1].PublicKey = "x" },
		"duplicate key": func(s *Snapshot) { s.Peers[1].PublicKey = kp1.Public },
		"bad psk":       func(s *Snapshot) { s.Peers[1].PresharedKey = "x" },
		"bad address":   func(s *Snapshot) { s.Peers[1].AllowedIPs = []string{"x"} },
		"no address":    func(s *Snapshot) { s.Peers[1].AllowedIPs = nil },
	} {
		s := base()
		mod(s)
		p, err := PlanFromSnapshot(s, "wireguard", now, log)
		if err != nil || len(p.Device.Peers) != 1 || p.PeerIDs[0] != "a1" {
			t.Errorf("%s: %v %v", name, p, err)
		}
	}
	s := base()
	s.Enabled = false
	if p, err := PlanFromSnapshot(s, "wireguard", now, log); err != nil || len(p.Device.Peers) != 0 || len(p.Spec.Clients) != 0 {
		t.Fatalf("disabled: %v %v", p, err)
	}
	for name, mod := range map[string]func(*Snapshot){
		"no addresses": func(s *Snapshot) { s.Addresses = nil },
		"bad port":     func(s *Snapshot) { s.ListenPort = 70000 },
		"bad mtu":      func(s *Snapshot) { s.MTU = 10 },
		"bad backend":  func(s *Snapshot) { s.FirewallBackend = "x" },
		"bad wan":      func(s *Snapshot) { s.WANInterface = "$(reboot)" },
	} {
		s := base()
		mod(s)
		if _, err := PlanFromSnapshot(s, "wireguard", now, log); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	s = base()
	s.Amnezia = wg.Amnezia{Jc: 4, Jmin: 40, Jmax: 70}
	if p, err := PlanFromSnapshot(s, "amneziawg", now, log); err != nil || p.Device.Amnezia == nil || p.Device.Amnezia.Jc != 4 {
		t.Fatalf("amnezia: %v %v", p, err)
	}
	if a := (wg.Amnezia{Jc: 4, H1: 1, H2: 7, H4: 4}).Plain(); a != (wg.Amnezia{Jc: 4, H2: 7}) {
		t.Errorf("what older workers do not know: %+v", a)
	}
	if h1, h2 := base().Hash(), base().Hash(); h1 != h2 || h1 == s.Hash() {
		t.Fatal("hash")
	}
}

// Worker reports add their clients' statistics to the main server's.
func TestLocationStats(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	g := mkGroup(t, svc, "staff")
	fra := join(t, svc, mkLocation(t, svc, "Frankfurt", g.ID), pinOf("cd"))
	c := mkClient(t, svc, "laptop", g.ID)
	now := time.Now()
	svc.Collector.Ingest([]wg.PeerStat{{PublicKey: c.PublicKey, RxBytes: 100, TxBytes: 10, LatestHandshake: now.Add(-time.Hour), Endpoint: "198.51.100.1:1"}}, now)
	svc.LocationReport(ctx, fra, Report{
		Version: "0.7.0", Implementation: "wireguard", Applied: strings.Repeat("a", 64), Error: "bad\x00",
		Peers: []wg.PeerStat{{PublicKey: c.PublicKey, RxBytes: 5, TxBytes: 7, LatestHandshake: now, Endpoint: "203.0.113.5:2"}},
	})
	st := svc.PeerStats()[c.PublicKey]
	if st.RxBytes != 105 || st.TxBytes != 17 || st.Endpoint != "203.0.113.5:2" {
		t.Fatalf("merged %+v", st)
	}
	one, ok := svc.PeerStat(c.PublicKey)
	if !ok || one.RxBytes != 105 || one.Endpoint != "203.0.113.5:2" {
		t.Fatalf("peer stat %+v", one)
	}
	at := svc.PeerStatsAt(c.PublicKey)
	if len(at) != 2 {
		t.Fatalf("per location %+v", at)
	}
	status, ok := svc.LocationStatusOf(fra.ID)
	if !ok || !status.Online(time.Now()) || status.Version != "0.7.0" || status.Error != "bad" {
		t.Fatalf("status %+v", status)
	}
	if l, _ := svc.Store.GetLocation(ctx, fra.ID); l.LastSeen == 0 {
		t.Fatal("contact not recorded")
	}
	svc.LocationReport(ctx, fra, Report{Version: "<b>", Implementation: "x"})
	if status, _ := svc.LocationStatusOf(fra.ID); status.Version != "unknown" || status.Implementation != "unknown" {
		t.Fatalf("unchecked report %+v", status)
	}
	for in, want := range map[string]string{
		"": "", "\n": "",
		"iptables-restore: exit status 2:\nError occurred at line: 2\r\n\tTry again": "iptables-restore: exit status 2: Error occurred at line: 2 Try again",
		"abc\u202edef\xff":       "abcdef",
		strings.Repeat("ü", 500): strings.Repeat("ü", 500),
		strings.Repeat("ü", 501): strings.Repeat("ü", 499) + "…",
	} {
		svc.LocationReport(ctx, fra, Report{Version: "0.7.0", Implementation: "wireguard", Error: in})
		if status, _ := svc.LocationStatusOf(fra.ID); status.Error != want {
			t.Errorf("the error %q is shown as %q", in, status.Error)
		}
	}
	// A worker's statistics count only for the clients its location serves.
	other := mkClient(t, svc, "desktop", "")
	stranger, _ := wg.GenerateKeyPair()
	svc.LocationReport(ctx, fra, Report{Version: "0.7.0", Implementation: "wireguard", Peers: []wg.PeerStat{
		{PublicKey: other.PublicKey, RxBytes: 1 << 30, LatestHandshake: now},
		{PublicKey: stranger.Public, RxBytes: 1 << 30, LatestHandshake: now},
		{PublicKey: c.PublicKey, RxBytes: 6, TxBytes: 8, LatestHandshake: now},
	}})
	if _, ok := svc.PeerStat(other.PublicKey); ok {
		t.Fatal("statistics of a client the location does not serve were counted")
	}
	if _, ok := svc.PeerStats()[stranger.Public]; ok {
		t.Fatal("statistics of an unknown key were counted")
	}
	if got := svc.LocationPeerStats(fra.ID); len(got) != 1 || got[c.PublicKey].RxBytes != 6 {
		t.Fatalf("location statistics %+v", got)
	}
	// Nor once a client is disabled or the location is.
	if _, err := svc.SetClientsEnabled(ctx, []*store.Client{c}, false, nil); err != nil {
		t.Fatal(err)
	}
	disabled := *fra
	disabled.Enabled = false
	for _, l := range []*store.Location{fra, &disabled} {
		svc.LocationReport(ctx, l, Report{Version: "0.7.0", Implementation: "wireguard", Peers: []wg.PeerStat{
			{PublicKey: c.PublicKey, RxBytes: 1 << 30, LatestHandshake: now},
		}})
		if st, ok := svc.LocationPeerStats(fra.ID)[c.PublicKey]; ok {
			t.Fatalf("statistics counted: %+v", st)
		}
		if _, err := svc.SetClientsEnabled(ctx, []*store.Client{c}, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	// Deleting the location drops its statistics.
	if err := svc.DeleteLocation(ctx, fra); err != nil {
		t.Fatal(err)
	}
	if len(svc.PeerStatsAt(c.PublicKey)) != 1 {
		t.Fatal("statistics of a deleted location remain")
	}
}

// Traffic adds up without wrapping around, and status messages lose
// characters that could make them read differently.
func TestLocationStatsBounds(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	g := mkGroup(t, svc, "staff")
	fra := join(t, svc, mkLocation(t, svc, "Frankfurt", g.ID), pinOf("cd"))
	ams := join(t, svc, mkLocation(t, svc, "Amsterdam", g.ID), pinOf("ef"))
	c := mkClient(t, svc, "laptop", g.ID)
	now := time.Now()
	for _, l := range []*store.Location{fra, ams} {
		svc.LocationReport(ctx, l, Report{Version: "0.7.1", Implementation: "wireguard", Error: "apply \u202egnissim\u202c failed\u200b",
			Peers: []wg.PeerStat{{PublicKey: c.PublicKey, RxBytes: math.MaxInt64, TxBytes: math.MaxInt64 - 1, LatestHandshake: now}}})
	}
	if st := svc.PeerStats()[c.PublicKey]; st.RxBytes != math.MaxInt64 || st.TxBytes != math.MaxInt64 {
		t.Fatalf("sums %+v", st)
	}
	if st, _ := svc.PeerStat(c.PublicKey); st.RxBytes != math.MaxInt64 || st.TxBytes != math.MaxInt64 {
		t.Fatalf("sum %+v", st)
	}
	if st, _ := svc.LocationStatusOf(fra.ID); st.Error != "apply gnissim failed" {
		t.Fatalf("error %q", st.Error)
	}
}

// One worker serves one location: a worker that joined one cannot join
// another with the same identity.
func TestJoinUniquePin(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	join(t, svc, mkLocation(t, svc, "Frankfurt"), pinOf("ab"))
	ams := mkLocation(t, svc, "Amsterdam")
	secret, _, err := svc.CreateJoinToken(ctx, ams)
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := wg.GenerateKeyPair()
	var ve *ValidationError
	if _, err := svc.JoinLocation(ctx, JoinRequest{Secret: secret, Pin: pinOf("ab"), PublicKey: kp.Public, Implementation: "wireguard", Version: "0.7.1"}, "192.0.2.1"); !errors.As(err, &ve) {
		t.Fatalf("second location with the same pin: %v", err)
	}
	if l, _ := svc.Store.GetLocation(ctx, ams.ID); l.Joined() || l.JoinHash == "" {
		t.Fatalf("the token was spent: %+v", l)
	}
	join(t, svc, ams, pinOf("cd"))
}

func TestChanges(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	ch := svc.Changes()
	select {
	case <-ch:
		t.Fatal("changed before any change")
	default:
	}
	mkClient(t, svc, "laptop", "")
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("no change after a new client")
	}
	if svc.Changes() == ch {
		t.Fatal("the channel was not replaced")
	}
	addr, err := svc.ClusterAddress(ctx)
	if err != nil || addr != "vpn.example.com:5001" {
		t.Fatalf("cluster address %q %v", addr, err)
	}
	svc.Cfg.Cluster.Address = "10.0.0.1:7000"
	if addr, _ := svc.ClusterAddress(ctx); addr != "10.0.0.1:7000" {
		t.Fatalf("configured cluster address %q", addr)
	}
}

// Locations that cannot be read are not said not to exist.
func TestClientLocationsWhileTheDatabaseFails(t *testing.T) {
	if os.Getenv("WGSUI_TEST_DB_DRIVER") != "" {
		t.Skip("breaks a table in the way of SQLite")
	}
	svc := mainService(t)
	c := mkClient(t, svc, "laptop", "")
	storetest.Exec(t, svc.Store, "ALTER TABLE locations RENAME TO gone")
	in := InputFromClient(c)
	in.SetLocations, in.Locations, in.Version = true, []string{"main"}, store.ClientVersion(c, nil)
	_, err := svc.CreateClient(t.Context(), ClientInput{Name: "phone", Enabled: true, Keepalive: -1, SetLocations: true, Locations: in.Locations}, "")
	for _, err := range []error{err, svc.UpdateClient(t.Context(), c, in)} {
		if ve := new(ValidationError); err == nil || errors.As(err, &ve) {
			t.Errorf("%v", err)
		}
	}
	// Neither is the address for workers said not to be set.
	st, err := svc.Settings(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	st.Endpoint = ""
	if err := svc.SaveSettingsRaw(t.Context(), st); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ClusterAddress(t.Context()); !errors.Is(err, ErrNoClusterAddress) {
		t.Errorf("without an endpoint: %v", err)
	}
	storetest.Exec(t, svc.Store, "UPDATE app_settings SET val = '{' WHERE name = 'settings'")
	if _, err := svc.ClusterAddress(t.Context()); err == nil || errors.Is(err, ErrNoClusterAddress) {
		t.Errorf("settings that cannot be read: %v", err)
	}
}

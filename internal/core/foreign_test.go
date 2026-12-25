package core

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

func genKeys(t *testing.T) wg.KeyPair {
	t.Helper()
	kp, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

// hostDev is a device on a host whose interface something else has, or
// removes.
type hostDev struct {
	wg.Device
	key    string // whose the interface is that is there
	gone   bool
	broken error // of Check
	upErr  error
	lost   error // of RemoveOthers
	stale  bool  // Check finds one of this server that is not as Up made it
	empty  bool  // another server's interface has no clients
	held   bool  // another installation serves it
	beside bool  // another installation serves another interface of the host
	ended  bool  // either ran until a moment ago
	taken  bool  // another installation claims the host just before this one
	claims int   // how often this one did
	down   bool  // it is this server's, and somebody set it down
	served error // of RemoveOthers: another process serves the other interface
	upWith []int // how many clients it had when it was brought up
	marked []string
	ups    int
	routes []string
	others []string // the keys that RemoveOthers was called for
}

func (d *hostDev) Check(_ context.Context, key string) (wg.Presence, error) {
	switch {
	case d.beside:
		return wg.Vacant, &wg.ForeignError{Interface: "wg0", Process: "process 2", PublicKey: d.key, Elsewhere: true, Gone: d.ended}
	case d.down:
		return wg.SetDown, nil
	case d.held:
		return wg.Vacant, &wg.ForeignError{Interface: "wg0", Process: "process 1", PublicKey: d.key, Gone: d.ended}
	case d.broken != nil:
		if d.key == "" {
			return wg.Present, d.broken
		}
		return wg.Vacant, d.broken
	case d.gone:
		return wg.Absent, nil
	case d.stale:
		return wg.Stale, nil
	case d.key == "":
		return wg.Present, nil // Up brought it up
	case d.key == key:
		return wg.Stale, nil
	case d.empty:
		return wg.Vacant, nil
	}
	return wg.Vacant, &wg.ForeignError{Interface: "wg0", PublicKey: d.key, Peers: 1}
}

func (d *hostDev) Claim() error {
	d.claims++
	if d.taken {
		d.beside = true
		return &wg.ForeignError{Interface: "wg0", Process: "process 2", Elsewhere: true}
	}
	return nil
}

func (d *hostDev) Up(context.Context, []netip.Prefix, int) error {
	d.ups++
	ps, _ := d.Peers(context.Background())
	d.upWith = append(d.upWith, len(ps))
	if d.upErr == nil {
		d.gone, d.stale, d.down, d.key = false, false, false, ""
	}
	return d.upErr
}

func (d *hostDev) Route(_ context.Context, nets []netip.Prefix) error {
	d.routes = wg.Strings(nets)
	if slices.Contains(d.routes, "192.168.1.0/24") {
		return errors.New("the host is in 192.168.1.0/24")
	}
	return nil
}

func (d *hostDev) RemoveOthers(_ context.Context, key string) ([]string, error) {
	d.others = append(d.others, key)
	return nil, errors.Join(d.lost, d.served)
}

func (d *hostDev) Marked(context.Context) ([]string, error) { return d.marked, nil }

func hostApplier(t *testing.T) (*Applier, *hostDev, *fakeIPTables) {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	mock, err := wg.NewDevice("mock", "wg0", filepath.Join(t.TempDir(), "run"), false, log)
	if err != nil {
		t.Fatal(err)
	}
	dev, fw := &hostDev{Device: mock}, &fakeIPTables{}
	return &Applier{Device: dev, Firewall: firewall.NewManager(fw.run, log), Log: log}, dev, fw
}

// The interface of another WireGuard server on the host is left as it is,
// until this server has its key.
func TestForeignInterface(t *testing.T) {
	ctx := context.Background()
	a, dev, fw := hostApplier(t)
	server, old, client := genKeys(t), genKeys(t), genKeys(t)
	plan := &Plan{Spec: &firewall.Spec{}, Backend: firewall.BackendIPTables, PeerIDs: []string{"a"},
		Device: wg.DeviceConfig{Peers: []wg.ServerPeer{{PublicKey: client.Public, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.7.0.2/32")}}}}}
	keys := func() []string {
		ps, _ := dev.Peers(ctx)
		var out []string
		for _, p := range ps {
			out = append(out, p.PublicKey)
		}
		return out
	}
	left := genKeys(t).Public
	if err := dev.Sync(ctx, wg.DeviceConfig{PrivateKey: old.Private, Peers: []wg.ServerPeer{{PublicKey: left}}}); err != nil {
		t.Fatal(err)
	}
	dev.key = old.Public

	untouched := func(when string) {
		t.Helper()
		if v4, _ := fw.rules(); !slices.Equal(keys(), []string{left}) || dev.ups != 0 || v4 != "" || !a.Foreign() || a.Lost(ctx) {
			t.Fatalf("%s: the interface of another server was changed: %v", when, keys())
		}
	}
	var foreign *wg.ForeignError
	if err := a.DropPeers(ctx, ""); !errors.As(err, &foreign) || len(dev.others) != 0 { // before anything was applied
		t.Fatal(err)
	}
	untouched("dropped")
	if err := a.Apply(ctx, plan, server.Private); !errors.As(err, &foreign) || !strings.Contains(err.Error(), "wg0") {
		t.Fatalf("applied: %v", err)
	}
	untouched("applied")
	// The interface that an earlier run made with another name does not go on
	// serving clients meanwhile.
	if !slices.Equal(dev.others, []string{server.Public}) {
		t.Errorf("others: %v", dev.others)
	}
	if err := a.KeepPeers(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := a.DropPeers(ctx, server.Public); !errors.As(err, &foreign) || len(dev.others) != 3 {
		t.Fatalf("dropped: %v", err)
	}
	untouched("kept and dropped")
	dev.broken = errors.New("not a WireGuard interface")
	if err := a.Apply(ctx, plan, server.Private); !errors.Is(err, dev.broken) {
		t.Fatal(err)
	}
	untouched("not readable")
	dev.broken = nil
	untouched("readable")

	// The other server goes: it may only be restarting, so that its name is
	// left free for a while.
	dev.gone = true
	if a.Lost(ctx) {
		t.Error("taken at once")
	}
	if err := a.Apply(ctx, plan, server.Private); err == nil || errors.As(err, &foreign) || dev.ups != 0 || a.Lost(ctx) {
		t.Errorf("a moment after it was there: %v", err)
	}
	a.foreignSeen = a.foreignSeen.Add(-foreignWait)
	if !a.Lost(ctx) {
		t.Error("the interface is free, and stays so")
	}
	dev.gone = false
	if err := a.Apply(ctx, plan, server.Private); !errors.As(err, &foreign) {
		t.Fatal(err)
	}
	untouched("back")
	dev.gone = true // and this server gets its key: nothing to wait for
	if err := a.Apply(ctx, plan, old.Private); err != nil || dev.ups != 1 || a.Lost(ctx) {
		t.Fatalf("free, and has the key: %v", err)
	}
	dev.key, dev.ups = old.Public, 0

	// It has the key: the interface is this server's.
	if err := a.Apply(ctx, plan, old.Private); err != nil || !slices.Equal(keys(), []string{client.Public}) || dev.ups != 1 {
		t.Fatalf("taken over: %v, %v", err, keys())
	}
	// Its old service starts again and brings back what the file has.
	dev.key = old.Public
	if !a.Lost(ctx) {
		t.Error("the interface of the old service was not noticed")
	}
	if err := a.Apply(ctx, plan, old.Private); err != nil || dev.ups != 2 || a.Lost(ctx) {
		t.Errorf("again: %v, up %d times", err, dev.ups)
	}
	// Another server started since, and its interface has the name. Nobody
	// is removed from it, whether or not that was noticed.
	for name, f := range map[string]func() error{
		"kept":    func() error { return a.KeepPeers(ctx, nil) },
		"dropped": func() error { return a.DropPeers(ctx, old.Public) },
		"lost":    func() error { a.Lost(ctx); return a.KeepPeers(ctx, nil) },
		"rules": func() error {
			if gone, err := a.RestoreRules(ctx); gone || err != nil {
				t.Errorf("rules at once for another server's interface: %t %v", gone, err)
			}
			return nil
		},
		"applied": func() error {
			return a.Apply(ctx, &Plan{Spec: &firewall.Spec{}, Backend: firewall.BackendIPTables}, old.Private)
		},
	} {
		dev.key = ""
		if err := a.Apply(ctx, plan, old.Private); err != nil {
			t.Fatal(err)
		}
		dev.key = server.Public
		if name == "lost" && !a.Lost(ctx) {
			t.Error("another server's interface was not noticed")
		}
		if name == "rules" { // are gone too, before anybody looked
			fw.mu.Lock()
			fw.v4, fw.v6 = "", ""
			fw.mu.Unlock()
		}
		if err := f(); err != nil && !errors.As(err, &foreign) || len(keys()) != 1 || !a.Foreign() {
			t.Errorf("another server started, %s: %v, %v", name, err, keys())
		}
		fw.mu.Lock()
		fw.v4, fw.v6 = "", "" // something flushes them
		fw.mu.Unlock()
		if gone, err := a.RestoreRules(ctx); gone || err != nil {
			t.Errorf("rules for another server's interface: %t %v", gone, err)
		}
	}
	// One that cannot be checked once it was applied serves nobody who has
	// to go.
	dev.key = ""
	if err := a.Apply(ctx, plan, old.Private); err != nil {
		t.Fatal(err)
	}
	dev.broken = errors.New("no such tool")
	if err := a.Apply(ctx, &Plan{Spec: &firewall.Spec{}, Backend: firewall.BackendIPTables}, old.Private); err == nil || len(keys()) != 0 {
		t.Errorf("not checked: %v, %v", err, keys())
	}
}

// The interface of another server is its own also while it has no clients or
// cannot be read, and its name for a while after that.
func TestForeignStays(t *testing.T) {
	ctx := context.Background()
	server, other := genKeys(t), genKeys(t)
	plan := &Plan{Spec: &firewall.Spec{}, Backend: firewall.BackendIPTables}
	for name, there := range map[string]func(*hostDev){
		"no clients any more": func(d *hostDev) { d.empty = true },
		"not readable":        func(d *hostDev) { d.broken = errors.New("not a WireGuard interface") },
	} {
		a, dev, _ := hostApplier(t)
		dev.key = other.Public
		if name == "not readable" {
			there(dev)
		}
		if err := a.Apply(ctx, plan, server.Private); err == nil {
			t.Fatal(name)
		}
		there(dev)
		for range 3 {
			a.foreignSeen = a.foreignSeen.Add(-foreignWait)
			if a.Lost(ctx) || a.Apply(ctx, plan, server.Private) == nil || dev.ups != 0 || !a.Foreign() {
				t.Errorf("%s: taken", name)
			}
		}
		dev.broken, dev.gone = nil, true
		if a.Lost(ctx) || a.Apply(ctx, plan, server.Private) == nil {
			t.Errorf("%s: its name was taken at once", name)
		}
		a.foreignSeen = a.foreignSeen.Add(-foreignWait)
		if !a.Lost(ctx) || a.Apply(ctx, plan, server.Private) != nil || dev.ups != 1 || a.Foreign() {
			t.Errorf("%s: its name was not taken", name)
		}
	}
	// One without clients that nobody was seen to use is taken.
	a, dev, _ := hostApplier(t)
	dev.key, dev.empty = other.Public, true
	if err := a.Apply(ctx, plan, server.Private); err != nil || dev.ups != 1 {
		t.Errorf("not used: %v", err)
	}
}

// The interface that another installation of this program left up, with
// clients, is reported, and nothing is changed while it is there: the rules
// that restrict its clients have the same names.
func TestOtherInstallation(t *testing.T) {
	ctx := context.Background()
	a, dev, fw := hostApplier(t)
	server, c, d := genKeys(t), genKeys(t), genKeys(t)
	peers := []wg.ServerPeer{{PublicKey: c.Public}, {PublicKey: d.Public}}
	plan := &Plan{Spec: &firewall.Spec{}, Backend: firewall.BackendIPTables, PeerIDs: []string{"c", "d"}, Device: wg.DeviceConfig{Peers: peers}}
	dev.gone, dev.marked = true, []string{"wg7"}
	for name, f := range map[string]func() error{
		"applied": func() error { return a.Apply(ctx, plan, server.Private) },
		"dropped": func() error { return a.DropPeers(ctx, "") },
		"kept":    func() error { a.public = server.Public; return a.KeepPeers(ctx, nil) },
	} {
		if err := f(); err == nil || !strings.Contains(err.Error(), "ip link del wg7") {
			t.Errorf("%s: %v", name, err)
		}
		// Nor does it keep the other one from claiming the host.
		if v4, _ := fw.rules(); v4 != "" || dev.ups != 0 || dev.claims != 0 {
			t.Errorf("%s: changed, up %d times, claimed %d times", name, dev.ups, dev.claims)
		}
	}
	dev.marked = nil
	// One that starts at the same moment can be first.
	dev.taken = true
	var foreign *wg.ForeignError
	if err := a.Apply(ctx, plan, server.Private); !errors.As(err, &foreign) || dev.ups != 0 || dev.claims != 1 || !a.Foreign() {
		t.Errorf("another one was first: %v, up %d times", err, dev.ups)
	}
	if v4, _ := fw.rules(); v4 != "" {
		t.Error("another one was first: rules were set")
	}
	// Whoever is gone is waited for once: the name of the interface is free.
	dev.taken, dev.beside = false, false
	if err := a.Apply(ctx, plan, server.Private); err != nil || dev.ups != 1 || dev.claims != 2 {
		t.Fatal(err)
	}
	// It may come later. The clients that must go do so.
	dev.marked = []string{"wg7"}
	plan.PeerIDs, plan.Device.Peers = plan.PeerIDs[:1], peers[:1]
	err := a.Apply(ctx, plan, server.Private)
	if ps, _ := dev.Peers(ctx); err == nil || len(ps) != 1 {
		t.Errorf("came later: %v, %d clients", err, len(ps))
	}
}

// The clients that must go do so when something fails before the interface
// is configured, and a start that failed halfway is repeated.
func TestApplyFailsEarly(t *testing.T) {
	ctx := context.Background()
	a, dev, _ := hostApplier(t)
	server, c, d := genKeys(t), genKeys(t), genKeys(t)
	peers := []wg.ServerPeer{{PublicKey: c.Public}, {PublicKey: d.Public}}
	plan := func(n int) *Plan {
		return &Plan{Spec: &firewall.Spec{}, Backend: firewall.BackendIPTables, PeerIDs: []string{"c", "d"}[:n], Device: wg.DeviceConfig{Peers: peers[:n]}}
	}
	broken := errors.New("broken")
	for name, fail := range map[string]func(){
		"check":  func() { dev.broken = broken },
		"up":     func() { dev.key, dev.upErr = server.Public, broken },
		"others": func() { dev.lost = broken },
	} {
		if err := a.Apply(ctx, plan(2), server.Private); err != nil {
			t.Fatal(err)
		}
		fail()
		others := len(dev.others)
		if err := a.Apply(ctx, plan(1), server.Private); !errors.Is(err, broken) || len(dev.others) != others+1 {
			t.Errorf("%s: %v, looked for others %d times", name, err, len(dev.others)-others)
		}
		if ps, _ := dev.Peers(ctx); len(ps) != 1 || ps[0].PublicKey != c.Public {
			t.Errorf("%s: %d clients", name, len(ps))
		}
		dev.broken, dev.upErr, dev.lost = nil, nil, nil
		ups := dev.ups
		if err := a.Apply(ctx, plan(1), server.Private); err != nil || (dev.ups > ups) != (name == "up") {
			t.Errorf("%s, again: %v, brought up %d times", name, err, dev.ups-ups)
		}
	}
}

// A worker drops the clients of its own interface, whichever run made it.
func TestDropPeersOwn(t *testing.T) {
	ctx := context.Background()
	a, dev, _ := hostApplier(t)
	own := genKeys(t)
	if err := dev.Sync(ctx, wg.DeviceConfig{PrivateKey: own.Private, Peers: []wg.ServerPeer{{PublicKey: genKeys(t).Public}}}); err != nil {
		t.Fatal(err)
	}
	dev.key = own.Public
	if err := a.DropPeers(ctx, own.Public); err != nil {
		t.Fatal(err)
	}
	if ps, _ := dev.Peers(ctx); len(ps) != 0 {
		t.Error("its own clients are still there")
	}
}

// An interface that something else removes is made again, with everything
// it had.
func TestLostInterface(t *testing.T) {
	ctx := context.Background()
	a, dev, _ := hostApplier(t)
	server, other := genKeys(t), genKeys(t)
	routes := []netip.Prefix{netip.MustParsePrefix("192.168.9.0/24")}
	plan := &Plan{Spec: &firewall.Spec{}, Backend: firewall.BackendIPTables, Routes: routes}
	dev.gone = true
	if a.Lost(ctx) {
		t.Error("lost before it was there")
	}
	for range 2 {
		if err := a.Apply(ctx, plan, server.Private); err != nil {
			t.Fatal(err)
		}
	}
	if dev.ups != 1 || a.Lost(ctx) || !slices.Equal(dev.routes, []string{"192.168.9.0/24"}) {
		t.Fatalf("up %d times, routes %v", dev.ups, dev.routes)
	}
	for i, change := range []func(){
		func() { dev.gone = true },
		func() { dev.stale = true }, // somebody set it down
	} {
		change()
		dev.routes = nil
		if !a.Lost(ctx) {
			t.Error("not lost")
		}
		if err := a.Apply(ctx, plan, server.Private); err != nil || dev.ups != i+2 || len(dev.routes) != 1 || a.Lost(ctx) {
			t.Fatalf("again: %v, up %d times", err, dev.ups)
		}
	}
	// Other interfaces with its key are removed, also those that got another
	// name since.
	if err := a.Apply(ctx, plan, other.Private); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(dev.others, []string{server.Public, server.Public, server.Public, server.Public, other.Public}) {
		t.Errorf("other interfaces: %v", dev.others)
	}
	// A route that cannot be made stops nothing else.
	plan.Routes = append(plan.Routes, netip.MustParsePrefix("192.168.1.0/24"))
	c := genKeys(t)
	plan.PeerIDs, plan.Device.Peers = []string{"a"}, []wg.ServerPeer{{PublicKey: c.Public}}
	if err := a.Apply(ctx, plan, other.Private); err != nil || a.RouteErr() == nil || !strings.Contains(a.RouteErr().Error(), "192.168.1.0/24") {
		t.Errorf("no route: %v, %v", err, a.RouteErr())
	}
	if ps, _ := dev.Peers(ctx); len(ps) != 1 {
		t.Errorf("%d clients without a route", len(ps))
	}
	plan.Routes = routes
	if err := a.Apply(ctx, plan, other.Private); err != nil || a.RouteErr() != nil {
		t.Errorf("with a route: %v, %v", err, a.RouteErr())
	}
	// A server that stops sees nothing.
	dev.gone = true
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if a.Lost(ended) {
		t.Error("lost while stopping")
	}
}

// Something else brings the interface up again with clients of before while
// the database is away: no rule restricts those that were deleted since.
func TestReplacedWithoutDatabase(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	dev := &hostDev{Device: svc.Device}
	svc.Device = dev
	c, left := mkClient(t, svc, "laptop", ""), mkClient(t, svc, "left", "")
	ends := mkClient(t, svc, "ends", "")
	if _, err := svc.DeleteClients(ctx, []*store.Client{left}, nil); err != nil {
		t.Fatal(err)
	}
	peers := func() []string {
		ps, err := dev.Peers(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, p := range ps {
			out = append(out, p.PublicKey)
		}
		slices.Sort(out)
		return out
	}
	want := func(cs ...*store.Client) []string {
		var out []string
		for _, c := range cs {
			out = append(out, c.PublicKey)
		}
		slices.Sort(out)
		return out
	}
	if got := peers(); !slices.Equal(got, want(c, ends)) {
		t.Fatalf("connected: %v", got)
	}
	for i := range svc.applied.Peers {
		if p := &svc.applied.Peers[i]; p.ID == ends.ID {
			p.ExpiresAt = 1 // meanwhile
		}
	}
	if err := svc.Store.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := wg.DeviceConfig{ListenPort: 51820, PrivateKey: genKeys(t).Private}
	for i, c := range []*store.Client{c, left, ends} {
		cfg.Peers = append(cfg.Peers, wg.ServerPeer{PublicKey: c.PublicKey, AllowedIPs: []netip.Prefix{netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 8, 0, byte(i + 2)}), 32)}})
	}
	for _, how := range []string{"replaced", "removed"} {
		if err := dev.Sync(ctx, cfg); err != nil {
			t.Fatal(err)
		}
		dev.stale, dev.gone, dev.ups = how == "replaced", how == "removed", 0
		svc.restoreRules(ctx)
		if got := peers(); !slices.Equal(got, want(c)) || dev.ups != 1 {
			t.Errorf("%s: connected: %v, brought up %d times", how, got, dev.ups)
		}
		if _, err := svc.Status(); err == nil {
			t.Errorf("%s: that the database is away is not told", how)
		}
	}
}

// Another process serves the interface: its clients stay as they are, also if
// it has this server's key, as when one of the two was made from a backup and
// knows less. Once it is gone nobody watches the rules, and of a server with the
// same key only the clients stay that need none.
func TestOtherInstallationSameKey(t *testing.T) {
	ctx := context.Background()
	for _, tt := range [][2]bool{{true, false}, {false, false}, {true, true}, {false, true}} {
		same, ended := tt[0], tt[1]
		a, dev, fw := hostApplier(t)
		server, stays, gone := genKeys(t), genKeys(t), genKeys(t)
		dev.key, dev.held, dev.ended = genKeys(t).Public, true, ended
		if same {
			dev.key = server.Public
		}
		peer := func(k wg.KeyPair, ip string) wg.ServerPeer {
			return wg.ServerPeer{PublicKey: k.Public, AllowedIPs: []netip.Prefix{netip.MustParsePrefix(ip)}}
		}
		if err := dev.Sync(ctx, wg.DeviceConfig{PrivateKey: server.Private, Peers: []wg.ServerPeer{peer(stays, "10.7.0.2/32"), peer(gone, "10.7.0.3/32")}}); err != nil {
			t.Fatal(err)
		}
		plan := &Plan{Spec: &firewall.Spec{Interface: "wg0", ListenPort: 51820}, Backend: firewall.BackendIPTables, PeerIDs: []string{"a", "b"},
			Device: wg.DeviceConfig{Peers: []wg.ServerPeer{peer(stays, "10.7.0.2/32"), peer(genKeys(t), "10.7.0.4/32")}}}
		var foreign *wg.ForeignError
		err := a.Apply(ctx, plan, server.Private)
		if v4, _ := fw.rules(); !errors.As(err, &foreign) || !a.Foreign() || dev.ups != 0 || strings.Contains(v4, "wgsui") {
			t.Fatalf("%v %v %d %v", err, a.Foreign(), dev.ups, v4)
		}
		left := map[string]bool{}
		ps, err := dev.Peers(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range ps {
			left[p.PublicKey] = true
		}
		if !left[stays.Public] || left[gone.Public] == (same && ended) || len(left) > 2 {
			t.Errorf("same key %v, gone %v: %v", same, ended, left)
		}
		if err := a.KeepPeers(ctx, plan.Device.Peers[:1]); err != nil {
			t.Error(err)
		}
		if ps, _ := dev.Peers(ctx); len(ps) != len(left) {
			t.Errorf("same key %v, gone %v: kept %d clients of %d", same, ended, len(ps), len(left))
		}
		// So does stopping because of an error, unless nobody serves them.
		want := len(left)
		if same && ended {
			want = 0
		}
		if err := a.DropPeers(ctx, server.Public); err == nil {
			t.Error("no error")
		}
		if ps, _ := dev.Peers(ctx); len(ps) != want {
			t.Errorf("same key %v, gone %v: %d clients left of %d", same, ended, len(ps), len(left))
		}
	}
}

// With the same key, a client that has rules goes when the process is gone that
// had them: they may be gone too, and are not known here.
func TestOtherInstallationGone(t *testing.T) {
	ctx := context.Background()
	a, dev, _ := hostApplier(t)
	server, client := genKeys(t), genKeys(t)
	peers := []wg.ServerPeer{{PublicKey: client.Public, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.7.0.2/32")}}}
	plan := &Plan{Spec: &firewall.Spec{Interface: "wg0", ListenPort: 51820, ClientIsolation: true}, Backend: firewall.BackendIPTables, PeerIDs: []string{"a"}, Device: wg.DeviceConfig{Peers: peers}}
	if err := dev.Sync(ctx, wg.DeviceConfig{PrivateKey: server.Private, Peers: peers}); err != nil {
		t.Fatal(err)
	}
	dev.key, dev.held = server.Public, true
	for _, ended := range []bool{false, true} {
		dev.ended = ended
		if err := a.Apply(ctx, plan, server.Private); err == nil {
			t.Error("no error")
		}
		if ps, _ := dev.Peers(ctx); (len(ps) == 0) != ended {
			t.Errorf("gone %v: %d clients", ended, len(ps))
		}
	}
	// It is waited for once, by the device: the interface can be gone too.
	dev.held, dev.gone = false, true
	if err := a.Apply(ctx, plan, server.Private); err != nil || dev.ups != 1 {
		t.Errorf("%v, up %d times", err, dev.ups)
	}

	// An interface that has the same key can be of the other installation, and
	// is not removed while that may only be restarting.
	dev.beside, dev.others = true, nil
	for range 2 {
		if err := a.Apply(ctx, plan, server.Private); err == nil {
			t.Error("no error")
		}
		_ = a.DropPeers(ctx, server.Public)
		if (len(dev.others) == 0) != dev.ended {
			t.Errorf("gone %v: other interfaces: %v", dev.ended, dev.others)
		}
		dev.ended = false
	}
}

// Another installation runs on the host with an interface of its own: this one
// sets no firewall rules, which would replace those of the other, and serves no
// clients. Those that it had before go, so that the other one does not take
// the interface for that of one that runs.
func TestOtherInstallationBeside(t *testing.T) {
	ctx := context.Background()
	for name, tt := range map[string]struct{ own, before, copied bool }{
		"its interface is left over":        {own: true},
		"another server's interface":        {},
		"it served clients until now":       {own: true, before: true},
		"the other one has the same key":    {own: true, copied: true},
		"the same key, and served til now":  {own: true, copied: true, before: true},
		"no interface of its own with keys": {copied: true},
	} {
		a, dev, fw := hostApplier(t)
		server, client := genKeys(t), genKeys(t)
		peers := []wg.ServerPeer{{PublicKey: client.Public, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.7.0.2/32")}}}
		plan := &Plan{Spec: &firewall.Spec{Interface: "wg0", ListenPort: 51820, ClientIsolation: true}, Backend: firewall.BackendIPTables, PeerIDs: []string{"a"}, Device: wg.DeviceConfig{Peers: peers}}
		if tt.before {
			if err := a.Apply(ctx, plan, server.Private); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		} else if err := dev.Sync(ctx, wg.DeviceConfig{PrivateKey: server.Private, Peers: peers}); err != nil {
			t.Fatal(err)
		}
		dev.ups, dev.beside, dev.key = 0, true, genKeys(t).Public
		if tt.own {
			dev.key = server.Public
		}
		if tt.copied {
			dev.served = &wg.ForeignError{Interface: "wg1", Process: "process 2", Elsewhere: true}
		}
		fw.mu.Lock()
		fw.v4, fw.v6 = "the other's", "the other's"
		fw.mu.Unlock()
		for _, how := range []string{"applied", "restored", "dropped", "kept"} {
			var err error
			switch how {
			case "applied":
				err = a.Apply(ctx, plan, server.Private)
			case "restored":
				var gone bool
				if gone, err = a.RestoreRules(ctx); gone || err != nil {
					t.Errorf("%s: rules restored: %v %v", name, gone, err)
				}
				if gone, err = a.RestoreLimits(ctx); gone || err != nil {
					t.Errorf("%s: limits restored: %v %v", name, gone, err)
				}
			case "dropped":
				err = a.DropPeers(ctx, server.Public)
			case "kept":
				if err = a.KeepPeers(ctx, peers); err != nil {
					t.Errorf("%s: %s: %v", name, how, err)
				}
			}
			var foreign *wg.ForeignError
			if how == "applied" || how == "dropped" {
				if !errors.As(err, &foreign) || !strings.Contains(err.Error(), "process 2") || strings.Contains(err.Error(), "wg1") {
					t.Errorf("%s: %s: %v", name, how, err)
				}
			}
			if v4, v6 := fw.rules(); v4 != "the other's" || v6 != "the other's" || dev.ups != 0 || !a.Foreign() {
				t.Errorf("%s: %s: up %d times, rules %q", name, how, dev.ups, v4)
			}
			if ps, err := dev.Peers(ctx); err != nil || (len(ps) == 0) != tt.own {
				t.Errorf("%s: %s: clients %v %v", name, how, ps, err)
			}
		}
		if a.Lost(ctx) {
			t.Errorf("%s: lost, though the other one runs", name)
		}
		// Once the other one is gone, for longer than a restart takes, this
		// one serves.
		dev.beside, dev.served, dev.key, dev.gone = false, nil, "", true
		a.foreignSeen = time.Now().Add(-foreignWait)
		if !a.Lost(ctx) {
			t.Errorf("%s: that the other one is gone was not noticed", name)
		}
		if err := a.Apply(ctx, plan, server.Private); err != nil || dev.ups != 1 || a.Lost(ctx) {
			t.Errorf("%s: once the other one is gone: %v", name, err)
		}
	}
}

// An interface that somebody set down has its clients when it comes up, before
// the rules that restrict them: they go first.
func TestInterfaceSetDown(t *testing.T) {
	ctx := context.Background()
	a, dev, _ := hostApplier(t)
	server, client := genKeys(t), genKeys(t)
	plan := &Plan{Spec: &firewall.Spec{Interface: "wg0", ListenPort: 51820, ClientIsolation: true}, Backend: firewall.BackendIPTables, PeerIDs: []string{"a"},
		Device: wg.DeviceConfig{Peers: []wg.ServerPeer{{PublicKey: client.Public, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.7.0.2/32")}}}}}
	count := func() int {
		ps, err := dev.Peers(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return len(ps)
	}
	if err := a.Apply(ctx, plan, server.Private); err != nil || count() != 1 {
		t.Fatal(err)
	}
	dev.down = true
	if !a.Lost(ctx) || a.Apply(ctx, plan, server.Private) != nil || a.Lost(ctx) || count() != 1 {
		t.Error("not repaired")
	}
	if !slices.Equal(dev.upWith, []int{0, 0}) {
		t.Errorf("clients when it was brought up: %v", dev.upWith)
	}
	// One that is only another than before keeps its clients, whose rules hold.
	dev.stale = true
	if err := a.Apply(ctx, plan, server.Private); err != nil || !slices.Equal(dev.upWith, []int{0, 0, 1}) {
		t.Errorf("replaced: %v %v", dev.upWith, err)
	}
	// Clients that cannot be removed keep it down.
	keep := &keepsPeers{hostDev: dev}
	a.Device = keep
	dev.down = true
	if err := a.Apply(ctx, plan, server.Private); err == nil || dev.ups != 3 {
		t.Errorf("brought up %d times with its clients: %v", dev.ups, err)
	}
}

// keepsPeers is a device whose peers cannot be removed.
type keepsPeers struct{ *hostDev }

func (*keepsPeers) ClearPeers(context.Context) error { return errors.New("the tool is gone") }

// The interface stays to be made again until that is done: the first attempt
// may fail.
func TestLostUntilApplied(t *testing.T) {
	ctx := context.Background()
	a, dev, _ := hostApplier(t)
	var log strings.Builder
	a.Log = slog.New(slog.NewTextHandler(&log, nil))
	server, client := genKeys(t), genKeys(t)
	plan := &Plan{Spec: &firewall.Spec{Interface: "wg0", ListenPort: 51820, ClientIsolation: true}, Backend: firewall.BackendIPTables, PeerIDs: []string{"a"},
		Device: wg.DeviceConfig{Peers: []wg.ServerPeer{{PublicKey: client.Public, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.7.0.2/32")}}}}}
	if err := a.Apply(ctx, plan, server.Private); err != nil {
		t.Fatal(err)
	}
	dev.stale, dev.upErr = true, errors.New("not now")
	for range 3 {
		if !a.Lost(ctx) || a.Apply(ctx, plan, server.Private) == nil {
			t.Fatal("no longer lost, though it was not made again")
		}
	}
	dev.upErr = nil
	if !a.Lost(ctx) || a.Apply(ctx, plan, server.Private) != nil || a.Lost(ctx) {
		t.Error("it was made again, and is still lost")
	}
	if n := strings.Count(log.String(), "not the one that this server made last"); n != 1 {
		t.Errorf("logged %d times", n)
	}
}

// An Apply that cannot make the interface again, before anything looked, leaves
// that to be done, also without another plan.
func TestLostWhileApplying(t *testing.T) {
	ctx := context.Background()
	a, dev, _ := hostApplier(t)
	server := genKeys(t)
	plan := &Plan{Spec: &firewall.Spec{Interface: "wg0", ListenPort: 51820}, Backend: firewall.BackendIPTables}
	dev.upErr = errors.New("not now")
	if a.Apply(ctx, plan, server.Private) == nil || a.Lost(ctx) {
		t.Error("lost before it was there")
	}
	dev.upErr = nil
	if err := a.Apply(ctx, plan, server.Private); err != nil || a.Lost(ctx) {
		t.Fatal("lost, though it was just made", err)
	}
	dev.gone, dev.upErr = true, errors.New("not now")
	if a.Apply(ctx, plan, server.Private) == nil || !a.Lost(ctx) || !a.Lost(ctx) {
		t.Error("not lost, though it was not made again")
	}
	dev.upErr = nil
	if err := a.Apply(ctx, plan, server.Private); err != nil || a.Lost(ctx) {
		t.Error("lost, though it was made again", err)
	}
}

// Rules that are gone may have been replaced by those of another installation,
// whose interface is there: this server does not replace them in turn, and
// its clients go.
func TestRulesOfAnotherInstallation(t *testing.T) {
	ctx := context.Background()
	a, dev, fw := hostApplier(t)
	server, client := genKeys(t), genKeys(t)
	plan := &Plan{Spec: &firewall.Spec{Interface: "wg0", ListenPort: 51820, ClientIsolation: true}, Backend: firewall.BackendIPTables, PeerIDs: []string{"a"},
		Device: wg.DeviceConfig{Peers: []wg.ServerPeer{{PublicKey: client.Public, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.7.0.2/32")}}}}}
	if err := a.Apply(ctx, plan, server.Private); err != nil {
		t.Fatal(err)
	}
	dev.marked = []string{"wg1"}
	if gone, err := a.RestoreRules(ctx); gone || err != nil {
		t.Errorf("the rules are there: %v %v", gone, err)
	}
	fw.mu.Lock()
	fw.v4, fw.v6 = "", ""
	fw.mu.Unlock()
	gone, err := a.RestoreRules(ctx)
	if v4, _ := fw.rules(); !gone || err == nil || !strings.Contains(err.Error(), "wg1") || v4 != "" {
		t.Errorf("%v %v %q", gone, err, v4)
	}
	if ps, _ := dev.Peers(ctx); len(ps) != 0 {
		t.Errorf("clients without rules: %v", ps)
	}
}

// selfless is WireGuard, which leaves out a peer with the key of the interface
// itself and says nothing.
type selfless struct{ *hostDev }

func (d selfless) Sync(ctx context.Context, c wg.DeviceConfig) error {
	own, err := wg.PublicKey(c.PrivateKey)
	if err != nil {
		return err
	}
	c.Peers = slices.DeleteFunc(slices.Clone(c.Peers), func(p wg.ServerPeer) bool { return p.PublicKey == own })
	return d.hostDev.Sync(ctx, c)
}

// A client that has the key of a worker does not end the check whether
// something else on its host changed the clients.
func TestLostWithOwnKey(t *testing.T) {
	ctx := t.Context()
	worker, a := genKeys(t), genKeys(t)
	for name, second := range map[string]string{"another key": genKeys(t).Public, "the worker's key": worker.Public} {
		peers := []wg.ServerPeer{{PublicKey: a.Public, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.8.0.2/32")}},
			{PublicKey: second, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.8.0.3/32")}}}
		plan := &Plan{Spec: &firewall.Spec{}, Backend: firewall.BackendIPTables, PeerIDs: []string{"aa", "bb"}, Device: wg.DeviceConfig{Peers: peers}}
		ap, dev, _ := hostApplier(t)
		ap.Device = selfless{dev}
		if err := ap.Apply(ctx, plan, worker.Private); err != nil || ap.Lost(ctx) {
			t.Fatalf("%s: %v", name, err)
		}
		if err := dev.ClearPeers(ctx); err != nil {
			t.Fatal(err)
		}
		if !ap.Lost(ctx) {
			t.Errorf("%s: that the clients were removed is not noticed", name)
		}
		if len(plan.Device.Peers) != 2 || len(plan.PeerIDs) != 2 {
			t.Errorf("%s: the plan was changed", name)
		}
	}
}

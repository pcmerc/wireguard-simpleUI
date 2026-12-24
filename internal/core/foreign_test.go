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

	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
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
	marked []string
	ups    int
	routes []string
	others []string // the keys that RemoveOthers was called for
}

func (d *hostDev) Check(_ context.Context, key string) (wg.Presence, error) {
	switch {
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

func (d *hostDev) Up(context.Context, []netip.Prefix, int) error {
	d.ups++
	d.gone, d.stale, d.key = false, false, ""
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
	return nil, d.lost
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
	a.Lost(ctx)
	untouched("back")
	if err := a.Apply(ctx, plan, server.Private); !errors.As(err, &foreign) {
		t.Fatal(err)
	}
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
		if v4, _ := fw.rules(); v4 != "" || dev.ups != 0 {
			t.Errorf("%s: changed, up %d times", name, dev.ups)
		}
	}
	dev.marked = nil
	if err := a.Apply(ctx, plan, server.Private); err != nil || dev.ups != 1 {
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

package core

import (
	"net/netip"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// What something else on the host does to the clients of the interface is
// noticed when the interface is looked at, and what this server does is not
// taken for that.
func TestLostClients(t *testing.T) {
	ctx := t.Context()
	server, a, b := genKeys(t), genKeys(t), genKeys(t)
	peer := func(key, addr string) wg.ServerPeer {
		return wg.ServerPeer{PublicKey: key, AllowedIPs: []netip.Prefix{netip.MustParsePrefix(addr)}}
	}
	plan := &Plan{Spec: &firewall.Spec{}, Backend: firewall.BackendIPTables, PeerIDs: []string{"aa", "bb"},
		Device: wg.DeviceConfig{Peers: []wg.ServerPeer{peer(a.Public, "10.8.0.2/32"), peer(b.Public, "10.8.0.3/32")}}}
	ap, dev, _ := hostApplier(t)
	apply := func() {
		t.Helper()
		if err := ap.Apply(ctx, plan, server.Private); err != nil {
			t.Fatal(err)
		}
		if ap.Lost(ctx) {
			t.Fatal("lost right after it was applied")
		}
	}
	for name, change := range map[string]func() error{
		"one removed": func() error { return dev.RemovePeers(ctx, []string{a.Public}) },
		"all removed": func() error { return dev.ClearPeers(ctx) },
		"another one": func() error {
			peers := append(plan.Device.Peers[:2:2], peer(genKeys(t).Public, "10.8.0.4/32"))
			return dev.Sync(ctx, wg.DeviceConfig{PrivateKey: server.Private, Peers: peers})
		},
		"another address": func() error {
			return dev.Sync(ctx, wg.DeviceConfig{PrivateKey: server.Private, Peers: []wg.ServerPeer{plan.Device.Peers[0], peer(b.Public, "10.8.0.9/32")}})
		},
	} {
		apply()
		if err := change(); err != nil {
			t.Fatal(err)
		}
		if !ap.Lost(ctx) {
			t.Errorf("%s: not noticed", name)
		}
	}
	apply()
	if err := ap.KeepPeers(ctx, plan.Device.Peers[:1]); err != nil || ap.Lost(ctx) {
		t.Errorf("a client that had to go: %v", err)
	}
	apply()
	if err := ap.DropPeers(ctx, server.Public); err != nil || ap.Lost(ctx) {
		t.Errorf("all that had to go: %v", err)
	}
	apply()
}

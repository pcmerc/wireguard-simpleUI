package core

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"slices"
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

func syncService(t *testing.T, fail *atomic.Bool) *Service {
	t.Helper()
	ctx := context.Background()
	log := slog.New(slog.DiscardHandler)
	dir := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = dir
	cfg.WireGuard.Implementation = "mock"
	cfg.Bootstrap.AdminPassword = "Test-Passw0rd-123"
	cfg.Bootstrap.Endpoint = "vpn.example.com"
	box, err := secure.NewBox(secure.RandomBytes(secure.MasterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	dev, err := wg.NewDevice("mock", "wg0", filepath.Join(dir, "run"), false, log)
	if err != nil {
		t.Fatal(err)
	}
	run := func(_ context.Context, _, name string, _ ...string) (string, error) {
		if fail.Load() {
			return "", errors.New(name + " failed")
		}
		return "", nil
	}
	svc := &Service{
		Cfg: cfg, Store: storetest.Open(t), Box: box, Device: dev,
		Collector: wg.NewCollector(dev, time.Second, time.Hour, log),
		Firewall:  firewall.NewManager(run, log), Log: log,
	}
	if err := svc.Init(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := svc.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.FirewallBackend = firewall.BackendNFTables
	if err := svc.SaveSettingsRaw(ctx, s); err != nil {
		t.Fatal(err)
	}
	if err := svc.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	return svc
}

func livePeers(t *testing.T, svc *Service, clients ...*store.Client) []bool {
	t.Helper()
	peers, err := svc.Device.Peers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := make([]bool, len(clients))
	for i, c := range clients {
		out[i] = slices.ContainsFunc(peers, func(p wg.PeerStat) bool { return p.PublicKey == c.PublicKey })
	}
	return out
}

func TestSyncFailsClosedWhenFirewallFails(t *testing.T) {
	ctx := context.Background()
	var fail atomic.Bool
	svc := syncService(t, &fail)
	mk := func(name string, filter bool) *store.Client {
		in := ClientInput{Name: name, Enabled: true, Keepalive: -1, FilterEnabled: filter}
		if filter {
			in.FilterRules = []string{"192.168.1.10 tcp 443"}
		}
		c, err := svc.CreateClient(ctx, in, "")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	open, filtered := mk("open", false), mk("filtered", true)
	if got := livePeers(t, svc, open, filtered); !slices.Equal(got, []bool{true, true}) {
		t.Fatalf("peers before failure: %v", got)
	}

	fail.Store(true)
	newFiltered, newOpen := mk("new-filtered", true), mk("new-open", false)
	if _, err := svc.Status(); err == nil {
		t.Fatal("firewall failure not reported")
	}
	// Rules for open and filtered are still active; the new filtered client
	// has none, so it must not go live.
	if got := livePeers(t, svc, open, filtered, newFiltered, newOpen); !slices.Equal(got, []bool{true, true, false, true}) {
		t.Fatalf("peers after failure: %v", got)
	}

	// Changing a filter while the firewall fails disconnects that client.
	in := InputFromClient(filtered)
	in.FilterRules = []string{"0.0.0.0/0"}
	if err := svc.UpdateClient(ctx, filtered, in); err != nil {
		t.Fatal(err)
	}
	if got := livePeers(t, svc, filtered); got[0] {
		t.Fatal("client with changed filter rules stayed live without its rules")
	}

	// Enabling isolation without a working firewall disconnects everyone
	// whose rules do not already include it.
	s, _ := svc.Settings(ctx)
	s.ClientIsolation = true
	if err := svc.SaveSettingsRaw(ctx, s); err != nil {
		t.Fatal(err)
	}
	_ = svc.Sync(ctx)
	if got := livePeers(t, svc, open, newOpen); slices.Contains(got, true) {
		t.Fatalf("peers live without isolation rules: %v", got)
	}

	fail.Store(false)
	if err := svc.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if got := livePeers(t, svc, open, filtered, newFiltered, newOpen); slices.Contains(got, false) {
		t.Fatalf("peers after recovery: %v", got)
	}
}

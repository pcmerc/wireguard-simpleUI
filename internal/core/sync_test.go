package core

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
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
	// Loading rules fails; those loaded before stay.
	mem := firewall.NewMemoryRunner()
	run := func(ctx context.Context, stdin, name string, args ...string) (string, error) {
		if fail.Load() && stdin != "" {
			return "", errors.New(name + " failed")
		}
		return mem(ctx, stdin, name, args...)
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
	in := formInput(t, svc, filtered)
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

// failSyncDev is a device whose full configuration cannot be applied
// while fail is set, as when the listen port is taken or the run
// directory cannot be written; removing peers still works.
type failSyncDev struct {
	wg.Device
	fail *atomic.Bool
}

func (d failSyncDev) Sync(ctx context.Context, cfg wg.DeviceConfig) error {
	if d.fail.Load() {
		return errors.New("wg syncconf: Address already in use")
	}
	return d.Device.Sync(ctx, cfg)
}

func TestSyncFailsClosedWhenDeviceFails(t *testing.T) {
	ctx := context.Background()
	var fwFail, devFail atomic.Bool
	svc := syncService(t, &fwFail)
	svc.Device = failSyncDev{Device: svc.Device, fail: &devFail}
	// The rules are applied with the departing clients already gone.
	var leftDuringRules atomic.Bool
	var watch atomic.Pointer[string]
	svc.Firewall = firewall.NewManager(func(_ context.Context, _, name string, _ ...string) (string, error) {
		if k := watch.Load(); k != nil && name == "nft" {
			peers, _ := svc.Device.Peers(ctx)
			if slices.ContainsFunc(peers, func(p wg.PeerStat) bool { return p.PublicKey == *k }) {
				leftDuringRules.Store(true)
			}
		}
		return "", nil
	}, svc.Log)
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
	open, filtered, other := mk("open", false), mk("filtered", true), mk("other", true)
	if got := livePeers(t, svc, open, filtered, other); !slices.Equal(got, []bool{true, true, true}) {
		t.Fatalf("peers before failure: %v", got)
	}

	devFail.Store(true)
	watch.Store(&filtered.PublicKey)
	in := formInput(t, svc, filtered)
	in.Enabled = false
	// Both changes are saved; applying them fails, which the status shows.
	_ = svc.UpdateClient(ctx, filtered, in)
	_, _ = svc.DeleteClients(ctx, []*store.Client{open}, nil)
	if _, err := svc.Status(); err == nil || !strings.Contains(err.Error(), "Address already in use") {
		t.Fatal("device failure not reported")
	}
	if got := livePeers(t, svc, open, filtered, other); !slices.Equal(got, []bool{false, false, true}) {
		t.Fatalf("peers after the device failed: %v (want only other)", got)
	}
	if leftDuringRules.Load() {
		t.Fatal("a disabled client was still connected when its rules were removed")
	}

	devFail.Store(false)
	in = formInput(t, svc, filtered)
	in.Enabled = true
	if err := svc.UpdateClient(ctx, filtered, in); err != nil {
		t.Fatal(err)
	}
	if got := livePeers(t, svc, filtered, other); slices.Contains(got, false) {
		t.Fatalf("peers after recovery: %v", got)
	}
}

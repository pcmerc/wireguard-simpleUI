package core

import (
	"context"
	"log/slog"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

func TestFirstRunSettingsWithoutIPv6(t *testing.T) {
	cfg := config.Default()
	if got, want := firstRunSettings(cfg, true), DefaultSettings(cfg); !slices.Equal(got.Addresses, want.Addresses) || !slices.Equal(got.DNS, want.DNS) {
		t.Fatalf("with IPv6: %v %v", got.Addresses, got.DNS)
	}
	s := firstRunSettings(cfg, false)
	if !slices.Equal(s.Addresses, []string{"10.8.0.1/24"}) || !slices.Equal(s.DNS, []string{"1.1.1.1"}) {
		t.Fatalf("without IPv6: addresses %v, DNS %v", s.Addresses, s.DNS)
	}
	// Clients keep routing IPv6 into the tunnel so it cannot leak outside.
	if !slices.Contains(s.AllowedIPs, "::/0") {
		t.Fatalf("allowed IPs lost ::/0: %v", s.AllowedIPs)
	}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
}

// initService runs Init with a mock device but the given implementation name.
func initService(t *testing.T, st *store.Store, implementation string) *Service {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	dir := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = dir
	cfg.WireGuard.Implementation = implementation
	cfg.Bootstrap.AdminPassword = "Test-Passw0rd-123"
	box, err := secure.NewBox(make([]byte, secure.MasterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	dev, err := wg.NewDevice("mock", "wg0", filepath.Join(dir, "run"), false, log)
	if err != nil {
		t.Fatal(err)
	}
	svc := &Service{
		Cfg: cfg, Store: st, Box: box, Device: dev,
		Collector: wg.NewCollector(dev, time.Second, time.Hour, log),
		Firewall:  firewall.NewManager(func(context.Context, string, string, ...string) (string, error) { return "", nil }, log), Log: log,
	}
	if err := svc.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	return svc
}

func addresses(t *testing.T, svc *Service) []string {
	t.Helper()
	s, err := svc.Settings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return s.Addresses
}

func TestInitSeedsIPv4OnlyWithoutIPv6(t *testing.T) {
	orig := ipv6Available
	t.Cleanup(func() { ipv6Available = orig })
	ipv6Available = func() bool { return false }

	if got := addresses(t, initService(t, storetest.Open(t), "wireguard")); !slices.Equal(got, []string{"10.8.0.1/24"}) {
		t.Fatalf("first start without IPv6: %v", got)
	}
	// The mock device has no real interface, so it keeps the defaults.
	if got := addresses(t, initService(t, storetest.Open(t), "mock")); len(got) != 2 {
		t.Fatalf("mock: %v", got)
	}

	// Saved settings are never changed on later starts.
	ipv6Available = func() bool { return true }
	st := storetest.Open(t)
	initService(t, st, "wireguard")
	ipv6Available = func() bool { return false }
	if got := addresses(t, initService(t, st, "wireguard")); len(got) != 2 {
		t.Fatalf("existing settings changed: %v", got)
	}
}

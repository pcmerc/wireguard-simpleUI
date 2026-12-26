package core

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// keepingDev is a device that says that it removed its peers, and did not.
type keepingDev struct {
	wg.Device
	keeps bool
}

func (d *keepingDev) ClearPeers(ctx context.Context) error {
	if d.keeps {
		return nil
	}
	return d.Device.ClearPeers(ctx)
}

// Rules that are gone and cannot be applied again disconnect the clients if
// one of them is restricted, or they are kept apart, and nobody else. Clients
// that are still there after it are an error, not a success.
func TestRulesGoneWhoGoes(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.DiscardHandler)
	for _, c := range []struct {
		name              string
		filter, isolation bool
		keeps             bool
		left              int
	}{
		{name: "nobody is restricted", left: 2},
		{name: "one is restricted", filter: true},
		{name: "they are kept apart", isolation: true},
		{name: "they stay", filter: true, keeps: true, left: 2},
	} {
		mock, err := wg.NewDevice("mock", "wg0", filepath.Join(t.TempDir(), "run"), false, log)
		if err != nil {
			t.Fatal(err)
		}
		dev := &keepingDev{Device: mock, keeps: c.keeps}
		fw := &fakeIPTables{}
		a := &Applier{Device: dev, Firewall: firewall.NewManager(fw.run, log)}
		server, _ := wg.GenerateKeyPair()
		s := &Snapshot{Location: "main", Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/24"}, FirewallBackend: firewall.BackendIPTables, ClientIsolation: c.isolation}
		for i, id := range []string{"aa", "bb"} {
			k, _ := wg.GenerateKeyPair()
			s.Peers = append(s.Peers, SnapshotPeer{ID: id, PublicKey: k.Public, AllowedIPs: []string{[]string{"10.8.0.2/32", "10.8.0.3/32"}[i]}, Filter: c.filter && i == 0})
		}
		p, err := PlanFromSnapshot(s, "mock", time.Now(), log)
		if err != nil {
			t.Fatal(err)
		}
		if err := a.Apply(ctx, p, server.Private); err != nil {
			t.Fatal(err)
		}
		fw.v4, fw.v6 = "", "" // the host's firewall is loaded again
		fw.failV4.Store(true)
		gone, err := a.RestoreRules(ctx)
		if !gone || err == nil || strings.Contains(err.Error(), "still connected") != c.keeps {
			t.Errorf("%s: gone %t, %v", c.name, gone, err)
		}
		if ps, err := dev.Peers(ctx); err != nil || len(ps) != c.left {
			t.Errorf("%s: %d are connected, not %d (%v)", c.name, len(ps), c.left, err)
		}
		if err := a.DropPeers(ctx, server.Public); (err != nil) != c.keeps {
			t.Errorf("%s: dropping them: %v", c.name, err)
		}
	}
}

// Without the statistics nobody counts the data: a limit of it is refused, and
// only that.
func TestLimitsWithoutStatistics(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	for _, days := range []int{0, 30} {
		s, err := svc.Settings(ctx)
		if err != nil {
			t.Fatal(err)
		}
		s.HistoryDays = days
		if err := svc.SaveSettingsRaw(ctx, s); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			b  store.Bandwidth
			ok bool
		}{
			{store.Bandwidth{}, true},
			{store.Bandwidth{Up: 1000, Down: 2000}, true},
			{dataLimit(1000, store.ActionCut, 0), days > 0},
			{dataLimit(1000, store.ActionWarn, 0), days > 0},
			{store.Bandwidth{Bytes: 1000}, false},
		} {
			err := svc.checkBandwidth(ctx, store.Bandwidth{}, c.b)
			var v *ValidationError
			if (err == nil) != c.ok || err != nil && !errors.As(err, &v) {
				t.Errorf("%d days, %+v: %v", days, c.b, err)
			}
		}
	}
}

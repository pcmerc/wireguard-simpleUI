package core

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

func TestSettingsValidateEndpoint(t *testing.T) {
	for _, ep := range []string{"vpn.example.com", "vpn.example.com:443", "203.0.113.7", "[2001:db8::1]:51820"} {
		s := DefaultSettings(config.Default())
		s.Endpoint = ep
		if err := s.Validate(); err != nil {
			t.Errorf("endpoint %q: %v", ep, err)
		}
	}
	for _, ep := range []string{
		"[fe80::1%x\n[Interface]\nPostUp = touch /tmp/pwned #]:51820",
		"[fe80::1%eth0]:51820",
		"vpn.example.com:51820\nPostUp = id",
		"[2001:db8::1]junk",
		"vpn.example.com:99999",
	} {
		s := DefaultSettings(config.Default())
		s.Endpoint = ep
		if err := s.Validate(); err == nil {
			t.Errorf("endpoint %q accepted", ep)
		}
	}
	s := DefaultSettings(config.Default())
	s.DNS = []string{"fe80::1%x\nPostUp = id"}
	if err := s.Validate(); err == nil {
		t.Error("zoned DNS entry accepted")
	}
}

func TestHostResolvers(t *testing.T) {
	nets := []netip.Prefix{netip.MustParsePrefix("10.8.0.1/24"), netip.MustParsePrefix("fd42::1/64")}
	got := hostResolvers([]string{"10.8.0.1", "1.1.1.1", "fd42::1", "corp.example", "10.8.0.2"}, nets)
	want := []netip.Addr{netip.MustParseAddr("10.8.0.1"), netip.MustParseAddr("fd42::1")}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
}

// What another server that uses the database saves meanwhile is not undone,
// and whoever changes the settings sees it.
func TestSettingsOfTwoServers(t *testing.T) {
	ctx := context.Background()
	a := mainService(t)
	b := &Service{Cfg: a.Cfg, Store: a.Store, Box: a.Box, Device: a.Device, Collector: a.Collector, Firewall: a.Firewall, Log: a.Log}
	calls := 0
	_, _, err := a.UpdateSettings(ctx, func(s *Settings) error {
		if calls++; calls > 1 {
			if len(s.RequirePasskeyRoles) != 1 {
				t.Errorf("changed by the settings of before: %v", s.RequirePasskeyRoles)
			}
			s.MTU = 1400
			return nil
		}
		// a has read and compared the version; now b saves.
		if _, _, err := b.UpdateSettings(ctx, func(s *Settings) error { s.RequirePasskeyRoles = []string{"admin"}; return nil }); err != nil {
			t.Fatal(err)
		}
		s.MTU = 1400
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	s, err := a.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.RequirePasskeyRoles) != 1 || s.MTU != 1400 || calls != 2 {
		t.Errorf("passkey %v, MTU %d after %d calls", s.RequirePasskeyRoles, s.MTU, calls)
	}
	// One that always loses says so in the end.
	n := 1300
	if _, _, err := a.UpdateSettings(ctx, func(s *Settings) error {
		n++
		if _, _, err := b.UpdateSettings(ctx, func(s *Settings) error { s.MTU = n; return nil }); err != nil {
			t.Fatal(err)
		}
		s.MTU = 1290
		return nil
	}); !errors.Is(err, store.ErrChanged) {
		t.Errorf("saved over the changes of another server: %v", err)
	}
	if s, err := a.Settings(ctx); err != nil || s.MTU != n {
		t.Errorf("MTU %d, want %d (%v)", s.MTU, n, err)
	}
}

// The server's networks cannot take addresses that clients have or that are
// routed to them.
func TestServerNetworksOfClients(t *testing.T) {
	ctx := context.Background()
	svc := syncService(t, &atomic.Bool{})
	if c, err := svc.CreateClient(ctx, ClientInput{Name: "site", Enabled: true, Keepalive: -1, RoutedIPs: []string{"10.9.0.0/24"}}, ""); err != nil {
		t.Fatal(err)
	} else if c.Addresses[0] != "10.8.0.2/32" {
		t.Fatalf("addresses %v", c.Addresses)
	}
	set := func(addresses ...string) error {
		_, _, err := svc.UpdateSettings(ctx, func(s *Settings) error { s.Addresses = addresses; return nil })
		return err
	}
	for _, tc := range []struct{ address, want string }{
		{"10.8.0.1/23", ""},
		{"10.8.0.1/15", "routed to client"},
		{"10.1.0.1/24", "outside the new server networks"},
		{"10.8.0.2/24", "has the new server address 10.8.0.2"},
		{"10.8.0.3/24", ""},
	} {
		err := set(tc.address, "fd42:42:42::1/64")
		if ve := new(ValidationError); tc.want == "" && err != nil || tc.want != "" && (!errors.As(err, &ve) || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", tc.address, err, tc.want)
		}
	}
}

// A client that is saved while the server's networks change is checked with
// the new ones.
func TestClientWhileNetworksChange(t *testing.T) {
	ctx := context.Background()
	svc := syncService(t, &atomic.Bool{})
	c, err := svc.CreateClient(ctx, ClientInput{Name: "old", Enabled: true, Keepalive: -1}, "")
	if err != nil {
		t.Fatal(err)
	}
	routed := []string{"10.8.1.0/24"}
	for name, save := range map[string]func() error{
		"created": func() error {
			_, err := svc.CreateClient(ctx, ClientInput{Name: "site", Enabled: true, Keepalive: -1, RoutedIPs: routed}, "")
			return err
		},
		"changed": func() error {
			in := InputFromClient(c)
			in.RoutedIPs, in.Version = routed, store.ClientVersion(c, nil)
			return svc.UpdateClient(ctx, c, in)
		},
	} {
		svc.syncMu.Lock() // another change is being saved
		done := make(chan error)
		go func() { done <- save() }()
		time.Sleep(200 * time.Millisecond) // it waits
		if _, _, err := svc.updateSettings(ctx, func(s *Settings) error { s.Addresses[0] = "10.8.0.1/23"; return nil }, nil); err != nil {
			t.Fatal(err)
		}
		svc.syncMu.Unlock()
		var ve *ValidationError
		if err := <-done; !errors.As(err, &ve) || !strings.Contains(err.Error(), "overlaps the VPN network") {
			t.Errorf("%s: %v", name, err)
		}
		if _, _, err := svc.UpdateSettings(ctx, func(s *Settings) error { s.Addresses[0] = "10.8.0.1/24"; return nil }); err != nil {
			t.Fatal(err)
		}
	}
}

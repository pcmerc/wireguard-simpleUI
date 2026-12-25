package core

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

func prefixes(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("100.%d.%d.0/24", 64+i/256, i%256)
	}
	return out
}

// Settings lists are bounded like a client's, and the stored value well
// below what a MySQL TEXT column holds, so settings save and restore on
// every database.
func TestSettingsListsBounded(t *testing.T) {
	s := DefaultSettings(config.Default())
	s.AllowedIPs = prefixes(maxListEntries)
	if err := s.Validate(); err != nil {
		t.Fatalf("%d allowed IPs: %v", maxListEntries, err)
	}
	for name, set := range map[string]func(*Settings){
		"allowed IPs":    func(s *Settings) { s.AllowedIPs = prefixes(maxListEntries + 1) },
		"DNS":            func(s *Settings) { s.DNS = slices.Repeat([]string{"1.1.1.1"}, maxListEntries+1) },
		"server address": func(s *Settings) { s.Addresses = slices.Repeat([]string{"10.8.0.1/24"}, maxListEntries+1) },
	} {
		s := DefaultSettings(config.Default())
		set(&s)
		if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "too many "+name) {
			t.Errorf("%s: %v", name, err)
		}
	}

	ls := LocationSettings{Endpoint: "vpn.example.com", ListenPort: 51820, FirewallBackend: "auto"}
	if err := ls.Validate(); err != nil {
		t.Fatal(err)
	}
	ls.AllowedIPs = prefixes(maxListEntries + 1)
	if err := ls.Validate(); err == nil || !strings.Contains(err.Error(), "too many allowed IPs") {
		t.Errorf("location allowed IPs: %v", err)
	}
	ls.AllowedIPs, ls.DNS = nil, slices.Repeat([]string{"1.1.1.1"}, maxListEntries+1)
	if err := ls.Validate(); err == nil || !strings.Contains(err.Error(), "too many DNS") {
		t.Errorf("location DNS: %v", err)
	}

	// Repeated roles are kept once.
	s = DefaultSettings(config.Default())
	s.Require2FARoles = slices.Repeat([]string{"viewer", "admin"}, 500)
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s.Require2FARoles, []string{"admin", "viewer"}) {
		t.Errorf("roles: %v", s.Require2FARoles)
	}
}

// A settings value too large to store is refused before it is written,
// also by the paths that store settings without validating them.
func TestSettingsSizeBounded(t *testing.T) {
	svc := mainService(t)
	ctx := t.Context()
	s, err := svc.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	before, _, err := svc.Store.GetSetting(ctx, settingsKey)
	if err != nil {
		t.Fatal(err)
	}
	s.LocationName = strings.Repeat("x", maxSettingsBytes)
	if err := svc.SaveSettingsRaw(ctx, s); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("raw save: %v", err)
	}
	if _, _, err := svc.UpdateSettings(ctx, func(st *Settings) error { *st = s; return nil }); err == nil {
		t.Fatal("save accepted")
	}
	if after, _, _ := svc.Store.GetSetting(ctx, settingsKey); after != before {
		t.Fatal("stored settings changed")
	}
}

// changeSettings saves and applies settings as an administrator does.
func changeSettings(t *testing.T, svc *Service, change func(*Settings)) {
	t.Helper()
	if _, _, err := svc.UpdateSettings(context.Background(), func(s *Settings) error { change(s); return nil }); err != nil {
		t.Error(err)
		return
	}
	if err := svc.Sync(context.Background()); err != nil {
		t.Error(err)
	}
}

// Settings that are saved at the same time, on different pages, do not undo
// each other, and what is refused changes nothing.
func TestUpdateSettingsTogether(t *testing.T) {
	ctx := t.Context()
	svc := mainService(t)
	c := mkClient(t, svc, "laptop", "")
	var wait sync.WaitGroup
	for range 5 {
		wait.Go(func() { changeSettings(t, svc, func(s *Settings) { s.HistoryDays++ }) })
		wait.Go(func() { changeSettings(t, svc, func(s *Settings) { s.InviteLinkHours++ }) })
		wait.Go(func() {
			// Its own form changed only where another of these saved it.
			var ve *ValidationError
			err := svc.SaveMainLocation(ctx, locVersion(t, svc, store.MainLocation), "Zurich", true, nil, 24)
			if errors.As(err, &ve) && slices.Equal(ve.Errs, []string{"location.err_changed"}) {
				err = svc.SaveMainLocation(ctx, locVersion(t, svc, store.MainLocation), "Zurich", true, nil, 24)
			}
			if err != nil {
				t.Error(err)
			}
		})
	}
	before, err := svc.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wait.Wait()
	s, err := svc.Settings(ctx)
	if err != nil || s.HistoryDays != 95 || s.LocationName != "Zurich" || s.InviteLinkHours != DefaultSettings(svc.Cfg).InviteLinkHours+5 {
		t.Fatalf("%d %d %q %v (began %d)", s.HistoryDays, s.InviteLinkHours, s.LocationName, err, before.HistoryDays)
	}
	var ve *ValidationError
	for name, change := range map[string]func(*Settings) error{
		"not valid":     func(s *Settings) error { s.HistoryDays = -1; return nil },
		"other network": func(s *Settings) error { s.Addresses = []string{"10.99.0.1/24"}; return nil },
		"form":          func(s *Settings) error { s.HistoryDays = 7; return &ValidationError{Errs: []string{"no"}} },
	} {
		if _, _, err := svc.UpdateSettings(ctx, change); !errors.As(err, &ve) {
			t.Errorf("%s (%s): %v", name, c.Name, err)
		}
	}
	if after, err := svc.Settings(ctx); err != nil || !reflect.DeepEqual(after, s) {
		t.Errorf("%+v %v", after, err)
	}
	// An address that does not fit is not in the way of other settings.
	storetest.Exec(t, svc.Store, `UPDATE clients SET addresses = '["10.99.0.2/32"]'`)
	changeSettings(t, svc, func(s *Settings) { s.HistoryDays = 10 })
}

// The networks behind clients are ones that a host can have routes to.
func TestRoutedNetworks(t *testing.T) {
	for in, want := range map[string]string{
		"":                                 "",
		"192.168.9.1/24, 10.9.0.0/16":      "10.9.0.0/16 192.168.9.0/24",
		"192.168.9.0/24, 192.168.0.0/16":   "192.168.0.0/16",
		"10.0.0.0/8":                       "?overlaps the VPN network",
		"10.8.0.7/32":                      "?overlaps the VPN network",
		"0.0.0.0/0":                        "?too large",
		"128.0.0.0/7":                      "?too large",
		"2000::/3":                         "?too large",
		"fc00::/7, 2001:db8::/32, 1.2.3.4": "1.2.3.4/32 2001:db8::/32 fc00::/7",
		"x":                                "?networks behind clients",
	} {
		s := DefaultSettings(config.Default())
		s.Addresses = []string{"10.8.0.1/24"}
		for n := range strings.SplitSeq(in, ", ") {
			if n != "" {
				s.RoutedNetworks = append(s.RoutedNetworks, n)
			}
		}
		err := s.Validate()
		if want, wrong := strings.CutPrefix(want, "?"); wrong {
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v, want %s", in, err, want)
			}
		} else if err != nil || strings.Join(s.RoutedNetworks, " ") != want {
			t.Errorf("%s: %v %v, want %s", in, err, s.RoutedNetworks, want)
		}
	}
	s := DefaultSettings(config.Default())
	for i := range 300 {
		s.RoutedNetworks = append(s.RoutedNetworks, fmt.Sprintf("192.168.%d.%d/32", i/250, i%250))
	}
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "too many networks behind clients") {
		t.Errorf("300 networks: %v", err)
	}
}

package core

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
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
	if err := svc.SaveSettings(ctx, s); err == nil {
		t.Fatal("save accepted")
	}
	if after, _, _ := svc.Store.GetSetting(ctx, settingsKey); after != before {
		t.Fatal("stored settings changed")
	}
}

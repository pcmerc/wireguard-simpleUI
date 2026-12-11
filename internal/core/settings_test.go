package core

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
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

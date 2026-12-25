package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
)

// A trusted proxy on an interface the host does not have by that name is
// never trusted: the start says so, and names nothing for one it has.
func TestWarnTrustedProxyInterface(t *testing.T) {
	cfg := config.Default()
	cfg.TrustedProxies = []string{"fe80::1%eth0", "fe80::2%eth0,", "fe80::3%25eth0", "fe80::4%2", "10.0.0.1"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	log := slog.New(slog.NewTextHandler(&out, nil))
	warnTrustedProxies(log, cfg, func(name string) bool { return name == "eth0" })
	got := out.String()
	for _, want := range []string{"interface=eth0,", "interface=25eth0", "interface=2\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("no warning with %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "interface=eth0\n") || strings.Count(got, "level=WARN") != 3 {
		t.Errorf("want exactly the three warnings, got:\n%s", got)
	}
}

// The host's own interfaces are found by name.
func TestHasInterface(t *testing.T) {
	if hasInterface("no-such-if0") {
		t.Error("an interface that does not exist is found")
	}
	if !hasInterface("lo") {
		t.Skip("no interface named lo on this host")
	}
}

func TestCheckRoles(t *testing.T) {
	var out strings.Builder
	cfg := &config.Config{}
	cfg.Auth.Providers = []config.ProviderConfig{
		{ID: "good", DefaultRole: "viewer", RoleMappings: []config.ClaimMapping{{Claim: "a", Value: "admin"}}},
		{ID: "typo", DefaultRole: "User", RoleMappings: []config.ClaimMapping{{Claim: "b", Value: "operators"}}},
	}
	checkRoles(slog.New(slog.NewTextHandler(&out, nil)), cfg)
	if a, b := cfg.Auth.Providers[0].DefaultRole, cfg.Auth.Providers[1].DefaultRole; a != "viewer" || b != "user" {
		t.Errorf("default roles: %q %q", a, b)
	}
	if s := out.String(); strings.Count(s, "WARN") != 2 || strings.Contains(s, "provider=good") || !strings.Contains(s, "role=User") || !strings.Contains(s, "role=operators") {
		t.Error(s)
	}
}

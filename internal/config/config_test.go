package config

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestLoadYAMLAndEnv(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(p, []byte("listen: \":6000\"\nwireguard:\n  interface: wg1\n  implementation: mock\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(dir, "pw")
	if err := os.WriteFile(secret, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WGSUI_DATA_DIR", dir)
	t.Setenv("WGSUI_WG_INTERFACE", "wg2")
	t.Setenv("WGSUI_ADMIN_PASSWORD_FILE", secret)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":6000" || c.WireGuard.Interface != "wg2" {
		t.Fatalf("got %+v", c)
	}
	if c.Bootstrap.AdminPassword != "from-file" {
		t.Fatalf("password file not read: %q", c.Bootstrap.AdminPassword)
	}
}

func TestUnknownYAMLKeysRejected(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(p, []byte("listn: \":6000\"\n"), 0o600)
	t.Setenv("WGSUI_DATA_DIR", t.TempDir())
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "listn") {
		t.Fatalf("typo not rejected: %v", err)
	}
}

func TestValidate(t *testing.T) {
	bad := []func(*Config){
		func(c *Config) { c.WireGuard.Interface = "wg0; rm -rf /" },
		func(c *Config) { c.WireGuard.Implementation = "kernel" },
		func(c *Config) { c.Firewall.Backend = "pf" },
		func(c *Config) { c.TLS.Mode = "file" },
		func(c *Config) { c.TLS.Mode = "acme" },
		func(c *Config) { c.Database.Driver = "postgres" },
		func(c *Config) { c.BaseURL = "javascript:alert(1)" },
		func(c *Config) { c.Metrics.Enabled = true },
	}
	for i, mut := range bad {
		c := Default()
		mut(c)
		if c.Validate() == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	if err := Default().Validate(); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}
	if !ValidInterfaceName("wg0") || ValidInterfaceName("") || ValidInterfaceName("averyveryverylongname") || ValidInterfaceName("../x") {
		t.Fatal("ValidInterfaceName")
	}
}

// The shipped example must stay loadable as the configuration evolves.
func TestExampleConfig(t *testing.T) {
	raw, err := os.ReadFile("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	os.WriteFile(secret, []byte("example-secret-value-0123456789\n"), 0o600)
	re := regexp.MustCompile(`/run/secrets/[A-Za-z0-9_]+`)
	p := filepath.Join(dir, "config.yaml")
	os.WriteFile(p, re.ReplaceAll(raw, []byte(secret)), 0o600)
	t.Setenv("WGSUI_DATA_DIR", dir)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Auth.Providers) != 4 || c.Auth.Providers[2].RoleMappings[0].Value != "admin" {
		t.Fatalf("providers: %+v", c.Auth.Providers)
	}
}

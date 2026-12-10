package config

import (
	"os"
	"path/filepath"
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

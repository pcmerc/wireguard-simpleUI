package config

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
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

func TestBackupConfig(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("WGSUI_DATA_DIR", dir)
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Backup.Passphrase != "" || c.Backup.Keep != 7 || c.Backup.Interval != 24*time.Hour || c.Backup.Dir != filepath.Join(dir, "backups") {
		t.Fatalf("defaults: %+v", c.Backup)
	}

	// The passphrase file keeps spaces and drops only the line break.
	p := filepath.Join(dir, "pass")
	os.WriteFile(p, []byte("  twelve chars ok \r\nsecond line\n"), 0o600)
	t.Setenv("WGSUI_BACKUP_PASSPHRASE_FILE", p)
	t.Setenv("WGSUI_BACKUP_KEEP", "3")
	t.Setenv("WGSUI_BACKUP_DIR", "/srv/backups")
	c, err = Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Backup.Passphrase != "  twelve chars ok " || c.Backup.Keep != 3 || c.Backup.Dir != "/srv/backups" {
		t.Fatalf("from env: %+v", c.Backup)
	}

	for i, mut := range []func(*Config){
		func(c *Config) { c.Backup.Passphrase = "too short" },
		func(c *Config) { c.Backup.Passphrase = strings.Repeat("a", MaxBackupPassphrase+1) },
		func(c *Config) { c.Backup.Passphrase = "valid length \xff" },
		func(c *Config) { c.Backup.Keep = 0 },
		func(c *Config) { c.Backup.Interval = time.Minute },
	} {
		c := Default()
		mut(c)
		if c.Validate() == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	c = Default()
	c.Backup.Passphrase = strings.Repeat("ü", MinBackupPassphrase) // characters, not bytes
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestClusterConfig(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("WGSUI_DATA_DIR", dir)
	c, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if c.Cluster.Mode != ModeStandalone || c.Main() || c.Worker() || c.Cluster.Listen != ":5001" {
		t.Fatalf("defaults: %+v", c.Cluster)
	}

	tok := filepath.Join(dir, "token")
	os.WriteFile(tok, []byte("wgsjoin1.abc\n"), 0o600)
	t.Setenv("WGSUI_CLUSTER_MODE", "worker")
	t.Setenv("WGSUI_CLUSTER_MAIN", "[2001:db8::1]:5001")
	t.Setenv("WGSUI_CLUSTER_JOIN_TOKEN_FILE", tok)
	c, err = Load("")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Worker() || c.Cluster.JoinToken != "wgsjoin1.abc" || c.Cluster.Main != "[2001:db8::1]:5001" {
		t.Fatalf("from env: %+v", c.Cluster)
	}

	for i, mut := range []func(*Config){
		func(c *Config) { c.Cluster.Mode = "master" },
		func(c *Config) { c.Cluster.Mode = ModeMain; c.Cluster.Listen = "5001" },
		func(c *Config) { c.Cluster.Mode = ModeMain; c.Cluster.Listen = ":0" },
		func(c *Config) { c.Cluster.Mode = ModeMain; c.Cluster.Listen = ":5000" },
		func(c *Config) { c.Cluster.Mode = ModeMain; c.Cluster.Address = ":5001" },
		func(c *Config) { c.Cluster.Mode = ModeMain; c.Cluster.Address = "https://vpn.example.com:5001" },
		func(c *Config) { c.Cluster.Mode = ModeMain; c.Cluster.Address = "vpn.example.com:70000" },
		func(c *Config) { c.Cluster.Mode = ModeWorker; c.Cluster.Main = "vpn example:5001" },
		func(c *Config) { c.Cluster.Mode = ModeWorker; c.Cluster.Main = "vpn.example.com" },
		func(c *Config) { c.Cluster.Mode = ModeWorker; c.Cluster.JoinToken = strings.Repeat("a", 9000) },
	} {
		c := Default()
		mut(c)
		if c.Validate() == nil {
			t.Errorf("case %d accepted", i)
		}
	}
	for i, mut := range []func(*Config){
		func(c *Config) { c.Cluster.Mode = "" },
		func(c *Config) { c.Cluster.Mode = ModeMain },
		func(c *Config) {
			c.Cluster.Mode = ModeMain
			c.Cluster.Listen = "10.0.0.1:7000"
			c.Cluster.Address = "vpn.example.com:7000"
		},
		func(c *Config) { c.Cluster.Mode = ModeMain; c.Cluster.Address = "[2001:db8::1]:5001" },
		func(c *Config) { c.Cluster.Mode = ModeWorker },
		func(c *Config) { c.Cluster.Mode = ModeWorker; c.Cluster.Main = "203.0.113.7:5001" },
	} {
		c := Default()
		mut(c)
		if err := c.Validate(); err != nil {
			t.Errorf("valid case %d refused: %v", i, err)
		}
	}
}

func TestReadFirstLine(t *testing.T) {
	dir := t.TempDir()
	for content, want := range map[string]string{
		"secret phrase 1\n":         "secret phrase 1",
		"secret phrase 1\r\n":       "secret phrase 1",
		"  spaced  \n":              "  spaced  ",
		"first line\nsecond line\n": "first line",
		"no newline":                "no newline",
		"\n":                        "",
	} {
		p := filepath.Join(dir, "pass")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := ReadFirstLine(p)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v", content, got, err)
		}
	}
	if _, err := ReadFirstLine(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing file accepted")
	}
}

// A trusted proxy given with a zone matches only that address on that
// interface; ranges match only senders without a zone.
func TestTrustedProxyZones(t *testing.T) {
	c := Default()
	c.TrustedProxies = []string{"fe80::1%eth0", "10.0.0.0/8", "::ffff:192.0.2.1"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"fe80::1%eth0", true},
		{"fe80::1%eth1", false},
		{"fe80::1", false},
		{"fe80::2%eth0", false},
		{"10.1.2.3", true},
		{"::ffff:10.1.2.3", true},
		{"192.0.2.1", true},
		{"192.0.2.2", false},
	} {
		if got := c.TrustedProxy(netip.MustParseAddr(tc.addr)); got != tc.want {
			t.Errorf("%s: %t, want %t", tc.addr, got, tc.want)
		}
	}
	if !c.HasTrustedProxies() {
		t.Error("no trusted proxies")
	}
	c.TrustedProxies = []string{"fe80::1%eth0"}
	if err := c.Validate(); err != nil || !c.HasTrustedProxies() || len(c.TrustedProxyPrefixes()) != 0 {
		t.Errorf("a zoned proxy alone: %v, %d prefixes", err, len(c.TrustedProxyPrefixes()))
	}
	// A link-local range or address without an interface trusts no
	// link-local sender, with or without a zone; IPv4 is unaffected.
	c.TrustedProxies = []string{"fe80::/10", "fe80::7", "169.254.0.0/16"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"fe80::1", "fe80::7", "fe80::1%eth0", "fe80::7%eth0"} {
		if c.TrustedProxy(netip.MustParseAddr(s)) {
			t.Errorf("%s trusted through a link-local range", s)
		}
	}
	if !c.TrustedProxy(netip.MustParseAddr("169.254.1.1")) {
		t.Error("an IPv4 link-local proxy is not trusted")
	}
}

// An IPv4 network written as IPv6 is the IPv4 network, as an address is:
// senders are compared as IPv4, so as written it would trust none.
func TestTrustedProxyMappedNetworks(t *testing.T) {
	c := Default()
	c.TrustedProxies = []string{"::ffff:10.1.2.3/104", "::ffff:192.0.2.1/128", "::ffff:c633:6400/120"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]bool{
		"10.9.9.9": true, "::ffff:10.9.9.9": true, "11.0.0.1": false,
		"192.0.2.1": true, "192.0.2.2": false,
		"198.51.100.200": true, "198.51.101.1": false, "2001:db8::1": false,
	} {
		if got := c.TrustedProxy(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %t, want %t", addr, got, want)
		}
	}
	for _, s := range []string{"::ffff:10.0.0.0/95", "::ffff:0:0/64", "::ffff:10.0.0.0/129"} {
		c := Default()
		c.TrustedProxies = []string{s}
		if err := c.Validate(); err == nil {
			t.Errorf("%s accepted", s)
		}
	}
}

// A zone names an interface, which only an IPv6 link-local address needs:
// a zone anywhere else, on a prefix or an invalid one is refused, rather
// than dropped (an IPv4-mapped address would then be trusted on every
// interface) or kept where it never matches.
func TestTrustedProxyZoneRefused(t *testing.T) {
	for _, s := range []string{
		"::ffff:10.0.0.2%eth0", "2001:db8::1%eth0", "fd00::1%eth0", "ff02::1%eth0",
		"fe80::1%eth0/64", "fe80::%eth0/10", "fe80::1%", "fe80::1%eth:0",
		"fe80::1%" + strings.Repeat("e", 16), "10.0.0.2%eth0",
	} {
		c := Default()
		c.TrustedProxies = []string{s}
		if err := c.Validate(); err == nil {
			t.Errorf("%q accepted: %d prefixes, %v zoned", s, len(c.TrustedProxyPrefixes()), c.TrustedProxyZoned())
		}
	}
	for _, s := range []string{"fe80::1%eth0", "FE80::0001%wg-proxy.1", "fe80::1%2", "fe80::1%" + strings.Repeat("e", 15)} {
		c := Default()
		c.TrustedProxies = []string{s}
		if err := c.Validate(); err != nil || len(c.TrustedProxyZoned()) != 1 {
			t.Errorf("%q: %v", s, err)
		}
	}
	// A sender or hop with a zone is trusted only by an equal zoned
	// entry, also when it is IPv4-mapped: the zone is not dropped first.
	c := Default()
	c.TrustedProxies = []string{"10.0.0.0/8", "fe80::1%eth0"}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"::ffff:10.0.0.2%eth0", "fe80::1%eth1"} {
		if c.TrustedProxy(netip.MustParseAddr(s)) {
			t.Errorf("%s trusted", s)
		}
	}
}

// Provider allowlist entries are normalized like the addresses they are
// compared with; an entry that lower-casing would turn into another
// mailbox's or domain's spelling is refused.
func TestProviderAllowlistNormalized(t *testing.T) {
	provider := func(emails, domains []string) *Config {
		c := Default()
		c.BaseURL = "https://vpn.example.com"
		c.Auth.Providers = []ProviderConfig{{ID: "corp", Type: "oidc", IssuerURL: "https://sso.example.com",
			ClientID: "id", ClientSecret: "secret", AllowedEmails: emails, AllowedDomains: domains}}
		return c
	}
	c := provider([]string{" Jane@BÜCHER.example "}, []string{"@Corp.EXAMPLE ", "BÜCHER.example"})
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	p := c.Auth.Providers[0]
	if p.AllowedEmails[0] != "jane@bücher.example" || p.AllowedDomains[0] != "corp.example" || p.AllowedDomains[1] != "bücher.example" {
		t.Fatalf("entries: %q %q", p.AllowedEmails, p.AllowedDomains)
	}
	for _, c := range []struct {
		name            string
		emails, domains []string
	}{
		{"dotted capital I in a domain", nil, []string{"f\u0130ntech.example"}},
		{"fullwidth domain", nil, []string{"\uff46intech.example"}},
		{"dotted capital I in an address", []string{"ceo@f\u0130ntech.example"}, []string{"corp.example"}},
		{"Kelvin sign in an address", []string{"\u212Aate@example.com"}, []string{"corp.example"}},
	} {
		err := provider(c.emails, c.domains).Validate()
		if err == nil || !strings.Contains(err.Error(), "does not compare safely") {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestAuditTarget(t *testing.T) {
	for in, want := range map[string]string{
		"stdout": "stdout", "udp://logs.example.com": "udp://logs.example.com:514", "tcp://192.0.2.1:1514": "tcp://192.0.2.1:1514",
		"tls://logs.example.com/": "tls://logs.example.com:6514", "tls://[2001:db8::1]:99": "tls://[2001:db8::1]:99",
	} {
		if got, err := ParseAuditTarget(in); err != nil || got.String() != want {
			t.Errorf("%q: %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"stderr", "logs.example.com:514", "http://logs.example.com", "udp://", "tcp://:514", "tcp://h:0", "tcp://h:70000",
		"tls://user@h", "tls://h/path", "tls://h?x=1", "tls://h#f"} {
		if got, err := ParseAuditTarget(in); err == nil {
			t.Errorf("%q is accepted as %s", in, got)
		}
	}
	for in, plain := range map[string]bool{"stdout": false, "tls://h": false, "udp://h": true, "tcp://192.0.2.1": true,
		"udp://127.0.0.1": false, "tcp://[::1]": false, "tcp://localhost": false} {
		if tg, err := ParseAuditTarget(in); err != nil || tg.Plain() != plain {
			t.Errorf("%q: plain %t, %v", in, tg.Plain(), err)
		}
	}
	c := Default()
	c.Audit = AuditConfig{Forward: "tcp://h", CAFile: "ca.pem"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "audit.ca_file") {
		t.Errorf("a CA file without tls: %v", err)
	}
	t.Setenv("WGSUI_AUDIT_FORWARD", "nonsense")
	if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "audit.forward") {
		t.Errorf("a bad target: %v", err)
	}
}

// A token that everyone can read in the example is not one.
func TestSampleMetricsToken(t *testing.T) {
	for token, ok := range map[string]bool{"": true, "0123456789abcdef0123456789abcdef": true, "short": false, "generate-with-openssl-rand-hex-24": false} {
		c := Default()
		c.Metrics.Token = token
		if err := c.Validate(); (err == nil) != ok {
			t.Errorf("%q: %v", token, err)
		}
	}
}

// An entry that a request could not be compared with would shut out every
// administrator.
func TestAdminNetworksValid(t *testing.T) {
	for s, want := range map[string]bool{"10.8.0.0/24": true, "0.0.0.0/0": true, "::/0": true, "fd42::7": true, "fe80::1": true, "fe80::1%eth0": false, "fe80::/64%eth0": false, "vpn": false, "": false} {
		c := Default()
		c.AdminNetworks = []string{"127.0.0.0/8", s}
		if err := c.Validate(); (err == nil) != want {
			t.Errorf("%q: %v", s, err)
		}
	}
}

// An empty variable replaces what config.yaml says with nothing: the compose
// files do not pass any that .env does not set.
func TestComposePassesNoEmptyVariables(t *testing.T) {
	files, err := filepath.Glob("../../docker-compose*.yml")
	if err != nil || len(files) < 2 {
		t.Fatal(files, err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, "WGSUI_") && strings.Contains(line, ":-}") {
				t.Errorf("%s:%d: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}

// A worker that joined does without the file of its token, which is of no use
// any more; one that did not join, and any other secret, does not.
func TestJoinTokenFileGone(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("WGSUI_DATA_DIR", dir)
	t.Setenv("WGSUI_CLUSTER_MODE", "worker")
	file := filepath.Join(dir, "token")
	t.Setenv("WGSUI_CLUSTER_JOIN_TOKEN_FILE", file)
	if _, err := Load(""); err == nil || !strings.Contains(err.Error(), file) {
		t.Fatalf("a worker without a token: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, WorkerStateFile), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err := Load(""); err != nil || !c.Cluster.JoinTokenGone || c.Cluster.JoinToken != "" {
		t.Fatalf("a worker that joined: %v", err)
	}
	if err := os.WriteFile(file, []byte("wgsjoin1.x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err := Load(""); err != nil || c.Cluster.JoinTokenGone || c.Cluster.JoinToken != "wgsjoin1.x" {
		t.Fatalf("with a new token: %v", err)
	}
	// What is there and cannot be read is a mistake.
	t.Setenv("WGSUI_CLUSTER_JOIN_TOKEN_FILE", dir)
	if _, err := Load(""); err == nil {
		t.Error("a directory was taken for a missing file")
	}
	t.Setenv("WGSUI_CLUSTER_JOIN_TOKEN_FILE", file+"2")
	t.Setenv("WGSUI_CLUSTER_MODE", "main")
	if _, err := Load(""); err == nil {
		t.Error("a main server does without it")
	}
	t.Setenv("WGSUI_CLUSTER_MODE", "worker")
	// Its secret key is asked for where the worker can still disconnect its
	// clients.
	t.Setenv("WGSUI_SECRET_KEY_FILE", file+"3")
	if c, err := Load(""); err != nil || c.SecretKeyErr == nil || !strings.Contains(c.SecretKeyErr.Error(), file+"3") {
		t.Errorf("a worker without its secret key: %v", err)
	}
	t.Setenv("WGSUI_CLUSTER_MODE", "main")
	t.Setenv("WGSUI_CLUSTER_JOIN_TOKEN_FILE", "")
	if _, err := Load(""); err == nil || !strings.Contains(err.Error(), file+"3") {
		t.Errorf("a main server without its secret key: %v", err)
	}
	// An empty file is not the same as none.
	if err := os.WriteFile(file+"3", []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(""); err == nil || !strings.Contains(err.Error(), file+"3 is empty") {
		t.Errorf("an empty secret key: %v", err)
	}
}

// The file of the first administrator's password is spent once there is an
// account: whether it is needed is known only then.
func TestAdminPasswordFileGone(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("WGSUI_DATA_DIR", dir)
	file := filepath.Join(dir, "password")
	t.Setenv("WGSUI_ADMIN_PASSWORD_FILE", file)
	if c, err := Load(""); err != nil || !errors.Is(c.Bootstrap.PasswordMissing, fs.ErrNotExist) || !strings.Contains(c.Bootstrap.PasswordMissing.Error(), file) {
		t.Fatalf("without the file: %v", err)
	}
	if err := os.WriteFile(file, []byte("Some-Password-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if c, err := Load(""); err != nil || c.Bootstrap.PasswordMissing != nil || c.Bootstrap.AdminPassword != "Some-Password-1" {
		t.Fatalf("with the file: %v", err)
	}
	t.Setenv("WGSUI_ADMIN_PASSWORD_FILE", dir)
	if _, err := Load(""); err == nil {
		t.Error("a directory was taken for a missing file")
	}
}

// What has no effect is told: in the file, a value, and a variable.
func TestWarnings(t *testing.T) {
	file := filepath.Join(t.TempDir(), "c.yaml")
	load := func(text string) *Config {
		t.Helper()
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Load(file)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, text := range []string{"", "listen: 127.0.0.1:5000\n", "---\nlisten: 127.0.0.1:5000\n---\n", "log_level: WARN\n", "log_level: warning\n"} {
		if c := load(text); len(c.Warnings) != 0 {
			t.Errorf("%q: %q", text, c.Warnings)
		}
	}
	if c := load("log_level: warning\n"); c.LogLevel != "warn" {
		t.Error(c.LogLevel)
	}
	for text, want := range map[string]string{
		"listen: 127.0.0.1:5000\n---\nadmin_networks: [10.0.0.0/8]\n": "after the second ---",
		"log_level: loud\n":                   "log_level",
		"wireguard: {stats_interval: 10ms}\n": "stats_interval",
		"auth: {login_rate_limit: 0}\n":       "login_rate_limit",
		"auth: {lockout_threshold: -1}\n":     "lockout_threshold",
	} {
		if c := load(text); len(c.Warnings) != 1 || !strings.Contains(c.Warnings[0], want) {
			t.Errorf("%q: %q", text, c.Warnings)
		}
	}
	t.Setenv("WGSUI_ADMIN_NETWORK", "10.0.0.0/8")
	t.Setenv("WGSUI_IMAGE", "x")
	t.Setenv("WGSUI_SERVICE_HOST", "10.96.0.1")
	t.Setenv("WGSUI_PORT_5000_TCP", "tcp://10.96.0.1:5000")
	if c := load(""); len(c.Warnings) != 1 || !strings.HasSuffix(c.Warnings[0], "ignored: WGSUI_ADMIN_NETWORK") {
		t.Errorf("%q", c.Warnings)
	}
}

// Every variable that the example for Docker Compose names is known.
func TestExampleVariables(t *testing.T) {
	text, err := os.ReadFile("../../.env.example")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range regexp.MustCompile(`(?m)^#? ?(WGSUI_[A-Z_]+)=`).FindAllStringSubmatch(string(text), -1) {
		t.Setenv(name[1], "")
	}
	c := Default()
	_ = c.applyEnv() // some may not be empty
	if len(c.Warnings) != 0 {
		t.Errorf("%q", c.Warnings)
	}
}

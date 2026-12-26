// Package config loads wireguard-simpleUI configuration from an optional YAML
// file followed by WGSUI_* environment variable overrides.
package config

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/pcmerc/wireguard-simpleui/internal/mail"
)

// Config is the static (restart-required) configuration. Runtime settings that
// administrators can edit in the UI live in the database instead.
type Config struct {
	Listen         string   `yaml:"listen"`
	BaseURL        string   `yaml:"base_url"`
	DataDir        string   `yaml:"data_dir"`
	LogLevel       string   `yaml:"log_level"`
	TrustedProxies []string `yaml:"trusted_proxies"`
	// AdminNetworks are the networks administrators may work from. They
	// replace those of the settings page.
	AdminNetworks []string `yaml:"admin_networks"`
	SecretKey     string   `yaml:"secret_key"`
	SecretKeyFile string   `yaml:"secret_key_file"`
	// SecretKeyErr says why a worker's SecretKeyFile could not be read: the
	// worker disconnects its clients before it stops.
	SecretKeyErr error           `yaml:"-"`
	TLS          TLSConfig       `yaml:"tls"`
	Database     DatabaseConfig  `yaml:"database"`
	Session      SessionConfig   `yaml:"session"`
	WireGuard    WireGuardConfig `yaml:"wireguard"`
	Firewall     FirewallConfig  `yaml:"firewall"`
	Auth         AuthConfig      `yaml:"auth"`
	Metrics      MetricsConfig   `yaml:"metrics"`
	SMTP         SMTPConfig      `yaml:"smtp"`
	Backup       BackupConfig    `yaml:"backup"`
	Audit        AuditConfig     `yaml:"audit"`
	Alerts       AlertsConfig    `yaml:"alerts"`
	Cluster      ClusterConfig   `yaml:"cluster"`
	Bootstrap    BootstrapConfig `yaml:"bootstrap"`
	// Warnings are what the configuration says that has no effect.
	Warnings []string `yaml:"-"`

	trustedPrefixes []netip.Prefix
	trustedZoned    []netip.Addr
}

type TLSConfig struct {
	// Mode is one of: none (plain HTTP, typically behind a reverse proxy),
	// file (certificate and key files) or acme (Let's Encrypt).
	Mode        string   `yaml:"mode"`
	CertFile    string   `yaml:"cert_file"`
	KeyFile     string   `yaml:"key_file"`
	ACMEDomains []string `yaml:"acme_domains"`
	ACMEEmail   string   `yaml:"acme_email"`
	ACMECache   string   `yaml:"acme_cache_dir"`
	// HTTPRedirectListen, when set in acme/file mode, serves HTTP->HTTPS
	// redirects (and ACME HTTP-01 challenges) on this address, e.g. ":80".
	HTTPRedirectListen string `yaml:"http_redirect_listen"`
}

type DatabaseConfig struct {
	// Driver is sqlite, mysql or postgres.
	Driver  string `yaml:"driver"`
	DSN     string `yaml:"dsn"`
	DSNFile string `yaml:"dsn_file"`
}

type SessionConfig struct {
	IdleTimeout     time.Duration `yaml:"idle_timeout"`
	AbsoluteTimeout time.Duration `yaml:"absolute_timeout"`
}

type WireGuardConfig struct {
	Interface string `yaml:"interface"`
	// Implementation is wireguard, amneziawg (experimental) or mock (no
	// kernel interaction; for development and demos).
	Implementation string `yaml:"implementation"`
	// ManageInterface creates and configures the network interface. Disable
	// it if the interface is managed elsewhere (e.g. systemd-networkd).
	ManageInterface bool          `yaml:"manage_interface"`
	StatsInterval   time.Duration `yaml:"stats_interval"`
	// EnableIPForwarding writes the forwarding sysctls on start.
	EnableIPForwarding bool `yaml:"enable_ip_forwarding"`
}

type FirewallConfig struct {
	// Backend is the initial backend: auto, iptables, nftables or none. It
	// can be changed afterwards in the settings page.
	Backend      string `yaml:"backend"`
	WANInterface string `yaml:"wan_interface"`
}

type AuthConfig struct {
	// LocalLogin enables username/password login.
	LocalLogin bool             `yaml:"local_login"`
	Providers  []ProviderConfig `yaml:"providers"`
	// LoginRateLimit is the number of login attempts allowed per IP per minute.
	LoginRateLimit int `yaml:"login_rate_limit"`
	// LockoutThreshold is the number of consecutive failures before an
	// account is temporarily locked.
	LockoutThreshold int `yaml:"lockout_threshold"`
}

// ProviderConfig describes an OAuth2 / OpenID Connect login provider.
type ProviderConfig struct {
	// ID is used in URLs (/auth/<id>/start). Letters, digits and dashes.
	ID               string   `yaml:"id"`
	Type             string   `yaml:"type"` // google, github, oidc
	DisplayName      string   `yaml:"display_name"`
	ClientID         string   `yaml:"client_id"`
	ClientSecret     string   `yaml:"client_secret"`
	ClientSecretFile string   `yaml:"client_secret_file"`
	IssuerURL        string   `yaml:"issuer_url"`
	Scopes           []string `yaml:"scopes"`
	// AllowedEmails and AllowedDomains form the allowlist. A user whose
	// verified email matches either, or whose groups claim matches a
	// role/group mapping, may sign in. Everybody else is rejected.
	AllowedEmails  []string `yaml:"allowed_emails"`
	AllowedDomains []string `yaml:"allowed_domains"`
	// AllowedOrgs restricts GitHub logins to members of these organizations.
	AllowedOrgs []string `yaml:"allowed_orgs"`
	// AutoCreate provisions unknown (but allowlisted) users on first login
	// with DefaultRole. When false only pre-created users may sign in.
	AutoCreate  bool   `yaml:"auto_create"`
	DefaultRole string `yaml:"default_role"`
	// GroupsClaim is the OIDC claim containing group names.
	GroupsClaim   string         `yaml:"groups_claim"`
	RoleMappings  []ClaimMapping `yaml:"role_mappings"`
	GroupMappings []ClaimMapping `yaml:"group_mappings"`
	// SyncOnLogin re-applies role and group mappings on every login.
	SyncOnLogin bool `yaml:"sync_on_login"`
}

// ClaimMapping maps a value of the groups claim to an application role or
// group name.
type ClaimMapping struct {
	Claim string `yaml:"claim"`
	Value string `yaml:"value"`
}

type MetricsConfig struct {
	Enabled bool `yaml:"enabled"`
	// Token is required as "Authorization: Bearer <token>".
	Token     string `yaml:"token"`
	TokenFile string `yaml:"token_file"`
	// AllowUnauthenticated exposes metrics without a token. Only use this when
	// the listener is not reachable from untrusted networks.
	AllowUnauthenticated bool `yaml:"allow_unauthenticated"`
}

// SMTPConfig configures outgoing email. Every field set here (or through
// the matching WGSUI_SMTP_* variable) is locked in the settings page; fields
// left empty can be set by administrators in the UI.
type SMTPConfig struct {
	Host         string `yaml:"host"`
	Port         int    `yaml:"port"`
	Username     string `yaml:"username"`
	Password     string `yaml:"password"`
	PasswordFile string `yaml:"password_file"`
	From         string `yaml:"from"`
	FromName     string `yaml:"from_name"`
	// Security is starttls (default, port 587), tls (implicit TLS, port 465)
	// or none (no encryption; only allowed to a loopback relay).
	Security string `yaml:"security"`
	// CAFile is a PEM bundle used instead of the system roots to verify the
	// SMTP server certificate (for relays with a private CA).
	CAFile string `yaml:"ca_file"`
}

// BackupConfig controls scheduled backups. They are off until a passphrase
// is set.
type BackupConfig struct {
	// Passphrase encrypts the backups. PassphraseFile is read up to its
	// first line break.
	Passphrase     string `yaml:"passphrase"`
	PassphraseFile string `yaml:"passphrase_file"`
	// Dir holds the backups; default <data_dir>/backups.
	Dir string `yaml:"dir"`
	// Keep is the number of backups kept; default 7.
	Keep int `yaml:"keep"`
	// Interval between backups; default 24h, at least 1h.
	Interval time.Duration `yaml:"interval"`
}

// AuditConfig sends a copy of every audit log entry elsewhere. It is part of
// the configuration, not of the settings page, so that a taken-over
// administrator account cannot turn it off.
type AuditConfig struct {
	// Forward is stdout, or udp://, tcp:// or tls:// with the host and port
	// of a syslog server; "" (the default) forwards nothing.
	Forward string `yaml:"forward"`
	// CAFile is a PEM bundle used instead of the system roots to verify a
	// tls:// server.
	CAFile string `yaml:"ca_file"`
}

// AlertsConfig is the part of the alerts that is not on their page.
type AlertsConfig struct {
	// AllowPrivateWebhooks lets webhooks go to private networks. Without
	// it an administrator account could be used to reach services inside
	// the network of the server.
	AllowPrivateWebhooks bool `yaml:"allow_private_webhooks"`
}

// AuditTarget is a parsed audit.forward.
type AuditTarget struct {
	Scheme string // stdout, udp, tcp or tls
	Host   string // without brackets
	Port   string
}

// ParseAuditTarget parses "stdout" or {udp,tcp,tls}://host[:port].
func ParseAuditTarget(s string) (AuditTarget, error) {
	if s == "stdout" {
		return AuditTarget{Scheme: "stdout"}, nil
	}
	bad := errors.New("must be stdout, or udp://, tcp:// or tls:// with a host and an optional port")
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return AuditTarget{}, bad
	}
	t := AuditTarget{Scheme: u.Scheme, Host: u.Hostname(), Port: u.Port()}
	def, ok := map[string]string{"udp": "514", "tcp": "601", "tls": "6514"}[t.Scheme]
	if !ok || t.Host == "" {
		return AuditTarget{}, bad
	}
	if t.Port == "" {
		t.Port = def
	} else if n, err := strconv.Atoi(t.Port); err != nil || n < 1 || n > 65535 {
		return AuditTarget{}, bad
	}
	return t, nil
}

// String returns the target as it is shown to administrators.
func (t AuditTarget) String() string {
	if t.Scheme == "stdout" {
		return t.Scheme
	}
	return t.Scheme + "://" + net.JoinHostPort(t.Host, t.Port)
}

// Plain reports whether entries cross a network without encryption.
func (t AuditTarget) Plain() bool {
	if t.Scheme != "udp" && t.Scheme != "tcp" {
		return false
	}
	a, err := netip.ParseAddr(t.Host)
	return t.Host != "localhost" && (err != nil || !a.Unmap().IsLoopback())
}

// Cluster modes.
const (
	ModeStandalone = "standalone"
	ModeMain       = "main"
	ModeWorker     = "worker"
)

// ClusterConfig sets up a distributed setup: a main server that manages
// worker servers in other locations. A standalone server is neither.
type ClusterConfig struct {
	// Mode is standalone (default), main or worker.
	Mode string `yaml:"mode"`
	// Listen is where a main server accepts its workers; default :5001.
	Listen string `yaml:"listen"`
	// Address is the host:port at which workers reach the main server; join
	// tokens carry it. Default: the WireGuard endpoint's host with the port
	// of Listen.
	Address string `yaml:"address"`
	// Main replaces the address in the join token on a worker, for a worker
	// that reaches the main server at another address.
	Main string `yaml:"main"`
	// JoinToken (or JoinTokenFile) joins a worker to its location. It is
	// used once; afterwards the worker is known by its own key.
	JoinToken     string `yaml:"join_token"`
	JoinTokenFile string `yaml:"join_token_file"`
	// JoinTokenGone: that file does not exist, and a worker that joined does
	// not need it.
	JoinTokenGone bool `yaml:"-"`
}

// Main reports whether this server manages workers.
func (c *Config) Main() bool { return c.Cluster.Mode == ModeMain }

// Worker reports whether this server is managed by a main server.
func (c *Config) Worker() bool { return c.Cluster.Mode == ModeWorker }

// Passphrase length limits, in characters (see internal/backup).
const (
	MinBackupPassphrase = 12
	MaxBackupPassphrase = 1024
)

type BootstrapConfig struct {
	AdminUsername     string `yaml:"admin_username"`
	AdminPassword     string `yaml:"admin_password"`
	AdminPasswordFile string `yaml:"admin_password_file"`
	// PasswordMissing says that this file does not exist: only a server
	// without an account needs it.
	PasswordMissing error `yaml:"-"`
	// Endpoint seeds the public endpoint (host[:port]) on first start.
	Endpoint string `yaml:"endpoint"`
}

// Default returns a configuration with secure defaults.
func Default() *Config {
	return &Config{
		Listen:   ":5000",
		DataDir:  "/data",
		LogLevel: "info",
		TLS:      TLSConfig{Mode: "none"},
		Database: DatabaseConfig{Driver: "sqlite"},
		Session: SessionConfig{
			IdleTimeout:     30 * time.Minute,
			AbsoluteTimeout: 12 * time.Hour,
		},
		WireGuard: WireGuardConfig{
			Interface:          "wg0",
			Implementation:     "wireguard",
			ManageInterface:    true,
			StatsInterval:      10 * time.Second,
			EnableIPForwarding: true,
		},
		Firewall: FirewallConfig{Backend: "auto"},
		Auth: AuthConfig{
			LocalLogin:       true,
			LoginRateLimit:   10,
			LockoutThreshold: 5,
		},
		Backup:    BackupConfig{Keep: 7, Interval: 24 * time.Hour},
		Cluster:   ClusterConfig{Mode: ModeStandalone, Listen: ":5001"},
		Bootstrap: BootstrapConfig{AdminUsername: "admin"},
	}
}

// Load reads the YAML file at path (optional; "" skips it) and applies
// environment overrides, then validates the result.
func Load(path string) (*Config, error) {
	c := Default()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		dec := yaml.NewDecoder(strings.NewReader(string(data)))
		dec.KnownFields(true)
		if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("config: parse %s: %w", path, err)
		} else if err == nil {
			var more any
			if err := dec.Decode(&more); err != nil && !errors.Is(err, io.EOF) || more != nil {
				c.warn("%s: what is after the second --- is ignored", path)
			}
		}
	}
	if err := c.applyEnv(); err != nil {
		return nil, err
	}
	if err := c.resolveFiles(); err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Config) warn(format string, args ...any) {
	c.Warnings = append(c.Warnings, fmt.Sprintf(format, args...))
}

// otherEnv are variables that are not for the configuration: those read
// elsewhere, and those of the Docker Compose files, which come with env_file.
var otherEnv = []string{"WGSUI_CONFIG", "WGSUI_IMAGE", "WGSUI_BUILD_TARGET", "WGSUI_WG_PORT", "WGSUI_UI_BIND", "WGSUI_UI_PORT", "WGSUI_CLUSTER_PORT"}

func (c *Config) applyEnv() error {
	known := map[string]bool{}
	lookup := func(name string) (string, bool) {
		known[name] = true
		return os.LookupEnv(name)
	}
	str := func(name string, dst *string) {
		if v, ok := lookup(name); ok {
			*dst = v
		}
	}
	var errs []error
	boolean := func(name string, dst *bool) {
		if v, ok := lookup(name); ok {
			b, err := strconv.ParseBool(v)
			if err != nil {
				errs = append(errs, fmt.Errorf("config: %s: %w", name, err))
				return
			}
			*dst = b
		}
	}
	dur := func(name string, dst *time.Duration) {
		if v, ok := lookup(name); ok {
			d, err := time.ParseDuration(v)
			if err != nil {
				errs = append(errs, fmt.Errorf("config: %s: %w", name, err))
				return
			}
			*dst = d
		}
	}
	integer := func(name string, dst *int) {
		if v, ok := lookup(name); ok {
			n, err := strconv.Atoi(v)
			if err != nil {
				errs = append(errs, fmt.Errorf("config: %s: %w", name, err))
				return
			}
			*dst = n
		}
	}
	list := func(name string, dst *[]string) {
		if v, ok := lookup(name); ok {
			*dst = splitList(v)
		}
	}
	str("WGSUI_LISTEN", &c.Listen)
	str("WGSUI_BASE_URL", &c.BaseURL)
	str("WGSUI_DATA_DIR", &c.DataDir)
	str("WGSUI_LOG_LEVEL", &c.LogLevel)
	list("WGSUI_TRUSTED_PROXIES", &c.TrustedProxies)
	list("WGSUI_ADMIN_NETWORKS", &c.AdminNetworks)
	str("WGSUI_SECRET_KEY", &c.SecretKey)
	str("WGSUI_SECRET_KEY_FILE", &c.SecretKeyFile)
	str("WGSUI_TLS_MODE", &c.TLS.Mode)
	str("WGSUI_TLS_CERT_FILE", &c.TLS.CertFile)
	str("WGSUI_TLS_KEY_FILE", &c.TLS.KeyFile)
	list("WGSUI_ACME_DOMAINS", &c.TLS.ACMEDomains)
	str("WGSUI_ACME_EMAIL", &c.TLS.ACMEEmail)
	str("WGSUI_ACME_CACHE_DIR", &c.TLS.ACMECache)
	str("WGSUI_HTTP_REDIRECT_LISTEN", &c.TLS.HTTPRedirectListen)
	str("WGSUI_DB_DRIVER", &c.Database.Driver)
	str("WGSUI_DB_DSN", &c.Database.DSN)
	str("WGSUI_DB_DSN_FILE", &c.Database.DSNFile)
	dur("WGSUI_SESSION_IDLE_TIMEOUT", &c.Session.IdleTimeout)
	dur("WGSUI_SESSION_ABSOLUTE_TIMEOUT", &c.Session.AbsoluteTimeout)
	str("WGSUI_WG_INTERFACE", &c.WireGuard.Interface)
	str("WGSUI_WG_IMPLEMENTATION", &c.WireGuard.Implementation)
	boolean("WGSUI_WG_MANAGE_INTERFACE", &c.WireGuard.ManageInterface)
	dur("WGSUI_WG_STATS_INTERVAL", &c.WireGuard.StatsInterval)
	boolean("WGSUI_WG_ENABLE_IP_FORWARDING", &c.WireGuard.EnableIPForwarding)
	str("WGSUI_FIREWALL_BACKEND", &c.Firewall.Backend)
	str("WGSUI_WAN_INTERFACE", &c.Firewall.WANInterface)
	boolean("WGSUI_LOCAL_LOGIN", &c.Auth.LocalLogin)
	boolean("WGSUI_METRICS_ENABLED", &c.Metrics.Enabled)
	str("WGSUI_METRICS_TOKEN", &c.Metrics.Token)
	str("WGSUI_METRICS_TOKEN_FILE", &c.Metrics.TokenFile)
	boolean("WGSUI_METRICS_ALLOW_UNAUTHENTICATED", &c.Metrics.AllowUnauthenticated)
	str("WGSUI_SMTP_HOST", &c.SMTP.Host)
	integer("WGSUI_SMTP_PORT", &c.SMTP.Port)
	str("WGSUI_SMTP_USERNAME", &c.SMTP.Username)
	str("WGSUI_SMTP_PASSWORD", &c.SMTP.Password)
	str("WGSUI_SMTP_PASSWORD_FILE", &c.SMTP.PasswordFile)
	str("WGSUI_SMTP_FROM", &c.SMTP.From)
	str("WGSUI_SMTP_FROM_NAME", &c.SMTP.FromName)
	str("WGSUI_SMTP_SECURITY", &c.SMTP.Security)
	str("WGSUI_SMTP_CA_FILE", &c.SMTP.CAFile)
	str("WGSUI_BACKUP_PASSPHRASE", &c.Backup.Passphrase)
	str("WGSUI_BACKUP_PASSPHRASE_FILE", &c.Backup.PassphraseFile)
	str("WGSUI_BACKUP_DIR", &c.Backup.Dir)
	integer("WGSUI_BACKUP_KEEP", &c.Backup.Keep)
	dur("WGSUI_BACKUP_INTERVAL", &c.Backup.Interval)
	str("WGSUI_AUDIT_FORWARD", &c.Audit.Forward)
	str("WGSUI_AUDIT_FORWARD_CA_FILE", &c.Audit.CAFile)
	boolean("WGSUI_ALERTS_ALLOW_PRIVATE_WEBHOOKS", &c.Alerts.AllowPrivateWebhooks)
	str("WGSUI_CLUSTER_MODE", &c.Cluster.Mode)
	str("WGSUI_CLUSTER_LISTEN", &c.Cluster.Listen)
	str("WGSUI_CLUSTER_ADDRESS", &c.Cluster.Address)
	str("WGSUI_CLUSTER_MAIN", &c.Cluster.Main)
	str("WGSUI_CLUSTER_JOIN_TOKEN", &c.Cluster.JoinToken)
	str("WGSUI_CLUSTER_JOIN_TOKEN_FILE", &c.Cluster.JoinTokenFile)
	str("WGSUI_ADMIN_USERNAME", &c.Bootstrap.AdminUsername)
	str("WGSUI_ADMIN_PASSWORD", &c.Bootstrap.AdminPassword)
	str("WGSUI_ADMIN_PASSWORD_FILE", &c.Bootstrap.AdminPasswordFile)
	str("WGSUI_ENDPOINT", &c.Bootstrap.Endpoint)

	// Provider secrets: WGSUI_OAUTH_<ID>_CLIENT_SECRET (ID upper-cased, dashes
	// replaced by underscores) and WGSUI_OAUTH_<ID>_CLIENT_ID.
	for i := range c.Auth.Providers {
		p := &c.Auth.Providers[i]
		key := strings.ToUpper(strings.ReplaceAll(p.ID, "-", "_"))
		str("WGSUI_OAUTH_"+key+"_CLIENT_ID", &p.ClientID)
		str("WGSUI_OAUTH_"+key+"_CLIENT_SECRET", &p.ClientSecret)
		str("WGSUI_OAUTH_"+key+"_CLIENT_SECRET_FILE", &p.ClientSecretFile)
	}
	if u := unknownEnv(os.Environ(), known); len(u) > 0 {
		c.warn("environment variables that are no settings are ignored: %s", strings.Join(u, ", "))
	}
	return errors.Join(errs...)
}

// unknownEnv returns the names in env that look like settings and are not in
// known, such as misspelt ones.
func unknownEnv(env []string, known map[string]bool) []string {
	var names, services []string
	for _, v := range env {
		name, _, _ := strings.Cut(v, "=")
		if s, ok := strings.CutSuffix(name, "_SERVICE_HOST"); ok {
			services = append(services, s) // Kubernetes tells the addresses of its services
		}
		if strings.HasPrefix(name, "WGSUI_") && !known[name] && !slices.Contains(otherEnv, name) && !strings.HasPrefix(name, "WGSUI_TEST_") {
			names = append(names, name)
		}
	}
	names = slices.DeleteFunc(names, func(name string) bool {
		return slices.ContainsFunc(services, func(s string) bool {
			return strings.HasPrefix(name, s+"_SERVICE_") || name == s+"_PORT" || strings.HasPrefix(name, s+"_PORT_")
		})
	})
	slices.Sort(names)
	return names
}

// WorkerStateFile is the file in the data directory that a worker has once it
// joined.
const WorkerStateFile = "worker.state"

func (c *Config) resolveFiles() error {
	read := func(path string, dst *string) error {
		if path == "" {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("config: %w", err)
		}
		*dst = strings.TrimSpace(string(b))
		return nil
	}
	err := read(c.SecretKeyFile, &c.SecretKey)
	if err == nil && c.SecretKeyFile != "" && c.SecretKey == "" {
		err = fmt.Errorf("config: %s is empty", c.SecretKeyFile)
	}
	if err != nil && c.Worker() {
		c.SecretKeyErr = err
	} else if err != nil {
		return err
	}
	if err := read(c.Database.DSNFile, &c.Database.DSN); err != nil {
		return err
	}
	if err := read(c.Metrics.TokenFile, &c.Metrics.Token); err != nil {
		return err
	}
	if err := read(c.Bootstrap.AdminPasswordFile, &c.Bootstrap.AdminPassword); errors.Is(err, fs.ErrNotExist) {
		c.Bootstrap.PasswordMissing = err // it is spent once there is an account
	} else if err != nil {
		return err
	}
	if err := read(c.SMTP.PasswordFile, &c.SMTP.Password); err != nil {
		return err
	}
	if err := read(c.Cluster.JoinTokenFile, &c.Cluster.JoinToken); err != nil {
		// A token is spent once it was used, so its file may be deleted. A
		// worker that did not start would leave the clients of its last run
		// connected.
		_, serr := os.Stat(filepath.Join(c.DataDir, WorkerStateFile))
		if !c.Worker() || !errors.Is(err, fs.ErrNotExist) || serr != nil {
			return err
		}
		c.Cluster.JoinTokenGone = true
	}
	if c.Backup.PassphraseFile != "" {
		// Spaces may be part of a passphrase: drop only the line break.
		p, err := ReadFirstLine(c.Backup.PassphraseFile)
		if err != nil {
			return fmt.Errorf("config: %w", err)
		}
		c.Backup.Passphrase = p
	}
	for i := range c.Auth.Providers {
		if err := read(c.Auth.Providers[i].ClientSecretFile, &c.Auth.Providers[i].ClientSecret); err != nil {
			return err
		}
	}
	return nil
}

var (
	ifaceRe    = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)
	providerRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
)

// ReadFirstLine reads a file up to its first line break (LF or CRLF).
func ReadFirstLine(path string) (string, error) {
	var r io.Reader
	if path == "-" {
		r = os.Stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, 64<<10))
	if err != nil {
		return "", err
	}
	line, _, _ := strings.Cut(string(b), "\n")
	return strings.TrimSuffix(line, "\r"), nil
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*\.?$`)

// ValidHostPort reports whether s is host:port with a hostname or an IP
// address (IPv6 in brackets) and a port from 1 to 65535. With emptyHost the
// host may be left out (":5001", to listen on every address).
func ValidHostPort(s string, emptyHost bool) bool {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return false
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != port {
		return false
	}
	if host == "" {
		return emptyHost
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	return len(host) <= 253 && hostRe.MatchString(host)
}

// ValidInterfaceName reports whether s is a safe Linux interface name.
func ValidInterfaceName(s string) bool { return ifaceRe.MatchString(s) && s != "." && s != ".." }

// Validate checks the configuration for errors and fills derived values.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf("config: "+format, a...)) }

	if c.BaseURL != "" {
		u, err := url.Parse(c.BaseURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			add("base_url must be an absolute http(s) URL")
		} else {
			c.BaseURL = strings.TrimRight(u.String(), "/")
		}
	}
	switch c.TLS.Mode {
	case "", "none":
		c.TLS.Mode = "none"
	case "file":
		if c.TLS.CertFile == "" || c.TLS.KeyFile == "" {
			add("tls.mode=file requires cert_file and key_file")
		}
	case "acme":
		if len(c.TLS.ACMEDomains) == 0 {
			add("tls.mode=acme requires acme_domains")
		}
		if c.TLS.ACMECache == "" {
			c.TLS.ACMECache = c.DataDir + "/acme"
		}
	default:
		add("tls.mode must be none, file or acme")
	}
	switch c.Database.Driver {
	case "sqlite", "":
		c.Database.Driver = "sqlite"
	case "mysql", "postgres":
		if c.Database.DSN == "" {
			add("database.dsn is required for %s", c.Database.Driver)
		}
	default:
		add("database.driver must be sqlite, mysql or postgres")
	}
	if c.Session.IdleTimeout < time.Minute || c.Session.AbsoluteTimeout < c.Session.IdleTimeout {
		add("session timeouts are invalid (idle >= 1m, absolute >= idle)")
	}
	if !ValidInterfaceName(c.WireGuard.Interface) {
		add("wireguard.interface %q is not a valid interface name", c.WireGuard.Interface)
	}
	switch l := strings.ToLower(c.LogLevel); l {
	case "debug", "info", "warn", "error", "":
	case "warning":
		c.LogLevel = "warn"
	default:
		c.warn("log_level must be debug, info, warn or error: info is used")
	}
	switch c.WireGuard.Implementation {
	case "wireguard", "amneziawg", "mock":
	default:
		add("wireguard.implementation must be wireguard, amneziawg or mock")
	}
	if c.WireGuard.StatsInterval < time.Second {
		c.warn("wireguard.stats_interval is less than 1s: 10s is used")
		c.WireGuard.StatsInterval = 10 * time.Second
	}
	switch c.Firewall.Backend {
	case "auto", "iptables", "nftables", "none":
	default:
		add("firewall.backend must be auto, iptables, nftables or none")
	}
	if c.Firewall.WANInterface != "" && !ValidInterfaceName(c.Firewall.WANInterface) {
		add("firewall.wan_interface is not a valid interface name")
	}
	if c.Auth.LoginRateLimit <= 0 {
		c.warn("auth.login_rate_limit must be at least 1: 10 is used")
		c.Auth.LoginRateLimit = 10
	}
	if c.Auth.LockoutThreshold <= 0 {
		c.warn("auth.lockout_threshold must be at least 1: 5 is used")
		c.Auth.LockoutThreshold = 5
	}
	seen := map[string]bool{}
	for i := range c.Auth.Providers {
		p := &c.Auth.Providers[i]
		if !providerRe.MatchString(p.ID) {
			add("auth.providers[%d].id must match %s", i, providerRe)
		}
		if seen[p.ID] {
			add("auth.providers: duplicate id %q", p.ID)
		}
		seen[p.ID] = true
		switch p.Type {
		case "google", "github":
		case "oidc":
			if p.IssuerURL == "" {
				add("auth.providers[%s]: issuer_url is required for oidc", p.ID)
			} else if u, err := url.Parse(p.IssuerURL); err != nil || u.Scheme != "https" {
				add("auth.providers[%s]: issuer_url must be an https URL", p.ID)
			}
		default:
			add("auth.providers[%s]: type must be google, github or oidc", p.ID)
		}
		if p.ClientID == "" || p.ClientSecret == "" {
			add("auth.providers[%s]: client_id and client_secret are required", p.ID)
		}
		if p.DefaultRole == "" {
			p.DefaultRole = "user"
		}
		if p.GroupsClaim == "" {
			p.GroupsClaim = "groups"
		}
		if p.DisplayName == "" {
			p.DisplayName = p.ID
		}
		if len(p.AllowedEmails) == 0 && len(p.AllowedDomains) == 0 && len(p.RoleMappings) == 0 && len(p.GroupMappings) == 0 && len(p.AllowedOrgs) == 0 {
			add("auth.providers[%s]: an allowlist (allowed_emails, allowed_domains, allowed_orgs or claim mappings) is required", p.ID)
		}
		// Entries are normalized like the addresses they are compared
		// with. One that lower-casing would turn into another mailbox's or
		// domain's spelling ("fİntech.example" into "fintech.example") is
		// refused rather than allowing someone else.
		for j, e := range p.AllowedEmails {
			if n, ok := mail.NormalizeAddress(e); ok {
				p.AllowedEmails[j] = n
			} else {
				add("auth.providers[%s]: allowed_emails entry %q does not compare safely", p.ID, e)
			}
		}
		for j, d := range p.AllowedDomains {
			if n, ok := mail.NormalizeDomain(strings.TrimPrefix(strings.TrimSpace(d), "@")); ok {
				p.AllowedDomains[j] = n
			} else {
				add("auth.providers[%s]: allowed_domains entry %q does not compare safely", p.ID, d)
			}
		}
	}
	if len(c.Auth.Providers) > 0 && c.BaseURL == "" {
		add("base_url is required when OAuth/OIDC providers are configured")
	}
	if !c.Auth.LocalLogin && len(c.Auth.Providers) == 0 {
		add("auth: local login is disabled and no providers are configured; nobody could sign in")
	}
	if c.Metrics.Enabled && c.Metrics.Token == "" && !c.Metrics.AllowUnauthenticated {
		add("metrics.enabled requires metrics.token (or allow_unauthenticated: true)")
	}
	if c.Metrics.Token != "" && len(c.Metrics.Token) < 16 {
		add("metrics.token must be at least 16 characters")
	}
	if c.Metrics.Token == "generate-with-openssl-rand-hex-24" { // of .env.example before 0.11.2
		add("metrics.token is the text of an example, which anyone can read: generate one with `openssl rand -hex 24`")
	}
	c.SMTP.Host = strings.TrimSpace(c.SMTP.Host)
	c.SMTP.From = strings.TrimSpace(c.SMTP.From)
	switch c.SMTP.Security {
	case "", "starttls", "tls", "none":
	default:
		add("smtp.security must be starttls, tls or none")
	}
	if c.SMTP.Host != "" && !mail.ValidHost(c.SMTP.Host) {
		add("smtp.host must be a hostname or IP address")
	}
	if c.SMTP.From != "" && !mail.ValidAddress(c.SMTP.From) {
		add("smtp.from must be a plain email address")
	}
	if c.SMTP.Security == "none" && c.SMTP.Host != "" && !mail.IsLoopback(c.SMTP.Host) {
		add("smtp.security none is only allowed with a loopback host; use starttls or tls")
	}
	if c.SMTP.Port < 0 || c.SMTP.Port > 65535 {
		add("smtp.port must be between 1 and 65535")
	}
	if strings.ContainsAny(c.SMTP.Host+c.SMTP.From+c.SMTP.FromName+c.SMTP.Username+c.SMTP.Password, "\r\n") {
		add("smtp settings must not contain line breaks")
	}
	if p := c.Backup.Passphrase; p != "" {
		if n := utf8.RuneCountInString(p); !utf8.ValidString(p) || n < MinBackupPassphrase || n > MaxBackupPassphrase {
			add("backup.passphrase must be %d to %d characters", MinBackupPassphrase, MaxBackupPassphrase)
		}
	}
	if c.Backup.Dir == "" {
		c.Backup.Dir = filepath.Join(c.DataDir, "backups")
	}
	if c.Backup.Keep < 1 || c.Backup.Keep > 1000 {
		add("backup.keep must be between 1 and 1000")
	}
	if c.Backup.Interval < time.Hour {
		add("backup.interval must be at least 1h")
	}
	if c.Audit.Forward = strings.TrimSpace(c.Audit.Forward); c.Audit.Forward != "" {
		if t, err := ParseAuditTarget(c.Audit.Forward); err != nil {
			add("audit.forward %v", err)
		} else if c.Audit.CAFile != "" && t.Scheme != "tls" {
			add("audit.ca_file needs a tls:// audit.forward")
		}
	}
	switch c.Cluster.Mode {
	case "", ModeStandalone:
		c.Cluster.Mode = ModeStandalone
	case ModeMain, ModeWorker:
	default:
		add("cluster.mode must be standalone, main or worker")
	}
	if c.Cluster.Mode == ModeMain {
		if !ValidHostPort(c.Cluster.Listen, true) {
			add("cluster.listen must be [host]:port")
		}
		if c.Cluster.Address != "" && !ValidHostPort(c.Cluster.Address, false) {
			add("cluster.address must be host:port")
		}
		_, web, _ := net.SplitHostPort(c.Listen)
		if _, port, err := net.SplitHostPort(c.Cluster.Listen); err == nil && port == web {
			add("cluster.listen must use another port than listen")
		}
	}
	if c.Cluster.Mode == ModeWorker {
		if c.Cluster.Main != "" && !ValidHostPort(c.Cluster.Main, false) {
			add("cluster.main must be host:port")
		}
		if c.Cluster.JoinToken != "" && len(c.Cluster.JoinToken) > 8192 {
			add("cluster.join_token is too long")
		}
	}
	c.trustedPrefixes, c.trustedZoned = nil, nil
	for _, s := range c.TrustedProxies {
		// An address with a zone is a proxy on one interface, as only a
		// link-local address needs: it is kept with its zone.
		if strings.Contains(s, "%") {
			a, err := netip.ParseAddr(strings.TrimSpace(s))
			if err != nil || !a.Is6() || a.Is4In6() || !a.IsLinkLocalUnicast() || !validZone(a.Zone()) {
				add("trusted_proxies: %q: an interface (%%name) is allowed only on a single IPv6 link-local address, such as fe80::1%%eth0", s)
				continue
			}
			c.trustedZoned = append(c.trustedZoned, a)
			continue
		}
		p, err := parsePrefixOrAddr(s)
		if err != nil {
			add("trusted_proxies: %q: %v", s, err)
			continue
		}
		c.trustedPrefixes = append(c.trustedPrefixes, p)
	}
	for _, s := range c.AdminNetworks {
		if strings.Contains(s, "%") {
			add("admin_networks: %q: an interface (%%name) is not allowed here", s)
		} else if _, err := parsePrefixOrAddr(s); err != nil {
			add("admin_networks: %q: %v", s, err)
		}
	}
	return errors.Join(errs...)
}

// TrustedProxyPrefixes returns parsed trusted proxy networks.
func (c *Config) TrustedProxyPrefixes() []netip.Prefix { return c.trustedPrefixes }

// TrustedProxyZoned returns the trusted proxies given with a zone (an
// interface), such as fe80::1%eth0.
func (c *Config) TrustedProxyZoned() []netip.Addr { return c.trustedZoned }

// TrustedProxy reports whether a sender is a trusted proxy. A sender with
// a zone, such as a link-local address, is one only with the same address
// and zone as a proxy given with one: the same address on another
// interface is another host. An IPv6 link-local address without a zone,
// as a proxy writes it in X-Forwarded-For, names no host and is never one.
func (c *Config) TrustedProxy(a netip.Addr) bool {
	if a.Zone() != "" {
		return slices.Contains(c.trustedZoned, a)
	}
	a = a.Unmap()
	if a.Is6() && a.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range c.trustedPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// validZone reports whether z can name a network interface: 1 to 15
// bytes, without '/', ':', '%' or white space.
func validZone(z string) bool {
	return len(z) > 0 && len(z) < 16 && !strings.ContainsAny(z, "/:% \t\n\r\v\f")
}

// HasTrustedProxies reports whether any trusted proxy is set.
func (c *Config) HasTrustedProxies() bool { return len(c.trustedPrefixes)+len(c.trustedZoned) > 0 }

// SecureCookies reports whether cookies should carry the Secure attribute.
func (c *Config) SecureCookies() bool {
	return c.TLS.Mode != "none" || strings.HasPrefix(c.BaseURL, "https://")
}

func parsePrefixOrAddr(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if p.Addr().Is4In6() {
			// An IPv4 network written as IPv6 (::ffff:a.b.c.d/n) is one
			// only from n = 96 on, and is the IPv4 /(n-96): addresses
			// are compared as IPv4, so as written it would match none.
			if p.Bits() < 96 {
				return netip.Prefix{}, errors.New("not an IPv4 network: write it as a.b.c.d/n")
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), nil
}

func splitList(v string) []string {
	var out []string
	for _, s := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

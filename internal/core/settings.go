package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// Settings are runtime settings editable by administrators.
type Settings struct {
	Endpoint            string   `json:"endpoint"`
	ListenPort          int      `json:"listen_port"`
	Addresses           []string `json:"addresses"`
	DNS                 []string `json:"dns"`
	MTU                 int      `json:"mtu"`
	PersistentKeepalive int      `json:"persistent_keepalive"`
	AllowedIPs          []string `json:"allowed_ips"`

	FirewallBackend string `json:"firewall_backend"`
	WANInterface    string `json:"wan_interface"`
	NAT             bool   `json:"nat"`
	ClientIsolation bool   `json:"client_isolation"`
	OpenListenPort  bool   `json:"open_listen_port"`

	Amnezia wg.Amnezia `json:"amnezia"`

	OneTimeLinkHours   int      `json:"one_time_link_hours"`
	DefaultUserQuota   int64    `json:"default_user_quota"`
	Gravatar           bool     `json:"gravatar"`
	Require2FARoles    []string `json:"require_2fa_roles"`
	AuditRetentionDays int      `json:"audit_retention_days"`

	// Email. SMTP fields set in the configuration file override these.
	SMTP                  SMTPSettings `json:"smtp"`
	InviteLinkHours       int          `json:"invite_link_hours"`
	SelfServiceReset      bool         `json:"self_service_reset"`
	SecurityNotifications bool         `json:"security_notifications"`
	ExpiryWarningDays     int          `json:"expiry_warning_days"`
}

// SMTPSettings are the SMTP fields editable in the UI. Password holds the
// password sealed with the master key; it is never shown again.
type SMTPSettings struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
	From     string `json:"from"`
	FromName string `json:"from_name"`
	Security string `json:"security"`
}

const settingsKey = "settings"

// DefaultSettings returns first-run settings.
func DefaultSettings(cfg *config.Config) Settings {
	return Settings{
		Endpoint:            cfg.Bootstrap.Endpoint,
		ListenPort:          51820,
		Addresses:           []string{"10.8.0.1/24", "fd42:42:42::1/64"},
		DNS:                 []string{"1.1.1.1", "2606:4700:4700::1111"},
		MTU:                 1420,
		PersistentKeepalive: 25,
		AllowedIPs:          []string{"0.0.0.0/0", "::/0"},
		FirewallBackend:     cfg.Firewall.Backend,
		WANInterface:        cfg.Firewall.WANInterface,
		NAT:                 true,
		OneTimeLinkHours:    24,
		DefaultUserQuota:    3,
		Gravatar:            true,
		Require2FARoles:     []string{rbac.RoleAdmin},
		AuditRetentionDays:  365,

		InviteLinkHours:       72,
		SelfServiceReset:      true,
		SecurityNotifications: true,
		ExpiryWarningDays:     3,
	}
}

// ServerNetworks parses Addresses.
func (s *Settings) ServerNetworks() []netip.Prefix {
	ps, _ := wg.ParsePrefixes(s.Addresses)
	return ps
}

// Validate checks and normalizes settings.
func (s *Settings) Validate() error {
	var errs []error
	add := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }
	s.Endpoint = strings.TrimSpace(s.Endpoint)
	if s.Endpoint != "" {
		host := s.Endpoint
		if h, _, err := splitHostPortLoose(s.Endpoint); err == nil {
			host = h
		}
		if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err != nil && !wg.ValidHostname(host) {
			add("endpoint must be a hostname or IP address")
		}
	}
	if s.ListenPort < 1 || s.ListenPort > 65535 {
		add("listen port must be between 1 and 65535")
	}
	nets, err := wg.ParsePrefixes(s.Addresses)
	if err != nil {
		add("server addresses: %v", err)
	} else if len(nets) == 0 {
		add("at least one server address (CIDR) is required")
	} else {
		v4, v6 := 0, 0
		for _, n := range nets {
			if n.Addr() == n.Masked().Addr() {
				add("server address %s must be a host address inside the network (e.g. 10.8.0.1/24)", n)
			}
			if n.Addr().Is4() {
				v4++
				if n.Bits() > 30 {
					add("IPv4 network %s is too small", n)
				}
			} else {
				v6++
				if n.Bits() > 126 {
					add("IPv6 network %s is too small", n)
				}
			}
		}
		if v4 > 1 || v6 > 1 {
			add("at most one IPv4 and one IPv6 server network are supported")
		}
		s.Addresses = wg.Strings(nets)
	}
	for _, d := range s.DNS {
		if !wg.ValidDNS(d) {
			add("invalid DNS entry %q", d)
		}
	}
	if s.MTU != 0 && (s.MTU < 1280 || s.MTU > 9000) {
		add("MTU must be 0 (automatic) or between 1280 and 9000")
	}
	if s.PersistentKeepalive < 0 || s.PersistentKeepalive > 65535 {
		add("persistent keepalive must be between 0 and 65535")
	}
	if ips, err := wg.ParsePrefixes(s.AllowedIPs); err != nil {
		add("allowed IPs: %v", err)
	} else {
		s.AllowedIPs = wg.MaskedStrings(ips)
	}
	switch s.FirewallBackend {
	case firewall.BackendAuto, firewall.BackendIPTables, firewall.BackendNFTables, firewall.BackendNone:
	default:
		add("firewall backend must be auto, iptables, nftables or none")
	}
	if s.WANInterface != "" && !config.ValidInterfaceName(s.WANInterface) {
		add("invalid WAN interface name")
	}
	if err := s.Amnezia.Validate(); err != nil {
		add("AmneziaWG: %v", err)
	}
	if s.OneTimeLinkHours < 1 || s.OneTimeLinkHours > 24*30 {
		add("one-time link lifetime must be between 1 and 720 hours")
	}
	if s.DefaultUserQuota < -1 || s.DefaultUserQuota > 10000 {
		add("default quota must be between -1 (unlimited) and 10000")
	}
	for _, r := range s.Require2FARoles {
		if !rbac.ValidRole(r) {
			add("unknown role %q", r)
		}
	}
	if s.AuditRetentionDays < 1 {
		s.AuditRetentionDays = 365
	}
	if s.InviteLinkHours < 1 || s.InviteLinkHours > 24*30 {
		add("invitation link lifetime must be between 1 and 720 hours")
	}
	if s.ExpiryWarningDays < 0 || s.ExpiryWarningDays > 90 {
		add("expiry warning must be between 0 (off) and 90 days")
	}
	return errors.Join(errs...)
}

// Requires2FA reports whether users with role must enrol in 2FA.
func (s *Settings) Requires2FA(role string) bool { return slices.Contains(s.Require2FARoles, role) }

// Settings returns the current settings.
func (svc *Service) Settings(ctx context.Context) (Settings, error) {
	raw, ok, err := svc.Store.GetSetting(ctx, settingsKey)
	if err != nil {
		return Settings{}, err
	}
	s := DefaultSettings(svc.Cfg)
	if ok {
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			return Settings{}, fmt.Errorf("core: decode settings: %w", err)
		}
	}
	return s, nil
}

// SaveSettings validates, stores and applies settings.
func (svc *Service) SaveSettings(ctx context.Context, s Settings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	// Changing server networks must not orphan existing client addresses.
	clients, err := svc.Store.ListClients(ctx, storeAll)
	if err != nil {
		return err
	}
	nets := s.ServerNetworks()
	for _, c := range clients {
		addrs, _ := wg.ParsePrefixes(c.Addresses)
		for _, a := range addrs {
			if !wg.ContainedIn(a, nets) {
				return fmt.Errorf("client %q address %s is outside the new server networks; change it first", c.Name, a)
			}
		}
	}
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := svc.Store.SetSetting(ctx, settingsKey, string(b)); err != nil {
		return err
	}
	return svc.Sync(ctx)
}

func splitHostPortLoose(s string) (string, string, error) {
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		if end < 0 {
			return "", "", errors.New("bad host")
		}
		host := s[1:end]
		rest := strings.TrimPrefix(s[end+1:], ":")
		return host, rest, nil
	}
	if strings.Count(s, ":") == 1 {
		h, p, _ := strings.Cut(s, ":")
		return h, p, nil
	}
	return s, "", nil
}

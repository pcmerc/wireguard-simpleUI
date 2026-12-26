package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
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
	// RoutedNetworks are the networks behind clients that the main server
	// sends into the VPN. Only administrators choose them: traffic of
	// every client, and of the server itself, goes to the client that has
	// one of them, or a part of it, as its routed network.
	RoutedNetworks []string `json:"routed_networks,omitempty"`

	FirewallBackend string `json:"firewall_backend"`
	WANInterface    string `json:"wan_interface"`
	NAT             bool   `json:"nat"`
	ClientIsolation bool   `json:"client_isolation"`
	OpenListenPort  bool   `json:"open_listen_port"`

	Amnezia wg.Amnezia `json:"amnezia"`

	OneTimeLinkHours int `json:"one_time_link_hours"`
	// DeviceKeysOnly keeps private keys off the server: devices make their
	// own, through a setup link or by themselves. Keys stored before stay
	// until their client gets a new one.
	DeviceKeysOnly   bool     `json:"device_keys_only"`
	DefaultUserQuota int64    `json:"default_user_quota"`
	Gravatar         bool     `json:"gravatar"`
	Require2FARoles  []string `json:"require_2fa_roles"`
	// RequirePasskeyRoles must sign in with a passkey: they must enrol
	// one, and once they have one an authenticator app code no longer
	// signs them in. It implies Require2FARoles.
	RequirePasskeyRoles []string `json:"require_passkey_roles"`
	AuditRetentionDays  int      `json:"audit_retention_days"`
	// HistoryDays is for how long it is kept when and from where clients
	// connected and what they moved; 0: it is not recorded.
	HistoryDays int `json:"history_days"`
	// UnusedDays is after how many days without a connection a client is
	// disabled (0: never), and UnusedWarnDays how long before its owner is
	// told: every client has at least these days left when it becomes known
	// that it will be disabled. UnusedFrom is since when it is that few days;
	// what was known before does not count.
	UnusedDays     int   `json:"unused_days"`
	UnusedWarnDays int   `json:"unused_warn_days"`
	UnusedFrom     int64 `json:"unused_from"`
	// BandwidthWarnPercent is how much of a limit of data has to be used
	// for the user to be told, before it is used up; 0: they are not.
	BandwidthWarnPercent int `json:"bandwidth_warn_percent"`
	// UpdateCheck lets the server ask once a day which release is the latest
	// (see checkUpdate).
	UpdateCheck bool `json:"update_check"`
	// AdminNetworks are the networks administrators may work from (none:
	// all), and with AdminNetworksOperators operators too. Elsewhere they
	// only see and unlock their own clients.
	AdminNetworks          []string `json:"admin_networks"`
	AdminNetworksOperators bool     `json:"admin_networks_operators"`

	// Email. SMTP fields set in the configuration file override these.
	SMTP                  SMTPSettings `json:"smtp"`
	InviteLinkHours       int          `json:"invite_link_hours"`
	SelfServiceReset      bool         `json:"self_service_reset"`
	SecurityNotifications bool         `json:"security_notifications"`
	ExpiryWarningDays     int          `json:"expiry_warning_days"`

	// Distributed mode. LocationName names this server's location ("" is
	// shown as the translated "Main server"); MainLocationOff stops it
	// serving clients, so it only manages the workers.
	LocationName       string `json:"location_name"`
	MainLocationOff    bool   `json:"main_location_off"`
	WorkerOfflineHours int    `json:"worker_offline_hours"`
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
		Endpoint:             cfg.Bootstrap.Endpoint,
		ListenPort:           51820,
		Addresses:            []string{"10.8.0.1/24", "fd42:42:42::1/64"},
		DNS:                  []string{"1.1.1.1", "2606:4700:4700::1111"},
		MTU:                  1420,
		PersistentKeepalive:  25,
		AllowedIPs:           []string{"0.0.0.0/0", "::/0"},
		FirewallBackend:      cfg.Firewall.Backend,
		WANInterface:         cfg.Firewall.WANInterface,
		NAT:                  true,
		OneTimeLinkHours:     24,
		DefaultUserQuota:     3,
		Gravatar:             false,
		Require2FARoles:      []string{rbac.RoleAdmin},
		AuditRetentionDays:   365,
		HistoryDays:          90,
		UnusedWarnDays:       7,
		BandwidthWarnPercent: 80,

		InviteLinkHours:       72,
		SelfServiceReset:      true,
		SecurityNotifications: true,
		ExpiryWarningDays:     3,

		WorkerOfflineHours: 24,
	}
}

// ipv6Available reports whether the host can use IPv6: the kernel has it (not
// booted with ipv6.disable=1) and it is not disabled on all interfaces.
var ipv6Available = func() bool {
	b, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6")
	return err == nil && strings.TrimSpace(string(b)) != "1"
}

// firstRunSettings returns the settings saved on first start. Without IPv6 on
// the host the IPv6 server address and DNS server are left out, because the
// interface cannot come up with them. The clients' ::/0 route is kept, so
// their IPv6 traffic still goes into the tunnel (where it is dropped) instead
// of leaking outside it.
func firstRunSettings(cfg *config.Config, ipv6 bool) Settings {
	s := DefaultSettings(cfg)
	if ipv6 {
		return s
	}
	s.Addresses = slices.DeleteFunc(s.Addresses, func(a string) bool {
		p, err := netip.ParsePrefix(a)
		return err != nil || !p.Addr().Is4()
	})
	s.DNS = slices.DeleteFunc(s.DNS, func(d string) bool {
		a, err := netip.ParseAddr(d)
		return err != nil || !a.Is4()
	})
	return s
}

// ServerNetworks parses Addresses.
func (s *Settings) ServerNetworks() []netip.Prefix {
	ps, _ := wg.ParsePrefixes(s.Addresses)
	return ps
}

// maxListEntries bounds each list of the server and location settings, as
// for clients. maxSettingsBytes bounds the stored server settings, well below
// the 65,535 bytes a MySQL TEXT column holds, so they save and restore on
// every database.
const (
	maxListEntries = 64
	// maxRoutedNetworks: each is a route of the host.
	maxRoutedNetworks = 256
	maxSettingsBytes  = 32 << 10
)

// checkListSizes reports lists longer than maxListEntries.
func checkListSizes(add func(string, ...any), lists map[string][]string) {
	for _, what := range slices.Sorted(maps.Keys(lists)) {
		if len(lists[what]) > maxListEntries {
			add("too many %s entries (at most %d)", what, maxListEntries)
		}
	}
}

// encodeSettings returns the stored form of s.
func encodeSettings(s Settings) (string, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	if len(b) > maxSettingsBytes {
		return "", fmt.Errorf("the settings are too large to store (%d bytes, at most %d)", len(b), maxSettingsBytes)
	}
	return string(b), nil
}

// Validate checks and normalizes settings.
func (s *Settings) Validate() error {
	var errs []error
	add := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }
	checkListSizes(add, map[string][]string{"server address": s.Addresses, "DNS": s.DNS, "allowed IPs": s.AllowedIPs, "administration network": s.AdminNetworks})
	s.Endpoint = strings.TrimSpace(s.Endpoint)
	if s.Endpoint != "" && !wg.ValidEndpoint(s.Endpoint) {
		add("endpoint must be a hostname or IP address, optionally with :port (IPv6 in brackets)")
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
	for i, d := range s.DNS {
		d = strings.TrimSpace(d)
		s.DNS[i] = d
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
	if routed, err := wg.ParsePrefixes(s.RoutedNetworks); err != nil {
		add("networks behind clients: %v", err)
	} else {
		if len(routed) > maxRoutedNetworks {
			add("too many networks behind clients (at most %d)", maxRoutedNetworks)
		}
		for _, n := range routed {
			if !wg.Routable(n) {
				add("the network %s behind clients is too large (at most /8, or /7 for IPv6)", n.Masked())
			}
		}
		if a, b, ok := wg.Overlaps(routed, nets); ok {
			add("the network %s behind clients overlaps the VPN network %s", a.Masked(), b.Masked())
		}
		s.RoutedNetworks = wg.MaskedStrings(outermost(routed))
	}
	if nets, err := wg.ParsePrefixes(s.AdminNetworks); err != nil {
		add("networks for administration: %v", err)
	} else {
		s.AdminNetworks = wg.MaskedStrings(nets)
	}
	switch s.FirewallBackend {
	case firewall.BackendAuto, firewall.BackendIPTables, firewall.BackendNFTables, firewall.BackendNone:
	default:
		add("firewall backend must be auto, iptables, nftables or none")
	}
	if s.FirewallBackend == firewall.BackendNone && s.ClientIsolation {
		add("client isolation needs a firewall backend; choose auto, iptables or nftables")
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
	slices.Sort(s.Require2FARoles)
	s.Require2FARoles = slices.Compact(s.Require2FARoles)
	for _, r := range s.RequirePasskeyRoles {
		if !rbac.ValidRole(r) {
			add("unknown role %q", r)
		}
	}
	slices.Sort(s.RequirePasskeyRoles)
	s.RequirePasskeyRoles = slices.Compact(s.RequirePasskeyRoles)
	if s.AuditRetentionDays < 1 {
		s.AuditRetentionDays = 365
	}
	s.AuditRetentionDays = min(s.AuditRetentionDays, maxAuditRetention)
	if s.HistoryDays < 0 || s.HistoryDays > store.MaxHistoryDays {
		add("the history of connections must be kept between 0 (off) and %d days", store.MaxHistoryDays)
	}
	switch {
	case s.UnusedDays == 0:
	case s.UnusedDays < MinUnusedDays || s.UnusedDays > store.MaxUnusedDays:
		add("unused clients must be disabled after %d to %d days, or never (0)", MinUnusedDays, store.MaxUnusedDays)
	case s.HistoryDays == 0:
		add("disabling unused clients needs the history of connections; keep it for at least a day")
	case s.UnusedWarnDays >= s.UnusedDays:
		add("the warning before an unused client is disabled must be shorter than the time after which it is")
	}
	if s.BandwidthWarnPercent < 0 || s.BandwidthWarnPercent > 99 {
		add("the warning before data is used up must be between 0 (off) and 99 percent")
	}
	if s.UnusedWarnDays < 0 || s.UnusedWarnDays > 90 {
		add("the warning before an unused client is disabled must be between 0 (off) and 90 days")
	}
	if s.InviteLinkHours < 1 || s.InviteLinkHours > 24*30 {
		add("invitation link lifetime must be between 1 and 720 hours")
	}
	if s.ExpiryWarningDays < 0 || s.ExpiryWarningDays > 90 {
		add("expiry warning must be between 0 (off) and 90 days")
	}
	if name, ok := CleanText(s.LocationName, MaxLocationName); !ok {
		add("the location name is too long or has control characters")
	} else {
		s.LocationName = name
	}
	if s.WorkerOfflineHours < 1 || s.WorkerOfflineHours > 24*30 {
		add("the time workers keep going without the main server must be between 1 and 720 hours")
	}
	return errors.Join(errs...)
}

// Requires2FA reports whether users with role must enrol in 2FA: a role
// that must use passkeys must too.
func (s *Settings) Requires2FA(role string) bool {
	return slices.Contains(s.Require2FARoles, role) || s.RequiresPasskey(role)
}

// RequiresPasskey reports whether users with role must sign in with a
// passkey.
func (s *Settings) RequiresPasskey(role string) bool {
	return slices.Contains(s.RequirePasskeyRoles, role)
}

// Settings returns the current settings.
func (svc *Service) Settings(ctx context.Context) (Settings, error) {
	raw, ok, err := svc.Store.GetSetting(ctx, settingsKey)
	if err != nil {
		return Settings{}, err
	}
	return decodeSettings(svc.Cfg, raw, ok)
}

// decodeSettings returns the settings as they are stored (ok), over the
// defaults.
func decodeSettings(cfg *config.Config, raw string, ok bool) (Settings, error) {
	s := DefaultSettings(cfg)
	if ok {
		if err := json.Unmarshal([]byte(raw), &s); err != nil {
			return Settings{}, fmt.Errorf("core: decode settings: %w", err)
		}
	}
	return s, nil
}

// UpdateSettings stores the settings as change makes them and returns them
// as they were and are. They are read and written in one step: nothing that
// is saved at the same time is lost, also not by another server that uses the
// database, for which change can be called again with what that one saved,
// and whoever stores a key decides by the settings as they are then (see
// storeKeys). When it returns an error,
// nothing was stored; a *ValidationError says that they are not valid. They
// are not applied until Sync.
func (svc *Service) UpdateSettings(ctx context.Context, change func(*Settings) error) (before, after Settings, err error) {
	return svc.saveSettings(ctx, change, nil)
}

// saveSettings is UpdateSettings. With mainGroups it also stores the groups
// that may use the main server's location, in one transaction.
func (svc *Service) saveSettings(ctx context.Context, change func(*Settings) error, mainGroups *store.MainGroups) (before, after Settings, err error) {
	svc.syncMu.Lock()
	defer svc.syncMu.Unlock()
	for range 5 {
		before, after, err = svc.updateSettings(ctx, change, mainGroups)
		if !errors.Is(err, store.ErrChanged) {
			break
		}
	}
	return before, after, err
}

func (svc *Service) updateSettings(ctx context.Context, change func(*Settings) error, mainGroups *store.MainGroups) (before, after Settings, err error) {
	raw, had, err := svc.Store.GetSetting(ctx, settingsKey)
	if err != nil {
		return before, before, err
	}
	if before, err = decodeSettings(svc.Cfg, raw, had); err != nil {
		return before, before, err
	}
	if after, err = decodeSettings(svc.Cfg, raw, had); err != nil { // sharing nothing
		return before, before, err
	}
	if err := change(&after); err != nil {
		return before, after, err
	}
	if after.UnusedDays > 0 && (before.UnusedDays == 0 || after.UnusedDays < before.UnusedDays) {
		after.UnusedFrom = time.Now().Unix()
	}
	if err := after.Validate(); err != nil {
		return before, after, &ValidationError{Errs: []string{err.Error()}}
	}
	if after.HistoryDays == 0 && before.HistoryDays > 0 {
		if has, err := svc.Store.HasDataLimits(ctx); err != nil {
			return before, after, err
		} else if has {
			return before, after, &ValidationError{Errs: []string{"bandwidth.err_history_off"}}
		}
	}
	b, err := encodeSettings(after)
	if err != nil {
		return before, after, &ValidationError{Errs: []string{err.Error()}}
	}
	var check func([]*store.Client) error
	if !slices.Equal(before.Addresses, after.Addresses) {
		nets := after.ServerNetworks()
		for _, n := range nets {
			// Not one from before that changes nothing: it is in use.
			if !wg.Routable(n) && !slices.Contains(before.Addresses, n.String()) {
				return before, after, &ValidationError{Errs: []string{fmt.Sprintf("server network %s is too large (at most /8, or /7 for IPv6)", n.Masked())}}
			}
		}
		check = func(clients []*store.Client) error { return checkServerNetworks(nets, clients) }
	}
	return before, after, svc.Store.ReplaceSetting(ctx, settingsKey, raw, had, b, mainGroups, check)
}

// checkServerNetworks refuses networks of the server that leave clients
// without their addresses, or that take those routed to one, and an address of
// the server that a client has: it could not reach anything any more.
func checkServerNetworks(nets []netip.Prefix, clients []*store.Client) error {
	for _, c := range clients {
		addrs, _ := wg.ParsePrefixes(c.Addresses)
		for _, a := range addrs {
			if !wg.ContainedIn(a, nets) {
				return &ValidationError{Errs: []string{fmt.Sprintf("client %q address %s is outside the new server networks; change it first", c.Name, a)}}
			}
			for _, n := range nets {
				if a.Contains(n.Addr()) {
					return &ValidationError{Errs: []string{fmt.Sprintf("client %q has the new server address %s; change it first", c.Name, n.Addr())}}
				}
			}
		}
		routed, _ := wg.ParsePrefixes(c.RoutedIPs)
		if r, n, ok := wg.Overlaps(routed, nets); ok {
			return &ValidationError{Errs: []string{fmt.Sprintf("network %s, which is routed to client %q, overlaps the new server network %s; change it first", r, c.Name, n.Masked())}}
		}
	}
	return nil
}

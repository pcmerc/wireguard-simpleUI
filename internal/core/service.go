// Package core contains the application services shared by the web layer:
// settings, WireGuard and firewall synchronisation, client lifecycle,
// configuration rendering, auditing and background jobs.
package core

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/i18n"
	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

var storeAll = store.ClientScope{All: true}

// Service wires the application together.
type Service struct {
	Cfg       *config.Config
	Store     *store.Store
	Box       *secure.Box
	Device    wg.Device
	Collector *wg.Collector
	Firewall  *firewall.Manager
	Log       *slog.Logger
	// Mailer sends email; nil disables email entirely.
	Mailer *mail.Mailer
	// I18n translates emails.
	I18n *i18n.Bundle
	// Master is the master secret key, which backups hold.
	Master []byte
	// Version is the version of this program.
	Version string

	backups backupState

	caOnce sync.Once
	caPool *x509.CertPool
	caErr  error

	syncMu sync.Mutex
	lastUp string
	// fwApplied is the last firewall spec that was applied successfully
	// (guarded by syncMu).
	fwApplied *firewall.Spec
	statusMu  sync.RWMutex
	wgErr     error
	syncedAt  time.Time
}

const (
	settingServerPrivate = "server_private_key"
	settingServerPublic  = "server_public_key"
)

// Init prepares first-run state: server keys, settings and the bootstrap
// administrator.
func (svc *Service) Init(ctx context.Context) error {
	if _, ok, err := svc.Store.GetSetting(ctx, settingServerPrivate); err != nil {
		return err
	} else if !ok {
		kp, err := wg.GenerateKeyPair()
		if err != nil {
			return err
		}
		sealed, err := svc.Box.SealString(kp.Private, "server:private_key")
		if err != nil {
			return err
		}
		if err := svc.Store.SetSetting(ctx, settingServerPrivate, sealed); err != nil {
			return err
		}
		if err := svc.Store.SetSetting(ctx, settingServerPublic, kp.Public); err != nil {
			return err
		}
		svc.Log.Info("generated WireGuard server key pair", "public_key", kp.Public)
	}
	// Verify the master key can decrypt the server key; refuse to run with
	// the wrong key rather than silently generating new secrets.
	if _, err := svc.serverPrivateKey(ctx); err != nil {
		return fmt.Errorf("core: cannot decrypt server key; is the secret key correct? %w", err)
	}
	if _, ok, err := svc.Store.GetSetting(ctx, settingsKey); err != nil {
		return err
	} else if !ok {
		ipv6 := svc.Cfg.WireGuard.Implementation == "mock" || ipv6Available()
		if !ipv6 {
			svc.Log.Warn("IPv6 is disabled on this host; using IPv4-only server addresses and DNS")
		}
		s := firstRunSettings(svc.Cfg, ipv6)
		if err := s.Validate(); err != nil {
			return err
		}
		if err := svc.SaveSettingsRaw(ctx, s); err != nil {
			return err
		}
	}
	return svc.bootstrapAdmin(ctx)
}

// SaveSettingsRaw stores settings without applying them.
func (svc *Service) SaveSettingsRaw(ctx context.Context, s Settings) error {
	b, err := jsonMarshal(s)
	if err != nil {
		return err
	}
	return svc.Store.SetSetting(ctx, settingsKey, string(b))
}

func (svc *Service) bootstrapAdmin(ctx context.Context) error {
	n, err := svc.Store.CountUsers(ctx)
	if err != nil || n > 0 {
		return err
	}
	username := NormalizeUsername(svc.Cfg.Bootstrap.AdminUsername)
	if !ValidUsername(username) {
		return fmt.Errorf("core: invalid bootstrap admin username %q", svc.Cfg.Bootstrap.AdminUsername)
	}
	password := svc.Cfg.Bootstrap.AdminPassword
	generated := password == ""
	if generated {
		password = auth.GeneratePassword()
	} else if err := auth.CheckPasswordPolicy(password, username); err != nil {
		return fmt.Errorf("core: bootstrap admin password does not meet the policy (min %d chars, 3 character classes): %v", auth.MinPasswordLength, err)
	}
	hash, err := auth.HashPassword(ctx, password)
	if err != nil {
		return err
	}
	u := &store.User{
		Username: username, DisplayName: "Administrator", PasswordHash: hash, Role: rbac.RoleAdmin,
		MustChangePassword: true, ClientQuota: -1, Language: "",
	}
	if err := svc.Store.CreateUser(ctx, u); err != nil {
		return err
	}
	svc.Audit(ctx, nil, "", "user.bootstrap", username, "initial administrator created")
	if generated {
		// Written to stderr only once; the password must be changed at first login.
		fmt.Fprintf(os.Stderr, "\n================================================================\n"+
			" wireguard-simpleUI initial administrator\n   username: %s\n   password: %s\n"+
			" You will be asked to change this password at first login.\n"+
			"================================================================\n\n", username, password)
	}
	return nil
}

func (svc *Service) serverPrivateKey(ctx context.Context) (string, error) {
	sealed, ok, err := svc.Store.GetSetting(ctx, settingServerPrivate)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", errors.New("core: server key missing")
	}
	return svc.Box.OpenString(sealed, "server:private_key")
}

// ServerPublicKey returns the server public key.
func (svc *Service) ServerPublicKey(ctx context.Context) (string, error) {
	v, _, err := svc.Store.GetSetting(ctx, settingServerPublic)
	return v, err
}

// Sync brings the WireGuard device and firewall in line with the database.
func (svc *Service) Sync(ctx context.Context) error {
	svc.syncMu.Lock()
	defer svc.syncMu.Unlock()
	err := svc.sync(ctx)
	svc.statusMu.Lock()
	svc.wgErr = err
	svc.syncedAt = time.Now()
	svc.statusMu.Unlock()
	if err != nil {
		svc.Log.Error("synchronising WireGuard failed", "err", err)
	}
	return err
}

// Status returns the result of the last synchronisation.
func (svc *Service) Status() (time.Time, error) {
	svc.statusMu.RLock()
	defer svc.statusMu.RUnlock()
	return svc.syncedAt, svc.wgErr
}

func (svc *Service) sync(ctx context.Context) error {
	s, err := svc.Settings(ctx)
	if err != nil {
		return err
	}
	priv, err := svc.serverPrivateKey(ctx)
	if err != nil {
		return err
	}
	nets := s.ServerNetworks()
	upKey := fmt.Sprint(s.Addresses, s.MTU)
	if upKey != svc.lastUp {
		if err := svc.Device.Up(ctx, nets, s.MTU); err != nil {
			return fmt.Errorf("bring up interface: %w", err)
		}
		svc.lastUp = upKey
	}
	clients, err := svc.Store.ListClients(ctx, storeAll)
	if err != nil {
		return err
	}
	devCfg := wg.DeviceConfig{PrivateKey: priv, ListenPort: s.ListenPort}
	if svc.Cfg.WireGuard.Implementation == "amneziawg" {
		a := s.Amnezia
		devCfg.Amnezia = &a
	}
	spec := &firewall.Spec{
		Interface:       svc.Device.Name(),
		ListenPort:      s.ListenPort,
		Networks:        maskAll(nets),
		NAT:             s.NAT,
		WANInterface:    s.WANInterface,
		ClientIsolation: s.ClientIsolation,
		OpenListenPort:  s.OpenListenPort,
	}
	nowT := time.Now()
	var peerIDs []string // client ID of each devCfg.Peers entry
	for _, c := range clients {
		if !c.Enabled || c.Expired(nowT) {
			continue
		}
		addrs, err := wg.ParsePrefixes(c.Addresses)
		if err != nil {
			svc.Log.Warn("skipping client with invalid address", "client", c.ID, "err", err)
			continue
		}
		routed, _ := wg.ParsePrefixes(c.RoutedIPs)
		peer := wg.ServerPeer{PublicKey: c.PublicKey, AllowedIPs: append(append([]netip.Prefix{}, addrs...), routed...)}
		if c.PresharedKey != "" {
			psk, err := svc.Box.OpenString(c.PresharedKey, aadPSK(c.ID))
			if err != nil {
				svc.Log.Error("cannot decrypt preshared key; skipping client", "client", c.ID)
				continue
			}
			peer.PresharedKey = psk
		}
		devCfg.Peers = append(devCfg.Peers, peer)
		peerIDs = append(peerIDs, c.ID)
		fc := firewall.Client{ID: c.ID, Sources: peer.AllowedIPs, Filter: c.FilterEnabled}
		if c.FilterEnabled {
			dns := c.DNS
			if len(dns) == 0 {
				dns = s.DNS
			}
			fc.HostDNS = hostResolvers(dns, nets)
			for _, r := range c.FilterRules {
				rule, err := firewall.ParseRule(r)
				if err == nil {
					fc.Allow = append(fc.Allow, rule)
				}
			}
		}
		spec.Clients = append(spec.Clients, fc)
	}
	// The firewall goes first and fails closed: a peer only goes live once
	// the rules that restrict it are in place. If the firewall cannot be
	// applied, peers whose rules are not already active are left out, so
	// they are disconnected rather than unrestricted.
	fwErr := svc.Firewall.Apply(ctx, s.FirewallBackend, spec)
	if fwErr == nil {
		svc.fwApplied = spec
	} else {
		devCfg.Peers = safePeers(devCfg.Peers, peerIDs, spec, svc.fwApplied)
	}
	if err := svc.Device.Sync(ctx, devCfg); err != nil {
		return fmt.Errorf("apply WireGuard configuration: %w", err)
	}
	if fwErr != nil {
		return fmt.Errorf("apply firewall (clients whose rules are not active were disconnected): %w", fwErr)
	}
	return nil
}

// safePeers returns the peers that are safe to keep while the firewall spec
// want could not be applied: those whose rules are identical in the last
// applied spec (still active), and unfiltered peers when isolation is off,
// which need no rule at all.
func safePeers(peers []wg.ServerPeer, ids []string, want, applied *firewall.Spec) []wg.ServerPeer {
	active := map[string]firewall.Client{}
	if applied != nil && (applied.ClientIsolation || !want.ClientIsolation) {
		for _, c := range applied.Clients {
			active[c.ID] = c
		}
	}
	wantByID := map[string]firewall.Client{}
	for _, c := range want.Clients {
		wantByID[c.ID] = c
	}
	var out []wg.ServerPeer
	for i, p := range peers {
		c := wantByID[ids[i]]
		if old, ok := active[c.ID]; (ok && old.Equal(c)) || (!c.Filter && !want.ClientIsolation) {
			out = append(out, p)
		}
	}
	return out
}

// hostResolvers returns the DNS entries that are addresses of the server
// itself on the tunnel, which a filtered client must still reach.
func hostResolvers(dns []string, nets []netip.Prefix) []netip.Addr {
	var out []netip.Addr
	for _, d := range dns {
		a, err := netip.ParseAddr(d)
		if err != nil {
			continue
		}
		for _, n := range nets {
			if n.Addr() == a {
				out = append(out, a)
				break
			}
		}
	}
	return out
}

func maskAll(ps []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, len(ps))
	for i, p := range ps {
		out[i] = p.Masked()
	}
	return out
}

// RunBackground starts periodic jobs until ctx is cancelled.
func (svc *Service) RunBackground(ctx context.Context) {
	go svc.Collector.Run(ctx)
	if svc.Mailer != nil {
		go svc.Mailer.Run(ctx)
	}
	expiry := time.NewTicker(30 * time.Second)
	purge := time.NewTicker(time.Hour)
	resync := time.NewTicker(5 * time.Minute)
	backups := time.NewTicker(5 * time.Minute)
	defer expiry.Stop()
	defer purge.Stop()
	defer resync.Stop()
	defer backups.Stop()
	svc.purge(ctx)
	svc.scheduledBackup(ctx, time.Now())
	for {
		select {
		case <-ctx.Done():
			return
		case <-expiry.C:
			svc.expire(ctx)
		case <-purge.C:
			svc.purge(ctx)
		case <-backups.C:
			svc.scheduledBackup(ctx, time.Now())
		case <-resync.C:
			// Periodically re-assert state in case something else changed
			// the interface or firewall.
			_ = svc.Sync(ctx)
		}
	}
}

func (svc *Service) expire(ctx context.Context) {
	expired, err := svc.Store.DisableExpiredClients(ctx, time.Now().Unix())
	if err != nil {
		svc.Log.Error("expiring clients failed", "err", err)
		return
	}
	if len(expired) == 0 {
		return
	}
	for _, c := range expired {
		svc.Audit(ctx, nil, "", "client.expired", c.Name, "client disabled at expiry")
		svc.Log.Info("client expired and was disabled", "client", c.ID)
	}
	_ = svc.Sync(ctx)
}

func (svc *Service) purge(ctx context.Context) {
	t := time.Now()
	_ = svc.Store.PurgeSessions(ctx, t.Unix(), t.Add(-svc.Cfg.Session.IdleTimeout).Unix())
	_ = svc.Store.PurgeOneTimeLinks(ctx, t.Add(-24*time.Hour).Unix())
	_ = svc.Store.PurgeAccountTokens(ctx, t.Add(-24*time.Hour).Unix())
	_ = svc.Store.PurgeNotifications(ctx, t.AddDate(0, 0, -180).Unix())
	if s, err := svc.Settings(ctx); err == nil {
		_ = svc.Store.PurgeAudit(ctx, t.AddDate(0, 0, -s.AuditRetentionDays).UnixNano())
	}
	svc.expiryWarnings(ctx)
}

// Shutdown leaves the interface and the firewall rules in place: connected
// clients survive a restart of the UI, and per-client filtering keeps being
// enforced while the process is down (removing the rules while the
// interface stays up would fail open). The rules are replaced atomically on
// the next start.
func (svc *Service) Shutdown(ctx context.Context) {
	svc.Log.Info("shutting down; WireGuard interface and firewall rules are left in place")
}

// Audit records an action. actor may be nil for system actions.
func (svc *Service) Audit(ctx context.Context, actor *store.User, ip, action, target, details string) {
	e := &store.AuditEntry{Action: action, Target: target, Details: details, IP: ip, Actor: "system"}
	if actor != nil {
		e.ActorID, e.Actor = actor.ID, actor.Username
	}
	if err := svc.Store.AddAudit(ctx, e); err != nil {
		svc.Log.Error("writing audit log failed", "err", err, "action", action)
	}
	svc.Log.Info("audit", "actor", e.Actor, "action", action, "target", target, "ip", ip)
}

// forwardingSysctls are the sysctls that must be 1 for clients to reach
// anything beyond the server.
var forwardingSysctls = []string{"/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"}

// EnableIPForwarding makes sure IP forwarding is on (best effort). A sysctl
// that is already 1, for example set by Docker's `sysctls` or on the host, is
// left alone: in a container /proc/sys is read-only, so writing it would fail
// even though nothing needs to change.
func EnableIPForwarding(log *slog.Logger) { enableForwarding(log, forwardingSysctls) }

func enableForwarding(log *slog.Logger, paths []string) {
	for _, p := range paths {
		p = filepath.Clean(p)
		cur, err := os.ReadFile(p)
		switch {
		case errors.Is(err, os.ErrNotExist):
			log.Debug("forwarding sysctl not present (protocol disabled?)", "path", p)
			continue
		case err == nil && strings.TrimSpace(string(cur)) == "1":
			log.Debug("IP forwarding already enabled", "path", p)
			continue
		}
		if err := os.WriteFile(p, []byte("1\n"), 0o644); err != nil {
			log.Warn("IP forwarding is off and could not be enabled; clients can only reach the server. Set it on the host or via docker sysctls", "path", p, "err", err)
			continue
		}
		log.Info("enabled IP forwarding", "path", p)
	}
}

// NormalizeUsername lower-cases and trims a username.
func NormalizeUsername(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// ValidUsername checks the username format.
func ValidUsername(s string) bool {
	if len(s) < 2 || len(s) > 64 {
		return false
	}
	for i, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || (i > 0 && (r == '.' || r == '_' || r == '-' || r == '@'))
		if !ok {
			return false
		}
	}
	return true
}

package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// Snapshot is everything one WireGuard server of a location runs: its
// interface, its firewall and the clients that may connect to it. The main
// server builds one for itself and one for each worker; both apply it with
// PlanFromSnapshot and an Applier. It carries no private key: each server
// keeps its own, and clients' private keys never leave the main server.
type Snapshot struct {
	Location        string         `json:"location"`
	Enabled         bool           `json:"enabled"`
	ListenPort      int            `json:"listen_port"`
	Addresses       []string       `json:"addresses"`
	MTU             int            `json:"mtu"`
	FirewallBackend string         `json:"firewall_backend"`
	WANInterface    string         `json:"wan_interface"`
	NAT             bool           `json:"nat"`
	ClientIsolation bool           `json:"client_isolation"`
	OpenListenPort  bool           `json:"open_listen_port"`
	Amnezia         wg.Amnezia     `json:"amnezia"`
	OfflineLimit    int64          `json:"offline_limit"` // seconds a worker keeps going without the main
	Peers           []SnapshotPeer `json:"peers"`
}

// SnapshotPeer is a client as one location's server sees it.
type SnapshotPeer struct {
	ID           string   `json:"id"`
	PublicKey    string   `json:"public_key"`
	PresharedKey string   `json:"preshared_key,omitempty"`
	AllowedIPs   []string `json:"allowed_ips"`
	Filter       bool     `json:"filter,omitempty"`
	Allow        []string `json:"allow,omitempty"`
	HostDNS      []string `json:"host_dns,omitempty"`
	ExpiresAt    int64    `json:"expires_at,omitempty"`
}

// Hash identifies the snapshot's content.
func (s *Snapshot) Hash() string {
	b, _ := json.Marshal(s)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Plan is a snapshot checked and turned into device and firewall settings.
type Plan struct {
	Networks []netip.Prefix
	MTU      int
	Backend  string
	Device   wg.DeviceConfig // without the private key
	PeerIDs  []string        // client ID of each Device.Peers entry
	Spec     *firewall.Spec  // without the interface
}

var firewallBackends = []string{firewall.BackendAuto, firewall.BackendIPTables, firewall.BackendNFTables, firewall.BackendNone}

// PlanFromSnapshot checks a snapshot and builds the plan for a server with
// the given WireGuard implementation at time now. Peers that are invalid
// or expired are left out; a disabled snapshot has no peers at all.
func PlanFromSnapshot(s *Snapshot, implementation string, now time.Time, log *slog.Logger) (*Plan, error) {
	nets, err := wg.ParsePrefixes(s.Addresses)
	if err != nil || len(nets) == 0 {
		return nil, fmt.Errorf("invalid interface addresses %v", s.Addresses)
	}
	if s.ListenPort < 1 || s.ListenPort > 65535 {
		return nil, fmt.Errorf("invalid listen port %d", s.ListenPort)
	}
	if s.MTU != 0 && (s.MTU < 1280 || s.MTU > 9000) {
		return nil, fmt.Errorf("invalid MTU %d", s.MTU)
	}
	valid := false
	for _, b := range firewallBackends {
		valid = valid || b == s.FirewallBackend
	}
	if !valid {
		return nil, fmt.Errorf("invalid firewall backend %q", s.FirewallBackend)
	}
	if s.WANInterface != "" && !config.ValidInterfaceName(s.WANInterface) {
		return nil, fmt.Errorf("invalid WAN interface %q", s.WANInterface)
	}
	p := &Plan{
		Networks: nets,
		MTU:      s.MTU,
		Backend:  s.FirewallBackend,
		Device:   wg.DeviceConfig{ListenPort: s.ListenPort},
		Spec: &firewall.Spec{
			ListenPort:      s.ListenPort,
			Networks:        maskAll(nets),
			NAT:             s.NAT,
			WANInterface:    s.WANInterface,
			ClientIsolation: s.ClientIsolation,
			OpenListenPort:  s.OpenListenPort,
		},
	}
	if implementation == "amneziawg" {
		if err := s.Amnezia.Validate(); err != nil {
			return nil, fmt.Errorf("invalid AmneziaWG settings: %w", err)
		}
		a := s.Amnezia
		p.Device.Amnezia = &a
	}
	if !s.Enabled {
		return p, nil
	}
	seen := map[string]bool{}
	for _, c := range s.Peers {
		if c.ExpiresAt > 0 && c.ExpiresAt <= now.Unix() {
			continue
		}
		if !idRe.MatchString(c.ID) || !wg.ValidKey(c.PublicKey) || seen[c.PublicKey] ||
			(c.PresharedKey != "" && !wg.ValidKey(c.PresharedKey)) {
			log.Warn("skipping an invalid peer", "client", c.ID)
			continue
		}
		allowed, err := wg.ParsePrefixes(c.AllowedIPs)
		if err != nil || len(allowed) == 0 {
			log.Warn("skipping client with invalid address", "client", c.ID, "err", err)
			continue
		}
		seen[c.PublicKey] = true
		p.Device.Peers = append(p.Device.Peers, wg.ServerPeer{PublicKey: c.PublicKey, PresharedKey: c.PresharedKey, AllowedIPs: allowed})
		p.PeerIDs = append(p.PeerIDs, c.ID)
		fc := firewall.Client{ID: c.ID, Sources: allowed, Filter: c.Filter}
		if c.Filter {
			for _, d := range c.HostDNS {
				if a, err := netip.ParseAddr(d); err == nil {
					fc.HostDNS = append(fc.HostDNS, a)
				}
			}
			for _, r := range c.Allow {
				if rule, err := firewall.ParseRule(r); err == nil {
					fc.Allow = append(fc.Allow, rule)
				}
			}
		}
		p.Spec.Clients = append(p.Spec.Clients, fc)
	}
	return p, nil
}

// Applier applies plans to a WireGuard device and the firewall.
type Applier struct {
	Device   wg.Device
	Firewall *firewall.Manager

	mu     sync.Mutex
	lastUp string
	// applied is the last firewall spec that was applied successfully.
	applied *firewall.Spec
	// lastDev is the last device configuration applied, without the
	// private key.
	lastDev *wg.DeviceConfig
}

// Apply brings the interface up, then the firewall, then the peers. The
// firewall goes first and fails closed: a peer only goes live once the
// rules that restrict it are in place. If the firewall cannot be applied,
// peers whose rules are not already active are left out, so they are
// disconnected rather than unrestricted.
func (a *Applier) Apply(ctx context.Context, p *Plan, privateKey string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	upKey := fmt.Sprint(p.Networks, p.MTU)
	if upKey != a.lastUp {
		if err := a.Device.Up(ctx, p.Networks, p.MTU); err != nil {
			return fmt.Errorf("bring up interface: %w", err)
		}
		a.lastUp = upKey
	}
	spec := *p.Spec
	spec.Interface = a.Device.Name()
	dev := p.Device
	dev.PrivateKey = privateKey
	fwErr := a.Firewall.Apply(ctx, p.Backend, &spec)
	if fwErr == nil {
		a.applied = &spec
	} else {
		dev.Peers = safePeers(dev.Peers, p.PeerIDs, &spec, a.applied)
	}
	if err := a.Device.Sync(ctx, dev); err != nil {
		return fmt.Errorf("apply WireGuard configuration: %w", err)
	}
	last := dev
	last.PrivateKey = ""
	a.lastDev = &last
	if fwErr != nil {
		return fmt.Errorf("apply firewall (clients whose rules are not active were disconnected): %w", fwErr)
	}
	return nil
}

// DropPeers disconnects every client, for a server that must not serve
// but has no valid plan to apply. It keeps the device as last applied,
// without peers; if this process applied none, it removes the interface,
// which may still hold the peers of an earlier run. The firewall rules
// stay; the next Apply brings the interface up again.
func (a *Applier) DropPeers(ctx context.Context, privateKey string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lastDev == nil {
		a.lastUp = ""
		return a.Device.Down(ctx)
	}
	dev := *a.lastDev
	dev.PrivateKey, dev.Peers = privateKey, nil
	if err := a.Device.Sync(ctx, dev); err != nil {
		return err
	}
	a.lastDev = &dev
	a.lastDev.PrivateKey = ""
	return nil
}

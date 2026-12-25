package core

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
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
	// Lists are the lists of destinations that peers are restricted to.
	Lists [][]string `json:"lists,omitempty"`
	// Limits are the speeds that peers are limited to.
	Limits []SnapshotLimit `json:"limits,omitempty"`
	// Routes are the networks behind clients that the host sends into the
	// VPN. Workers get none.
	Routes []string `json:"routes,omitempty"`

	index  map[string]int // of Lists, by content
	limits map[string]int // of Limits, by whose they are
	// unlocked is what the main server watches, and served are the clients
	// of Peers: they are no part of the snapshot.
	unlocked unlockState
	served   []*store.Client
}

// SnapshotPeer is a client as one location's server sees it.
type SnapshotPeer struct {
	ID           string   `json:"id"`
	PublicKey    string   `json:"public_key"`
	PresharedKey string   `json:"preshared_key,omitempty"`
	AllowedIPs   []string `json:"allowed_ips"`
	// Filter restricts it to what every one of the Lists named by Within
	// allows. Without any, it is what Allow says: that is how main servers
	// before 0.9.0 send it, and all that such workers read.
	Filter    bool     `json:"filter,omitempty"`
	Within    []int    `json:"within,omitempty"`
	Allow     []string `json:"allow,omitempty"`
	HostDNS   []string `json:"host_dns,omitempty"`
	ExpiresAt int64    `json:"expires_at,omitempty"`
	Limits    []int    `json:"limits,omitempty"` // those of Limits that count for it
}

// addList adds a list for Within, once however many peers have it, and
// returns its index.
func (s *Snapshot) addList(list []string) int {
	key := strings.Join(list, "\n")
	i, ok := s.index[key]
	if !ok {
		i = len(s.Lists)
		s.Lists = append(s.Lists, append([]string{}, list...))
		if s.index == nil {
			s.index = map[string]int{}
		}
		s.index[key] = i
	}
	return i
}

// Flat returns the snapshot for a worker that knows no Lists: each peer has
// all its rules itself. Two lists can make more than it gets; cut are the
// clients that so reach less than they may.
func (s *Snapshot) Flat() (flat *Snapshot, cut []string) {
	type result struct {
		allow []string
		cut   bool
	}
	lists := make([][]firewall.Rule, len(s.Lists))
	for i, l := range s.Lists {
		lists[i] = firewall.Simplify(parseRules(l))
	}
	done := map[string]result{}
	out := *s
	out.Lists, out.index = nil, nil
	out.Peers = slices.Clone(s.Peers)
	for i := range out.Peers {
		p := &out.Peers[i]
		if len(p.Within) == 0 {
			continue
		}
		key := fmt.Sprint(p.Within)
		r, ok := done[key]
		if !ok {
			rules := lists[p.Within[0]]
			for _, n := range p.Within[1:] {
				var c bool
				rules, c = firewall.Intersect(rules, lists[n], maxFlatRules)
				r.cut = r.cut || c
			}
			r.allow = ruleStrings(rules)
			done[key] = r
		}
		p.Within, p.Allow = nil, r.allow
		if r.cut {
			cut = append(cut, p.ID)
		}
	}
	return &out, cut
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
	Limits   []firewall.Limit
	Routes   []netip.Prefix // networks behind clients
	Ends     int64          // when the first of the peers expires; 0: none does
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
	lists := make([][]firewall.Rule, len(s.Lists))
	for i, l := range s.Lists {
		lists[i] = parseRules(l)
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
		if c.ExpiresAt > 0 && (p.Ends == 0 || c.ExpiresAt < p.Ends) {
			p.Ends = c.ExpiresAt
		}
		fc := firewall.Client{ID: c.ID, Sources: allowed, Filter: c.Filter}
		if c.Filter {
			for _, d := range c.HostDNS {
				if a, err := netip.ParseAddr(d); err == nil {
					fc.HostDNS = append(fc.HostDNS, a)
				}
			}
			for _, i := range c.Within {
				var list []firewall.Rule // nothing, for one that is not there
				if i >= 0 && i < len(lists) {
					list = lists[i]
				}
				fc.Within = append(fc.Within, list)
			}
			if len(c.Within) == 0 {
				fc.Within = [][]firewall.Rule{parseRules(c.Allow)}
			}
		}
		p.Spec.Clients = append(p.Spec.Clients, fc)
	}
	routes, err := wg.ParsePrefixes(s.Routes)
	if err != nil {
		return nil, fmt.Errorf("invalid networks behind clients: %w", err)
	}
	p.Routes = routes
	p.separate(log)
	p.limit(s, log)
	return p, nil
}

// limit adds the speed limits of s for the peers of p.
func (p *Plan) limit(s *Snapshot, log *slog.Logger) {
	if len(s.Limits) == 0 {
		return
	}
	of := make(map[string][]int, len(s.Peers))
	for _, c := range s.Peers {
		of[c.ID] = c.Limits
	}
	members := make([][]netip.Prefix, len(s.Limits))
	for i, id := range p.PeerIDs {
		for _, l := range of[id] {
			if l >= 0 && l < len(members) {
				members[l] = append(members[l], p.Device.Peers[i].AllowedIPs...)
			}
		}
	}
	for i, l := range s.Limits {
		if len(members[i]) == 0 {
			continue
		}
		x := firewall.Limit{ID: l.ID, Shared: l.Shared, Up: l.Up, Down: l.Down, Members: outermost(members[i])}
		if err := x.Validate(); err != nil {
			log.Warn("skipping an invalid speed limit", "id", l.ID, "err", err)
			continue
		}
		p.Limits = append(p.Limits, x)
	}
}

// outermost returns nets without those that are in others of them: the
// kernel takes each address once.
func outermost(nets []netip.Prefix) []netip.Prefix {
	nets = maskAll(nets)
	slices.SortFunc(nets, func(a, b netip.Prefix) int {
		return cmp.Or(a.Addr().Compare(b.Addr()), a.Bits()-b.Bits())
	})
	out := nets[:0]
	for _, n := range nets {
		if len(out) == 0 || !out[len(out)-1].Contains(n.Addr()) {
			out = append(out, n)
		}
	}
	return out
}

// maxPieces bounds the networks that one is cut into: more would make the
// rules too long.
const maxPieces = 1024

// separate leaves each address to one client: as in WireGuard, to the one
// with the smallest network that has it. A network that is routed to a client
// can have the addresses of others when the server's networks were made
// larger, and the rules go by address: while such a client is not connected,
// but its rules are in force, the one with the network could use them. So
// that network is cut around the others' addresses, which it gets back when
// they leave. As its addresses change then, it is disconnected until the
// rules are new (see Apply).
func (p *Plan) separate(log *slog.Logger) {
	type part struct {
		net    netip.Prefix
		client int
	}
	var all []part
	for i, peer := range p.Device.Peers {
		for _, n := range peer.AllowedIPs {
			all = append(all, part{n.Masked(), i})
		}
	}
	// A network comes before those in it, and equal ones by client.
	slices.SortFunc(all, func(a, b part) int {
		return cmp.Or(a.net.Addr().Compare(b.net.Addr()), a.net.Bits()-b.net.Bits(), a.client-b.client)
	})
	taken := func(n netip.Prefix, client int) (by []netip.Prefix) {
		k, _ := slices.BinarySearchFunc(all, n, func(a part, n netip.Prefix) int {
			return cmp.Or(a.net.Addr().Compare(n.Addr()), a.net.Bits()-n.Bits())
		})
		for ; k < len(all) && n.Contains(all[k].net.Addr()); k++ {
			if o := all[k]; o.client != client && (o.net != n || o.client < client) {
				by = append(by, o.net)
			}
		}
		return by
	}
	peers, ids, clients := p.Device.Peers, p.PeerIDs, p.Spec.Clients
	p.Device.Peers, p.PeerIDs, p.Spec.Clients = nil, nil, nil
	for i, peer := range peers {
		var nets []netip.Prefix
		for _, n := range peer.AllowedIPs {
			by := taken(n.Masked(), i)
			if len(by) == 0 {
				nets = append(nets, n)
				continue
			}
			pieces := cutOut(n.Masked(), by)
			if len(pieces) > maxPieces {
				log.Warn("a network routed to a client has the addresses of too many others and is left out", "client", ids[i], "network", n)
				continue
			}
			nets = append(nets, pieces...)
		}
		if len(nets) == 0 {
			log.Warn("skipping a client whose addresses others have", "client", ids[i])
			continue
		}
		peer.AllowedIPs = nets
		c := clients[i]
		c.Sources = nets
		p.Device.Peers, p.PeerIDs, p.Spec.Clients = append(p.Device.Peers, peer), append(p.PeerIDs, ids[i]), append(p.Spec.Clients, c)
	}
}

// cutOut returns the networks that make up n without those of out, which
// all have addresses of n.
func cutOut(n netip.Prefix, out []netip.Prefix) []netip.Prefix {
	if len(out) == 0 {
		return []netip.Prefix{n}
	}
	if slices.ContainsFunc(out, func(o netip.Prefix) bool { return o.Bits() <= n.Bits() }) {
		return nil
	}
	low := netip.PrefixFrom(n.Addr(), n.Bits()+1)
	b := n.Addr().AsSlice()
	b[n.Bits()/8] |= 0x80 >> (n.Bits() % 8)
	addr, _ := netip.AddrFromSlice(b)
	var rest []netip.Prefix
	for _, half := range []netip.Prefix{low, netip.PrefixFrom(addr, n.Bits()+1)} {
		var in []netip.Prefix
		for _, o := range out {
			if half.Overlaps(o) {
				in = append(in, o)
			}
		}
		rest = append(rest, cutOut(half, in)...)
	}
	return rest
}

// Applier applies plans to a WireGuard device and the firewall.
type Applier struct {
	Device   wg.Device
	Firewall *firewall.Manager
	Log      *slog.Logger // may be nil

	mu sync.Mutex
	// lastUp is what the interface was last brought up with; empty if that
	// has to be done again.
	lastUp string
	// own is whether the interface was this server's when it was looked at
	// last.
	own bool
	// public is the public key of the last Apply or DropPeers.
	public string
	// foreign: the interface belongs to another server, or belonged to one
	// a moment ago, and stays as it is. It was seen at foreignSeen, when
	// this server had the public key foreignKey. told is whether the last
	// Apply said so. sameKey: it has this server's key, but another
	// installation runs on the host. served: that serves this interface, and
	// decides who is connected. beside: it serves another interface, and this
	// one is nobody's. gone: it ran until a moment ago, and nobody watches the
	// rules of its clients now.
	foreign     atomic.Bool
	sameKey     bool
	served      bool
	beside      bool
	gone        bool
	foreignSeen time.Time
	foreignKey  string
	told        bool
	// due is whether Lost or Apply found that the interface has to be made
	// again, and no Apply has done it since.
	due      bool
	routeErr atomic.Pointer[error]
	// synced are the peers that the interface had once the last Apply was
	// done, as peersKey has them; empty: what it has is not known, or was
	// changed since on purpose.
	synced string
	// applied holds the firewall rules known to be in force: the last spec
	// applied successfully, less what a failed apply may have changed.
	applied *firewall.Spec
	// planned is what the last plan has: the peers, whose they are, and the
	// rules they need.
	planned struct {
		peers []wg.ServerPeer
		ids   []string
		spec  *firewall.Spec
	}
}

// Apply brings the interface up, then the firewall, then the peers, and
// fails closed at every step:
//
//   - An interface of the same name that belongs to another WireGuard server
//     on the host is left alone, and nothing is done but the next. So is one
//     that cannot be read before this program has used it. When another
//     installation of this program serves clients on the host, nothing is
//     done but removing those of an interface that it does not serve: its
//     firewall rules have the same names.
//   - One that was set down has no clients before it comes up again: the
//     rules may be gone, or be those of before.
//   - An interface that has the same private key under another name, which
//     it had in an earlier run, is removed: the new rules are not for it.
//   - Clients that leave, or whose addresses change, are removed before
//     the rules change, since the new rules no longer restrict them.
//   - A peer only goes live once the rules that restrict it are in place:
//     if the firewall cannot be applied, peers whose rules are not already
//     active are left out, so they are disconnected rather than
//     unrestricted.
//   - If the interface cannot be brought up, or the peers cannot be
//     applied, the peers it still has are reduced to those of the plan
//     whose rules are active, and none are added.
//   - Whether the host has the routes is told apart from the rest (RouteErr).
//
// Removing peers writes no file, so it also works when applying the full
// configuration fails; if even that fails, every peer is removed.
func (a *Applier) Apply(ctx context.Context, p *Plan, privateKey string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	spec := *p.Spec
	spec.Interface = a.Device.Name()
	public, err := wg.PublicKey(privateKey)
	if err == nil {
		p = p.without(public)
	}
	a.planned.peers, a.planned.ids, a.planned.spec = p.Device.Peers, p.PeerIDs, &spec
	if err != nil {
		return err
	}
	others := sync.OnceValue(func() error { return a.removeOthers(ctx, public) })
	// The clients that must go do so whatever fails, also from an interface
	// that an earlier run gave another name.
	failed := func(err error) error {
		if oerr := others(); oerr != nil && !errors.Is(err, oerr) {
			err = fmt.Errorf("%w; remove the interface of an earlier run: %v", err, oerr)
		}
		if perr := a.prune(ctx, safePeers(p.Device.Peers, p.PeerIDs, &spec, a.applied)); perr != nil {
			return fmt.Errorf("%w; removing clients that must go failed: %v", err, perr)
		}
		return err
	}
	at, err := a.inspect(ctx, public)
	if err == nil && others() == nil && a.Device.Claim() != nil {
		at, err = a.inspect(ctx, public) // one that started at the same moment
	}
	if a.told = a.foreign.Load(); a.told {
		a.due = false // see Lost
	}
	if err != nil {
		if a.beside {
			// No rules of this server are in force, or will be: those of the
			// other one have the same names. It would also take clients that
			// are left here for those of an installation that runs.
			if cerr := a.clearPeers(ctx); cerr != nil {
				return fmt.Errorf("%w; disconnecting the clients failed: %v", err, cerr)
			}
		}
		return failed(err)
	}
	if err := others(); err != nil {
		return failed(fmt.Errorf("remove the interface of an earlier run: %w", err))
	}
	if upKey := fmt.Sprint(p.Networks, p.MTU); upKey != a.lastUp || at != wg.Present {
		// It is made again also when the database cannot be read for another
		// Apply: see Lost.
		a.due = a.due || a.lastUp != ""
		a.lastUp = ""
		if at == wg.SetDown {
			if err := a.clearPeers(ctx); err != nil {
				return failed(fmt.Errorf("the interface was set down; removing its clients before it comes up again: %w", err))
			}
		}
		if err := a.Device.Up(ctx, p.Networks, p.MTU); err != nil {
			return failed(fmt.Errorf("bring up interface: %w", err))
		}
		a.lastUp, a.own = upKey, true
	}
	dev := p.Device
	dev.PrivateKey = privateKey
	if err := a.Device.Route(ctx, p.Routes); err != nil {
		a.routeErr.Store(&err)
	} else {
		a.routeErr.Store(nil)
	}
	if err := a.prune(ctx, dev.Peers); err != nil {
		// The rules stay as they are: the clients still connected keep
		// the rules that restrict them.
		return fmt.Errorf("remove clients that must go: %w", err)
	}
	want, ids := &spec, p.PeerIDs
	fwErr := a.applyRules(ctx, p.Backend, want)
	inForce := fwErr == nil
	var rest *firewall.Spec
	var without map[string]bool
	if errors.Is(fwErr, firewall.ErrIPv6) {
		rest, without = withoutIPv6(want, a.applied)
	}
	if rest != nil {
		// The host cannot filter IPv6, and only networks routed to some
		// clients need it: those are left out, and the others get rules that
		// do not need it.
		var peers []wg.ServerPeer
		var kept []string
		for i, peer := range dev.Peers {
			if !without[ids[i]] {
				peers, kept = append(peers, peer), append(kept, ids[i])
			}
		}
		dev.Peers, ids, want = peers, kept, rest
		if err := a.prune(ctx, dev.Peers); err != nil {
			return fmt.Errorf("remove clients that must go: %w", err)
		}
		inForce = a.applyRules(ctx, p.Backend, want) == nil
	}
	if !inForce {
		dev.Peers = safePeers(dev.Peers, ids, want, a.applied)
	}
	// Before the peers, so that a new one is limited from the start. No
	// client is left out because of its speed: whether the limits hold is
	// told apart from the rest (firewall.Manager.LimitsErr).
	_ = a.Firewall.ApplyLimits(ctx, &firewall.Limits{Interface: spec.Interface, List: p.Limits})
	a.synced = ""
	if err := a.Device.Sync(ctx, dev); err != nil {
		syncErr := fmt.Errorf("apply WireGuard configuration: %w", err)
		if err := a.prune(ctx, dev.Peers); err != nil {
			return fmt.Errorf("%w; removing clients that must go failed: %v", syncErr, err)
		}
		if fwErr != nil {
			return fmt.Errorf("%w; apply firewall: %v", syncErr, fwErr)
		}
		return syncErr
	}
	if fwErr != nil {
		return fmt.Errorf("apply firewall (clients whose rules are not active were disconnected): %w", fwErr)
	}
	a.due = false
	var given []wg.PeerStat
	for _, peer := range dev.Peers {
		given = append(given, wg.PeerStat{PublicKey: peer.PublicKey, AllowedIPs: peer.AllowedIPs})
	}
	if have, err := a.Device.Peers(ctx); err == nil && peersKey(have) == peersKey(given) {
		a.synced = peersKey(have)
	}
	return nil
}

// without returns p without a peer that has the key public of the interface
// itself, as a client can have that of a worker: WireGuard leaves it out, and
// the interface would never have the peers that it was given.
func (p *Plan) without(public string) *Plan {
	i := slices.IndexFunc(p.Device.Peers, func(peer wg.ServerPeer) bool { return peer.PublicKey == public })
	if i < 0 {
		return p
	}
	q := *p
	q.Device.Peers = slices.Delete(slices.Clone(p.Device.Peers), i, i+1)
	q.PeerIDs = slices.Delete(slices.Clone(p.PeerIDs), i, i+1)
	return &q
}

// peersKey identifies a set of peers and their addresses.
func peersKey(peers []wg.PeerStat) string {
	lines := make([]string, len(peers))
	for i, p := range peers {
		lines[i] = p.PublicKey + " " + prefixesKey(p.AllowedIPs)
	}
	slices.Sort(lines)
	return fmt.Sprintf("%d\n%s", len(lines), strings.Join(lines, "\n"))
}

// foreignWait is for how long the name of another server's interface is left
// free once that is gone: it may only be restarting.
const foreignWait = 5 * time.Minute

// inspect says whose the interface is, for a server with the key public, and
// sets a.foreign (a.mu held).
func (a *Applier) inspect(ctx context.Context, public string) (wg.Presence, error) {
	a.public, a.sameKey, a.served, a.beside, a.gone = public, false, false, false, false
	at, err := a.Device.Check(ctx, public)
	if other := (*wg.ForeignError)(nil); errors.As(err, &other) {
		a.sameKey = public != "" && other.PublicKey == public
		a.served, a.beside, a.gone = other.Process != "" && !other.Elsewhere && !other.Gone, other.Elsewhere, other.Gone
	}
	switch {
	case err != nil && at == wg.Vacant: // another server's, or not readable and not made by this one
		a.own = false
		a.foreign.Store(true)
		a.routeErr.Store(nil)
		a.foreignSeen, a.foreignKey = time.Now(), public
		if a.served || a.beside || a.gone {
			a.foreignSeen = time.Time{} // Check waits for that one
		}
	case err != nil:
		if !a.own && at == wg.Absent {
			a.foreign.Store(true) // it may be
		}
	case a.foreign.Load() && a.foreignKey == public && at == wg.Vacant:
		a.foreignSeen = time.Now()
		return at, fmt.Errorf("the interface %s belongs to another WireGuard server on this host, which has no clients now, and was left alone; choose another name for the interface of this server (WGSUI_WG_INTERFACE) or, if the other one is no longer used, remove its interface (ip link del %[1]s) and restart this server", a.Device.Name())
	case a.foreign.Load() && a.foreignKey == public && at == wg.Absent && time.Since(a.foreignSeen) < foreignWait:
		return at, fmt.Errorf("another WireGuard server had the interface %s until a moment ago; its name is left free for %s, in case that server comes back (restart this one to use the name at once)", a.Device.Name(), foreignWait)
	default:
		a.own = a.own || at >= wg.Stale
		a.foreign.Store(false)
	}
	return at, err
}

// ours looks at the interface again, once anything was applied, and reports
// whether it is not another server's (a.mu held).
func (a *Applier) ours(ctx context.Context) bool {
	if a.public != "" {
		// What else is wrong with it is for the next Apply.
		_, _ = a.inspect(ctx, a.public)
	}
	return !a.foreign.Load()
}

// Foreign reports whether the interface belongs to another WireGuard server
// on the host, so that its peers are not those of this one.
func (a *Applier) Foreign() bool { return a.foreign.Load() }

// RouteErr returns why the host has no route to some networks behind
// clients, or nil.
func (a *Applier) RouteErr() error {
	if err := a.routeErr.Load(); err != nil {
		return *err
	}
	return nil
}

// Lost reports whether the interface is no longer the one that Apply brought
// up, as after "wg-quick down", or no longer has the clients that Apply gave
// it, or whether another server no longer has it.
// Apply makes it again, or says that another server has it. Until it has done
// that without an error, it stays lost: what is there may have clients that
// no rule restricts. That it was lost is logged once.
func (a *Applier) Lost(ctx context.Context) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.due {
		return true
	}
	if a.due = a.lost(ctx); a.due && a.Log != nil {
		a.Log.Warn("the WireGuard interface is not the one that this server made last: something else on this host removed it, set it down, or changed it or its clients, or another server no longer has it; applying the configuration again")
	}
	return a.due
}

// lost is Lost for an interface that was not lost before (a.mu held).
func (a *Applier) lost(ctx context.Context) bool {
	if a.lastUp == "" && !a.told {
		return false
	}
	at, err := a.inspect(ctx, a.public)
	if ctx.Err() != nil {
		return false
	}
	if err != nil {
		return a.foreign.Load() && !a.told
	}
	if a.told || at != wg.Present {
		return true
	}
	if a.synced == "" {
		return false
	}
	have, err := a.Device.Peers(ctx)
	return err == nil && peersKey(have) != a.synced
}

// RestoreLimits applies the speed limits again if something else on the host
// removed them, and reports whether it did.
func (a *Applier) RestoreLimits(ctx context.Context) (gone bool, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.Firewall == nil || !a.ours(ctx) {
		return false, nil
	}
	return a.Firewall.RestoreLimits(ctx)
}

// applyRules applies the firewall rules want and keeps track of which hold
// (a.mu held).
func (a *Applier) applyRules(ctx context.Context, backend string, want *firewall.Spec) error {
	err := a.Firewall.Apply(ctx, backend, want)
	if err == nil {
		a.applied = want
		return nil
	}
	gone4, gone6 := a.Firewall.Gone(ctx)
	only6 := errors.Is(err, firewall.ErrIPv6)
	if gone4 || gone6 || only6 && a.Firewall.NoIPv6() {
		a.applied = nil // something else removed them
	}
	// Whether the old or the new rules hold now is not known (one address
	// family may have taken the new ones and the other not), so only what
	// the two have in common counts as active until a change succeeds. The
	// clients whose rules are the same in both are restricted either way.
	a.applied = commonRules(a.applied, want)
	if only6 && !gone4 {
		a.applied = withIPv4(a.applied, want)
	}
	return err
}

// withIPv4 returns the rules that hold when those of want do for IPv4, and
// for IPv6 those that common has: of the clients of want, those without an
// IPv6 network and those that are in common.
func withIPv4(common, want *firewall.Spec) *firewall.Spec {
	hold := *want
	hold.Clients = nil
	for _, c := range want.Clients {
		if !c.HasIPv6() || active(common, want, c) {
			hold.Clients = append(hold.Clients, c)
		}
	}
	return &hold
}

// withoutIPv6 returns s without the clients whose IPv6 networks need rules
// that do not hold already, and which those are. It returns nil when there
// are none, or the server has IPv6 itself.
func withoutIPv6(s, applied *firewall.Spec) (*firewall.Spec, map[string]bool) {
	if s.HasIPv6() {
		return nil, nil
	}
	without := map[string]bool{}
	rest := *s
	rest.Clients = nil
	for _, c := range s.Clients {
		if s.RestrictsIPv6(c) && !active(applied, s, c) {
			without[c.ID] = true
		} else {
			rest.Clients = append(rest.Clients, c)
		}
	}
	if len(without) == 0 {
		return nil, nil
	}
	return &rest, without
}

// RestoreRules applies the firewall rules again if something else on the
// host removed them, and reports whether it did. They are the ones applied
// last, so it needs no new plan. If that fails, or an interface of another
// installation is there, and they restrict clients, every client is
// disconnected, or those that need rules for IPv6 when only these fail; the
// next Apply adds those it can serve.
func (a *Applier) RestoreRules(ctx context.Context) (gone bool, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.Firewall == nil {
		return false, nil // nothing was applied yet
	}
	gone4, gone6 := a.Firewall.Gone(ctx)
	if !gone4 && !gone6 || !a.ours(ctx) {
		return false, nil
	}
	if other, _ := a.otherMade(ctx); other != nil {
		err = other // its rules may be the ones that are there now
	} else if err = a.Firewall.Restore(ctx); err == nil {
		return true, nil
	}
	last := a.applied
	a.applied = nil
	if last != nil && errors.Is(err, firewall.ErrIPv6) {
		if gone4, _ = a.Firewall.Gone(ctx); !gone4 {
			var v6 *firewall.Spec
			if !gone6 && !a.Firewall.NoIPv6() {
				v6 = last // those of before still hold
			}
			a.applied = withIPv4(v6, last)
			pl := a.planned
			if perr := a.prune(ctx, safePeers(pl.peers, pl.ids, pl.spec, a.applied)); perr != nil {
				return true, fmt.Errorf("%w; disconnecting the clients failed: %v", err, perr)
			}
			return true, err
		}
	}
	if last != nil && last.NeedsFiltering() {
		if cerr := a.clearPeers(ctx); cerr != nil {
			return true, fmt.Errorf("%w; disconnecting the clients failed: %v", err, cerr)
		}
	}
	return true, err
}

// removeOthers disconnects the clients of the interfaces that were this one
// before it got another name (a.mu held). They are known by the key public
// (empty: there is none yet). One of this program with another key and
// clients is an error: an earlier installation left it, or there is a second
// one, whose rules this one would replace, as they have the same names.
func (a *Applier) removeOthers(ctx context.Context, public string) error {
	if a.beside && a.gone {
		return nil // one of them can be of that installation
	}
	if public != "" {
		names, err := a.Device.RemoveOthers(ctx, public)
		if len(names) > 0 && a.Log != nil {
			a.Log.Warn("removed the interface that an earlier run used", "interface", names, "now", a.Device.Name())
		}
		if served := (*wg.ForeignError)(nil); err != nil && !(a.beside && errors.As(err, &served)) {
			return err
		}
	}
	if a.beside {
		return nil // whose others there are is known
	}
	other, err := a.otherMade(ctx)
	if err != nil {
		return fmt.Errorf("looking for other interfaces of this program: %w", err)
	}
	return other
}

// otherMade returns the error other if the host has another interface with
// clients that an installation of this program made with another key.
func (a *Applier) otherMade(ctx context.Context) (other, err error) {
	names, err := a.Device.Marked(ctx)
	if err != nil {
		return nil, err
	}
	if len(names) > 0 {
		return fmt.Errorf("another installation of wireguard-simpleUI made the interface %s on this host, and its clients are still connected; if it is left over, remove it (ip link del %[1]s): two installations cannot share a host, unless each has a network of its own, as in a container", names[0]), nil
	}
	return nil, nil
}

// active reports whether applied restricts the client c of want as want does.
func active(applied, want *firewall.Spec, c firewall.Client) bool {
	return applied != nil && (applied.ClientIsolation || !want.ClientIsolation) && slices.ContainsFunc(applied.Clients, c.Equal)
}

// commonRules returns the rules that hold whether old or new is in force,
// or some of each: the clients whose rules are the same in both, and
// client isolation if both have it. It is nil if old is. The rules of the
// other clients may be loaded as well. They are for addresses that those in
// common do not have: see separate.
func commonRules(old, new *firewall.Spec) *firewall.Spec {
	if old == nil {
		return nil
	}
	both := *new
	both.ClientIsolation = old.ClientIsolation && new.ClientIsolation
	both.Clients = nil
	for _, c := range new.Clients {
		if slices.ContainsFunc(old.Clients, c.Equal) {
			both.Clients = append(both.Clients, c)
		}
	}
	return &both
}

// KeepPeers removes the peers of the interface that keep does not have
// with the same addresses, and changes nothing else.
func (a *Applier) KeepPeers(ctx context.Context, keep []wg.ServerPeer) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ours(ctx)
	err := a.prune(ctx, keep)
	if a.public != "" {
		err = errors.Join(err, a.removeOthers(ctx, a.public))
	}
	return err
}

// may reports whether clients of the interface can be removed: not those of
// another server, nor of an installation that serves it, also with this
// server's key (a.mu held). One of the two can be a copy that knows less than
// the other: clients that are newer, or have other rules.
func (a *Applier) may() bool { return !a.foreign.Load() || a.sameKey && !a.served }

// prune removes the peers of the interface that keep does not have with
// the same addresses, without adding or changing any (a.mu held). If the
// peers cannot be listed or removed one by one, all of them are removed.
func (a *Applier) prune(ctx context.Context, keep []wg.ServerPeer) error {
	if !a.may() {
		return nil
	}
	current, err := a.Device.Peers(ctx)
	if err != nil {
		return a.clearPeers(ctx)
	}
	want := make(map[string]string, len(keep))
	for _, p := range keep {
		want[p.PublicKey] = prefixesKey(p.AllowedIPs)
	}
	var drop []string
	for _, c := range current {
		if ips, ok := want[c.PublicKey]; !ok || ips != prefixesKey(c.AllowedIPs) {
			drop = append(drop, c.PublicKey)
		}
	}
	if len(drop) == 0 {
		return nil
	}
	a.synced = ""
	if err := a.Device.RemovePeers(ctx, drop); err != nil {
		return a.clearPeers(ctx)
	}
	return nil
}

// prefixesKey identifies a set of addresses, whatever their order.
func prefixesKey(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.Masked().String()
	}
	slices.Sort(s)
	return strings.Join(slices.Compact(s), ",")
}

// clearPeers removes every peer and checks that none is left (a.mu held).
func (a *Applier) clearPeers(ctx context.Context) error {
	if !a.may() {
		return nil
	}
	a.synced = ""
	if err := a.Device.ClearPeers(ctx); err != nil {
		return err
	}
	if ps, err := a.Device.Peers(ctx); err == nil && len(ps) > 0 {
		return fmt.Errorf("%d clients are still connected", len(ps))
	}
	return nil
}

// DropPeers disconnects every client, for a server that must not serve
// but has no valid plan to apply, or that stops because of an error. It
// removes every peer of the interface, also those of an earlier run, and
// works whether or not the interface is managed here. The firewall rules
// stay; the next Apply adds the peers it should serve. An interface that
// belongs to another WireGuard server on the host, and not to the one with
// publicKey (empty: it has no key yet), is left alone, as by Apply, and the
// error says so. So is one that another process of this program serves, also
// with the same key: that decides who is connected.
func (a *Applier) DropPeers(ctx context.Context, publicKey string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, err := a.inspect(ctx, publicKey)
	if !a.foreign.Load() {
		err = nil // the clients can go, whatever is wrong with the interface
	}
	return errors.Join(err, a.clearPeers(ctx), a.removeOthers(ctx, publicKey))
}

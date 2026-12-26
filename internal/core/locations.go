package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

const (
	// MaxLocationName is the longest location name, in characters.
	MaxLocationName = 64
	// JoinTokenLifetime is how long a join token can be used.
	JoinTokenLifetime = 24 * time.Hour
	// JoinSecretLen is the length of a join token's secret in bytes.
	JoinSecretLen = 32
)

var (
	// ErrLocation is returned when a client may not use a location, or the
	// location does not exist or is disabled.
	ErrLocation = errors.New("core: the client cannot use this location")
	// ErrLocationNotReady is returned for a location whose worker has not
	// joined yet: its server key is unknown.
	ErrLocationNotReady = errors.New("core: no worker has joined this location yet")

	idRe      = regexp.MustCompile(`^[a-f0-9]{1,64}$`)
	versionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}$`)
)

// LocationSettings are the network settings of a worker location. Empty DNS
// and allowed IPs and a zero MTU use the main server's.
type LocationSettings struct {
	Endpoint        string   `json:"endpoint"`
	ListenPort      int      `json:"listen_port"`
	DNS             []string `json:"dns"`
	AllowedIPs      []string `json:"allowed_ips"`
	MTU             int      `json:"mtu"`
	FirewallBackend string   `json:"firewall_backend"`
	WANInterface    string   `json:"wan_interface"`
	NAT             bool     `json:"nat"`
	ClientIsolation bool     `json:"client_isolation"`
	OpenListenPort  bool     `json:"open_listen_port"`
}

// NewLocationSettings returns the settings of a new location: the main
// server's, without its endpoint, DNS, allowed IPs and MTU (which it
// inherits) and with the WAN interface detected.
func NewLocationSettings(s Settings) LocationSettings {
	return LocationSettings{
		ListenPort:      s.ListenPort,
		FirewallBackend: firewall.BackendAuto,
		NAT:             s.NAT,
		ClientIsolation: s.ClientIsolation,
		OpenListenPort:  s.OpenListenPort,
	}
}

// Validate checks and normalizes the settings.
func (ls *LocationSettings) Validate() error {
	var errs []error
	add := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }
	checkListSizes(add, map[string][]string{"DNS": ls.DNS, "allowed IPs": ls.AllowedIPs})
	ls.Endpoint = strings.TrimSpace(ls.Endpoint)
	if ls.Endpoint == "" {
		add("a location needs the public hostname or IP address of its server")
	} else if !wg.ValidEndpoint(ls.Endpoint) {
		add("endpoint must be a hostname or IP address, optionally with :port (IPv6 in brackets)")
	}
	if ls.ListenPort < 1 || ls.ListenPort > 65535 {
		add("listen port must be between 1 and 65535")
	}
	for i, d := range ls.DNS {
		d = strings.TrimSpace(d)
		ls.DNS[i] = d
		if !wg.ValidDNS(d) {
			add("invalid DNS entry %q", d)
		}
	}
	if ips, err := wg.ParsePrefixes(ls.AllowedIPs); err != nil {
		add("allowed IPs: %v", err)
	} else {
		ls.AllowedIPs = wg.MaskedStrings(ips)
	}
	if ls.MTU != 0 && (ls.MTU < 1280 || ls.MTU > 9000) {
		add("MTU must be 0 (the main server's) or between 1280 and 9000")
	}
	if !slices.Contains(firewallBackends, ls.FirewallBackend) {
		add("firewall backend must be auto, iptables, nftables or none")
	}
	if ls.FirewallBackend == firewall.BackendNone && ls.ClientIsolation {
		add("client isolation needs a firewall backend; choose auto, iptables or nftables")
	}
	if ls.WANInterface != "" && !config.ValidInterfaceName(ls.WANInterface) {
		add("invalid WAN interface name")
	}
	return errors.Join(errs...)
}

// Distributed reports whether this server manages worker locations.
func (svc *Service) Distributed() bool { return svc.Cfg.Main() }

// LocationInfo describes a location for display and for client configs.
type LocationInfo struct {
	ID       string
	Name     string // "" for an unnamed main server
	Main     bool
	Enabled  bool
	Ready    bool   // its server key is known, so configs can be made
	Endpoint string // as client configs carry it
	// OfflineHours is how long workers keep going without the main server
	// (main server only).
	OfflineHours int
	// Location and Settings are set for workers only.
	Location *store.Location
	Settings LocationSettings
	// Groups lists the groups that may use it ("" = clients without one).
	Groups []string
}

func (svc *Service) mainInfo(s Settings, groups map[string][]string) LocationInfo {
	li := LocationInfo{
		ID: store.MainLocation, Name: s.LocationName, Main: true,
		// Also when distributed mode is off: see MainRestricted.
		Enabled:      !s.MainLocationOff,
		Ready:        true,
		Endpoint:     wg.FormatEndpoint(s.Endpoint, s.ListenPort),
		OfflineHours: s.WorkerOfflineHours,
	}
	li.Groups = groupsOf(groups, store.MainLocation)
	return li
}

func workerInfo(l *store.Location, groups map[string][]string) (LocationInfo, error) {
	var ls LocationSettings
	if err := json.Unmarshal([]byte(l.Settings), &ls); err != nil {
		return LocationInfo{}, fmt.Errorf("core: location %s: decode settings: %w", l.ID, err)
	}
	return LocationInfo{
		ID: l.ID, Name: l.Name, Enabled: l.Enabled, Ready: l.Joined() && wg.ValidKey(l.PublicKey),
		Endpoint: wg.FormatEndpoint(ls.Endpoint, ls.ListenPort),
		Location: l, Settings: ls, Groups: groupsOf(groups, l.ID),
	}, nil
}

// Version identifies what the form of the location shows and saves. A form is
// saved only while the location is still the one it was made from: it writes
// all its fields, and would undo what someone else changed since.
func (li *LocationInfo) Version() string {
	l := li.Location
	if l == nil {
		l = &store.Location{ID: li.ID, Name: li.Name, Enabled: li.Enabled, Settings: strconv.Itoa(li.OfflineHours)}
	}
	return store.LocationVersion(l, li.Groups)
}

func groupsOf(groups map[string][]string, loc string) []string {
	var out []string
	for g, locs := range groups {
		if slices.Contains(locs, loc) {
			out = append(out, g)
		}
	}
	slices.Sort(out)
	return out
}

// Locations returns every location: the main server first, then the
// workers by name. A standalone server has only the main location.
func (svc *Service) Locations(ctx context.Context) ([]LocationInfo, error) {
	s, err := svc.Settings(ctx)
	if err != nil {
		return nil, err
	}
	groups, err := svc.Store.LocationGroups(ctx)
	if err != nil {
		return nil, err
	}
	if !svc.Distributed() {
		return []LocationInfo{svc.mainInfo(s, groups)}, nil
	}
	return svc.storedLocations(ctx, s, groups)
}

// storedLocations returns every location in the data, also when this server
// is not one of distributed mode.
func (svc *Service) storedLocations(ctx context.Context, s Settings, groups map[string][]string) ([]LocationInfo, error) {
	out := []LocationInfo{svc.mainInfo(s, groups)}
	ls, err := svc.Store.ListLocations(ctx)
	if err != nil {
		return nil, err
	}
	for _, l := range ls {
		li, err := workerInfo(l, groups)
		if err != nil {
			svc.Log.Error("skipping location with invalid settings", "location", l.ID, "err", err)
			continue
		}
		out = append(out, li)
	}
	return out, nil
}

// Location returns one location by ID.
func (svc *Service) Location(ctx context.Context, id string) (LocationInfo, error) {
	all, err := svc.Locations(ctx)
	if err != nil {
		return LocationInfo{}, err
	}
	for _, l := range all {
		if l.ID == id {
			return l, nil
		}
	}
	return LocationInfo{}, store.ErrNotFound
}

// assignments say which clients may use which locations, and what they may
// reach there.
type assignments struct {
	groups  map[string][]string // group ID -> locations
	clients map[string][]string // client ID -> the locations it was narrowed to
	access  *store.Access
	// groupLists keeps what groups allow: their clients share it.
	groupLists map[string][]string
}

func (svc *Service) assignments(ctx context.Context) (*assignments, error) {
	_, a, err := svc.clientAssignments(ctx, false)
	return a, err
}

// clientAssignments returns the assignments and, withClients, every client,
// read in one snapshot so that they agree.
func (svc *Service) clientAssignments(ctx context.Context, withClients bool) ([]*store.Client, *assignments, error) {
	r, err := svc.Store.ReadAssignments(ctx, withClients)
	if err != nil {
		return nil, nil, err
	}
	return r.Clients, &assignments{groups: r.Groups, clients: r.Narrowed, access: r.Access}, nil
}

// allows reports whether a client may use a location: its group may, and
// the client was not narrowed to other locations.
func (a *assignments) allows(c *store.Client, loc string) bool {
	if !slices.Contains(a.groups[c.GroupID], loc) {
		return false
	}
	if n := a.clients[c.ID]; len(n) > 0 {
		return slices.Contains(n, loc)
	}
	return true
}

// MainRestricted reports whether the data of the server that cfg is for came
// from a distributed main server although cfg is not for one: not every client
// may use this server, and only distributed mode shows and changes that. The
// mode is a setting, and settings are not in a backup. What clients may use
// must not depend on it, so it counts in every mode.
func MainRestricted(ctx context.Context, cfg *config.Config, st *store.Store) (bool, error) {
	if cfg.Main() {
		return false, nil
	}
	if ls, err := st.ListLocations(ctx); err != nil || len(ls) > 0 {
		return err == nil, err
	}
	raw, had, err := st.GetSetting(ctx, settingsKey)
	if err != nil {
		return false, err
	}
	if s, err := decodeSettings(cfg, raw, had); err != nil || s.MainLocationOff {
		return err == nil, err
	}
	may, err := st.LocationGroups(ctx)
	if err != nil {
		return false, err
	}
	groups, err := st.ListGroups(ctx)
	if err != nil {
		return false, err
	}
	for _, g := range append(groups, &store.Group{}) {
		if !slices.Contains(may[g.ID], store.MainLocation) {
			return true, nil
		}
	}
	return false, nil
}

// ClientLocations returns the enabled locations a client may use, the main
// server first.
func (svc *Service) ClientLocations(ctx context.Context, c *store.Client) ([]LocationInfo, error) {
	all, err := svc.Locations(ctx)
	if err != nil {
		return nil, err
	}
	a, err := svc.assignments(ctx)
	if err != nil {
		return nil, err
	}
	var out []LocationInfo
	for _, l := range all {
		if l.Enabled && a.allows(c, l.ID) {
			out = append(out, l)
		}
	}
	return out, nil
}

// ClientLocationIDs returns the locations a client was narrowed to (none:
// all of its group's).
func (svc *Service) ClientLocationIDs(ctx context.Context, c *store.Client) ([]string, error) {
	return svc.Store.ClientLocationIDs(ctx, c.ID)
}

// SetClientLocations narrows a client to some locations; none means all of
// its group's. Unknown locations are refused.
func (svc *Service) SetClientLocations(ctx context.Context, c *store.Client, ids []string) error {
	ids, err := svc.checkLocationIDs(ctx, ids)
	if err != nil {
		return err
	}
	if err := svc.Store.SetClientLocations(ctx, c.ID, ids); err != nil {
		return saveErr(err)
	}
	return svc.Sync(ctx)
}

// checkLocationIDs sorts and deduplicates location IDs, and refuses unknown
// ones.
func (svc *Service) checkLocationIDs(ctx context.Context, ids []string) ([]string, error) {
	all, err := svc.Locations(ctx)
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, l := range all {
		known[l.ID] = true
	}
	ids = slices.Clone(ids)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	for _, id := range ids {
		if !known[id] {
			return nil, &ValidationError{Errs: []string{"unknown location"}}
		}
	}
	return ids, nil
}

// clientLocation returns the location loc if the client may use it.
func (svc *Service) clientLocation(ctx context.Context, c *store.Client, loc string) (LocationInfo, error) {
	locs, err := svc.ClientLocations(ctx, c)
	if err != nil {
		return LocationInfo{}, err
	}
	for _, l := range locs {
		if l.ID == loc {
			if !l.Ready {
				return LocationInfo{}, ErrLocationNotReady
			}
			return l, nil
		}
	}
	return LocationInfo{}, ErrLocation
}

// ClientLocation returns the location loc if the client may use it and
// its worker has joined. ErrLocation and ErrLocationNotReady say why not.
func (svc *Service) ClientLocation(ctx context.Context, c *store.Client, loc string) (LocationInfo, error) {
	return svc.clientLocation(ctx, c, loc)
}

// LocationConfig is a client's configuration at one location.
type LocationConfig struct {
	Location LocationInfo
	Filename string
	Text     string
}

// ClientConfigs returns the client's configuration at every location it
// may use whose worker has joined, the main server first. Filenames are
// unique. One that is deleted meanwhile is left out.
func (svc *Service) ClientConfigs(ctx context.Context, c *store.Client) ([]LocationConfig, error) {
	locs, err := svc.ClientLocations(ctx, c)
	if err != nil {
		return nil, err
	}
	var out []LocationConfig
	used := map[string]bool{}
	for _, li := range locs {
		if !li.Ready {
			continue
		}
		text, err := svc.ClientConfig(ctx, c, li.ID)
		if errors.Is(err, ErrLocation) || errors.Is(err, ErrLocationNotReady) {
			continue
		} else if err != nil {
			return nil, err
		}
		name := uniqueFilename(ConfigFilenameAt(c, li), used)
		used[name] = true
		out = append(out, LocationConfig{Location: li, Filename: name, Text: text})
	}
	return out, nil
}

// uniqueFilename replaces the end of a config filename with a number when
// another config already has it, keeping it within 15 characters.
func uniqueFilename(name string, used map[string]bool) string {
	if !used[name] {
		return name
	}
	base := strings.TrimSuffix(name, ".conf")
	for n := 2; ; n++ {
		suffix := fmt.Sprint(n)
		b := base
		if len(b)+len(suffix) > 15 {
			b = b[:15-len(suffix)]
		}
		if c := b + suffix + ".conf"; !used[c] {
			return c
		}
	}
}

// locationPSK returns the client's preshared key at a location: its own at
// the main server, one derived from it elsewhere.
func (svc *Service) locationPSK(c *store.Client, loc string) (string, error) {
	if c.PresharedKey == "" {
		return "", nil
	}
	psk, err := svc.Box.OpenString(c.PresharedKey, aadPSK(c.ID))
	if err != nil || loc == store.MainLocation {
		return psk, err
	}
	return wg.DerivePresharedKey(psk, loc)
}

// ---- snapshots ----

// WithoutRoute returns the networks routed to c that the main server makes
// no route to (see Settings.RoutedNetworks).
func (svc *Service) WithoutRoute(s *Settings, c *store.Client) []string {
	if !svc.Cfg.WireGuard.ManageInterface || s.MainLocationOff {
		return nil
	}
	have, err := wg.ParsePrefixes(s.RoutedNetworks)
	if err != nil {
		return nil
	}
	var out []string
	for _, r := range c.RoutedIPs {
		if p, err := wg.ParsePrefix(r); err == nil && wg.Routable(p) && !wg.ContainedIn(p, have) {
			out = append(out, r)
		}
	}
	return out
}

// buildSnapshot returns the snapshot of a location. The main server's
// network settings are the defaults of every location.
func (svc *Service) buildSnapshot(ctx context.Context, s Settings, li LocationInfo) (*Snapshot, error) {
	clients, a, err := svc.clientAssignments(ctx, true)
	if err != nil {
		return nil, err
	}
	snap := &Snapshot{
		Location:        li.ID,
		Enabled:         li.Enabled,
		ListenPort:      s.ListenPort,
		Addresses:       s.Addresses,
		MTU:             s.MTU,
		FirewallBackend: s.FirewallBackend,
		WANInterface:    s.WANInterface,
		NAT:             s.NAT,
		ClientIsolation: s.ClientIsolation,
		OpenListenPort:  s.OpenListenPort,
		Amnezia:         s.Amnezia.Plain(),
		OfflineLimit:    int64(s.WorkerOfflineHours) * 3600,
		Peers:           []SnapshotPeer{},
	}
	dns := s.DNS
	if !li.Main {
		ls := li.Settings
		snap.ListenPort, snap.FirewallBackend, snap.WANInterface = ls.ListenPort, ls.FirewallBackend, ls.WANInterface
		snap.NAT, snap.ClientIsolation, snap.OpenListenPort = ls.NAT, ls.ClientIsolation, ls.OpenListenPort
		if ls.MTU > 0 {
			snap.MTU = ls.MTU
		}
		if len(ls.DNS) > 0 {
			dns = ls.DNS
		}
	}
	now := time.Now()
	snap.unlocked = newUnlockState(clients, a.access, now)
	if !snap.Enabled {
		return snap, nil
	}
	if li.Main {
		snap.Routes = s.RoutedNetworks
	}
	nets := s.ServerNetworks()
	for _, c := range clients {
		if !svc.serves(a, c, li.ID, now) {
			continue
		}
		addrs, err := wg.ParsePrefixes(c.Addresses)
		if err != nil {
			svc.Log.Warn("skipping client with invalid address", "client", c.ID, "err", err)
			continue
		}
		routed, _ := wg.ParsePrefixes(c.RoutedIPs)
		restricted, within := a.reach(c)
		p := SnapshotPeer{
			ID: c.ID, PublicKey: c.PublicKey, Filter: restricted, ExpiresAt: servedUntil(a.access, c, now),
			AllowedIPs: wg.Strings(append(addrs[:len(addrs):len(addrs)], routed...)),
		}
		if p.PresharedKey, err = svc.locationPSK(c, li.ID); err != nil {
			svc.Log.Error("cannot decrypt preshared key; skipping client", "client", c.ID)
			continue
		}
		if restricted {
			cdns := dns
			if len(c.DNS) > 0 {
				cdns = c.DNS
			}
			for _, a := range hostResolvers(cdns, nets) {
				p.HostDNS = append(p.HostDNS, a.String())
			}
			for _, l := range within {
				p.Within = append(p.Within, snap.addList(l))
			}
		}
		snap.addLimits(&p, a.access, c)
		snap.Peers = append(snap.Peers, p)
		snap.served = append(snap.served, c)
	}
	return snap, nil
}

// serves reports whether a location serves a client at time now.
func (svc *Service) serves(a *assignments, c *store.Client, loc string, now time.Time) bool {
	return c.Enabled && !c.Expired(now) && !a.access.OwnerOff(c) && !a.access.Locked(c, now) && !a.access.OutOfData(c) && a.allows(c, loc)
}

// servedKeys returns the public keys of the clients a location serves, and
// of those that may use it, whether or not they are served now.
func (svc *Service) servedKeys(ctx context.Context, l *store.Location) (keys, may map[string]bool, err error) {
	keys, may = map[string]bool{}, map[string]bool{}
	if !l.Enabled {
		return keys, may, nil
	}
	clients, a, err := svc.clientAssignments(ctx, true)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	for _, c := range clients {
		if svc.serves(a, c, l.ID, now) {
			keys[c.PublicKey] = true
		}
		if a.allows(c, l.ID) {
			may[c.PublicKey] = true
		}
	}
	return keys, may, nil
}

// LocationSnapshot returns what a worker location's server should run.
func (svc *Service) LocationSnapshot(ctx context.Context, l *store.Location) (*Snapshot, error) {
	s, err := svc.Settings(ctx)
	if err != nil {
		return nil, err
	}
	groups, err := svc.Store.LocationGroups(ctx)
	if err != nil {
		return nil, err
	}
	li, err := workerInfo(l, groups)
	if err != nil {
		return nil, err
	}
	if !svc.Distributed() {
		li.Enabled = false // a standalone server serves no workers
	}
	return svc.buildSnapshot(ctx, s, li)
}

// MainSnapshot returns the main server's own snapshot.
func (svc *Service) MainSnapshot(ctx context.Context) (*Snapshot, error) {
	s, err := svc.Settings(ctx)
	if err != nil {
		return nil, err
	}
	groups, err := svc.Store.LocationGroups(ctx)
	if err != nil {
		return nil, err
	}
	return svc.buildSnapshot(ctx, s, svc.mainInfo(s, groups))
}

// Changes returns a channel that is closed at the next change of the
// clients, settings or locations (after it was applied).
func (svc *Service) Changes() <-chan struct{} {
	svc.changeMu.Lock()
	defer svc.changeMu.Unlock()
	if svc.changed == nil {
		svc.changed = make(chan struct{})
	}
	return svc.changed
}

func (svc *Service) notifyChange() {
	svc.changeMu.Lock()
	defer svc.changeMu.Unlock()
	if svc.changed != nil {
		close(svc.changed)
	}
	svc.changed = make(chan struct{})
}

// ---- managing locations ----

func (svc *Service) checkLocationName(ctx context.Context, name, self string) (string, error) {
	name, ok := CleanText(name, MaxLocationName)
	if !ok || name == "" {
		return "", &ValidationError{Errs: []string{"a location needs a name of up to 64 characters"}}
	}
	all, err := svc.Locations(ctx)
	if err != nil {
		return "", err
	}
	for _, l := range all {
		if l.ID != self && strings.EqualFold(l.Name, name) {
			return "", &ValidationError{Errs: []string{"another location has this name"}}
		}
	}
	return name, nil
}

func (svc *Service) checkGroups(ctx context.Context, ids []string) ([]string, error) {
	groups, err := svc.Store.ListGroups(ctx)
	if err != nil {
		return nil, err
	}
	known := map[string]bool{"": true}
	for _, g := range groups {
		known[g.ID] = true
	}
	ids = slices.Clone(ids)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	for _, id := range ids {
		if !known[id] {
			return nil, &ValidationError{Errs: []string{"unknown group"}}
		}
	}
	return ids, nil
}

// CreateLocation adds a worker location. Until a worker joins it, it has
// no server key and offers no configs.
func (svc *Service) CreateLocation(ctx context.Context, name string, enabled bool, ls LocationSettings, groups []string) (*store.Location, error) {
	if !svc.Distributed() {
		return nil, errors.New("core: locations need distributed mode")
	}
	name, err := svc.checkLocationName(ctx, name, "")
	if err != nil {
		return nil, err
	}
	if err := ls.Validate(); err != nil {
		return nil, &ValidationError{Errs: []string{err.Error()}}
	}
	if groups, err = svc.checkGroups(ctx, groups); err != nil {
		return nil, err
	}
	b, err := json.Marshal(ls)
	if err != nil {
		return nil, err
	}
	l := &store.Location{Name: name, Enabled: enabled, Settings: string(b)}
	if err := svc.Store.CreateLocation(ctx, l, groups...); err != nil {
		return nil, locationErr(err)
	}
	return l, svc.apply(ctx)
}

// UpdateLocation changes a worker location. version is LocationInfo.Version
// of the location as the form showed it.
func (svc *Service) UpdateLocation(ctx context.Context, l *store.Location, version, name string, enabled bool, ls LocationSettings, groups []string) error {
	name, err := svc.checkLocationName(ctx, name, l.ID)
	if err != nil {
		return err
	}
	if err := ls.Validate(); err != nil {
		return &ValidationError{Errs: []string{err.Error()}}
	}
	if groups, err = svc.checkGroups(ctx, groups); err != nil {
		return err
	}
	b, err := json.Marshal(ls)
	if err != nil {
		return err
	}
	l.Name, l.Enabled, l.Settings = name, enabled, string(b)
	if err := svc.Store.UpdateLocation(ctx, l, version, groups); err != nil {
		return locationErr(err)
	}
	return svc.apply(ctx)
}

// locationErr is saveErr for a location.
func locationErr(err error) error {
	if errors.Is(err, store.ErrConflict) {
		return &ValidationError{Errs: []string{"another location has this name"}}
	}
	if errors.Is(err, store.ErrChanged) {
		return &ValidationError{Errs: []string{"location.err_changed"}}
	}
	return saveErr(err)
}

// SaveMainLocation changes the main server's location: its name, whether
// it serves clients, the groups that may use it and how long workers keep
// going without it. version is as for UpdateLocation.
func (svc *Service) SaveMainLocation(ctx context.Context, version, name string, enabled bool, groups []string, offlineHours int) error {
	if name != "" {
		var err error
		if name, err = svc.checkLocationName(ctx, name, store.MainLocation); err != nil {
			return err
		}
	}
	groups, err := svc.checkGroups(ctx, groups)
	if err != nil {
		return err
	}
	may, err := svc.Store.LocationGroups(ctx)
	if err != nil {
		return err
	}
	if _, _, err := svc.saveSettings(ctx, func(s *Settings) error {
		if li := svc.mainInfo(*s, may); li.Version() != version {
			return store.ErrChanged
		}
		s.LocationName, s.MainLocationOff, s.WorkerOfflineHours = name, !enabled, offlineHours
		return nil
	}, &store.MainGroups{Was: groupsOf(may, store.MainLocation), Is: groups}); err != nil {
		return locationErr(err)
	}
	return svc.apply(ctx)
}

// WidenError is returned for a change that would let clients use
// locations they may not use now. Clients names them.
type WidenError struct {
	Clients []string
	// Access: they could reach more, rather than use more locations.
	Access bool
}

func (e *WidenError) Error() string {
	if e.Access {
		return fmt.Sprintf("core: the change would let clients reach more: %s", strings.Join(e.Clients, ", "))
	}
	return fmt.Sprintf("core: the change would let clients use more locations: %s", strings.Join(e.Clients, ", "))
}

// maxWidenNames bounds the clients a WidenError names.
const maxWidenNames = 20

// widenErr turns a store.WidenError into a WidenError that names the
// clients.
func (svc *Service) widenErr(ctx context.Context, err error) error {
	var we *store.WidenError
	if !errors.As(err, &we) {
		return err
	}
	out := &WidenError{Access: we.Access}
	for i, id := range we.ClientIDs {
		if i == maxWidenNames {
			out.Clients = append(out.Clients, fmt.Sprintf("+%d", len(we.ClientIDs)-i))
			break
		}
		name := id
		if c, err := svc.Store.GetClient(ctx, id); err == nil {
			name = c.Name
		}
		out.Clients = append(out.Clients, name)
	}
	return out
}

// DeleteLocation removes a worker location. Its worker is refused from now
// on and disconnects its clients. A client narrowed to this location alone
// would fall back to all of its group's locations, so the location is not
// deleted while there is one: a *WidenError names them.
func (svc *Service) DeleteLocation(ctx context.Context, l *store.Location) error {
	if err := svc.Store.DeleteLocation(ctx, l.ID); err != nil {
		return svc.widenErr(ctx, err)
	}
	svc.resetLocationStats(l.ID)
	return svc.apply(ctx)
}

// DeleteGroup removes a group. Its clients become clients without a group,
// and keep the locations they may use now: a client that could then use
// another is narrowed to its current ones. A client that may use none
// would fall back to all of theirs, so the group is not deleted while
// there is one: a *WidenError names them. The group is deleted even if
// WireGuard cannot be updated; Sync logs that and the status shows it. It
// returns what the clients of the group could reach.
func (svc *Service) DeleteGroup(ctx context.Context, id string) (store.GroupAccess, error) {
	access, err := svc.Store.DeleteGroup(ctx, id)
	if err != nil {
		return access, svc.widenErr(ctx, err)
	}
	_ = svc.Sync(ctx)
	return access, nil
}

// ---- joining ----

// CreateJoinToken returns a new join secret for a location, replacing any
// earlier one. The worker that uses it replaces the location's current
// worker.
func (svc *Service) CreateJoinToken(ctx context.Context, l *store.Location) ([]byte, time.Time, error) {
	secret := secure.RandomBytes(JoinSecretLen)
	exp := time.Now().Add(JoinTokenLifetime)
	if err := svc.Store.SetLocationJoin(ctx, l.ID, hashSecret(secret), exp.Unix()); err != nil {
		return nil, time.Time{}, err
	}
	return secret, exp, nil
}

func hashSecret(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// JoinSecretHash is the hash under which a join token's secret is stored
// (store.Location.JoinHash).
func JoinSecretHash(secret []byte) string { return hashSecret(secret) }

// JoinRequest is what a worker sends to join its location.
type JoinRequest struct {
	Secret         []byte
	Pin            string // SHA-256 of the worker's TLS public key
	PublicKey      string // its WireGuard public key
	Implementation string
	Version        string
}

// ErrJoin is returned for a join token that is unknown, used or expired.
var ErrJoin = errors.New("core: the join token is invalid, used or expired")

// JoinLocation spends a join token: the location is served by the worker
// from now on, and any worker that served it before is refused.
func (svc *Service) JoinLocation(ctx context.Context, r JoinRequest, ip string) (*store.Location, error) {
	if !svc.Distributed() || len(r.Secret) != JoinSecretLen {
		return nil, ErrJoin
	}
	if !wg.ValidKey(r.PublicKey) || !validImplementation(r.Implementation) || !versionRe.MatchString(r.Version) ||
		len(r.Pin) != 64 || !idRe.MatchString(r.Pin) {
		return nil, &ValidationError{Errs: []string{"invalid join request"}}
	}
	l, err := svc.Store.JoinLocation(ctx, hashSecret(r.Secret), time.Now().Unix(), r.Pin, r.PublicKey, r.Implementation, r.Version)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrJoin
	}
	if errors.Is(err, store.ErrConflict) {
		return nil, &ValidationError{Errs: []string{"this worker already serves another location"}}
	}
	if err != nil {
		return nil, err
	}
	svc.Audit(ctx, nil, ip, "location.joined", l.Name, fmt.Sprintf("worker %s (%s), WireGuard key %s", r.Version, r.Implementation, r.PublicKey))
	svc.resetLocationStats(l.ID)
	svc.notifyChange()
	return l, nil
}

// resetLocationStats forgets the status and statistics of location id,
// after its worker was replaced or the location deleted in the database.
// A report read before then no longer counts.
func (svc *Service) resetLocationStats(id string) {
	svc.statsMu.Lock()
	defer svc.statsMu.Unlock()
	delete(svc.remote, id)
	delete(svc.locStatus, id)
	delete(svc.removals, id)
	delete(svc.givenHash, id)
	delete(svc.served, id)
	if svc.givenFrom == nil {
		svc.givenFrom = map[string]time.Time{}
	}
	svc.givenFrom[id] = time.Unix(0, 0) // another worker was given nothing before
	if svc.statsGen == nil {
		svc.statsGen = map[string]uint64{}
	}
	svc.statsGen[id]++
}

func validImplementation(s string) bool { return s == "wireguard" || s == "amneziawg" || s == "mock" }

// WorkerByPin returns the location whose worker has the TLS key pin, if
// it is a worker of this distributed setup.
func (svc *Service) WorkerByPin(ctx context.Context, pin string) (*store.Location, error) {
	if !svc.Distributed() || pin == "" {
		return nil, store.ErrNotFound
	}
	return svc.Store.GetLocationByPin(ctx, pin)
}

// ErrNoClusterAddress is returned while no address for workers is known.
var ErrNoClusterAddress = errors.New("core: set the server's endpoint, or WGSUI_CLUSTER_ADDRESS, so workers can reach it")

// ClusterAddress returns the host:port at which workers reach this server:
// the configured address, or the WireGuard endpoint's host with the port
// the main server listens on for workers.
func (svc *Service) ClusterAddress(ctx context.Context) (string, error) {
	if svc.Cfg.Cluster.Address != "" {
		return svc.Cfg.Cluster.Address, nil
	}
	s, err := svc.Settings(ctx)
	if err != nil {
		return "", err
	}
	host := s.Endpoint
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	_, port, err := net.SplitHostPort(svc.Cfg.Cluster.Listen)
	if host == "" || err != nil {
		return "", ErrNoClusterAddress
	}
	return net.JoinHostPort(host, port), nil
}

// ---- status ----

// Report is what a worker tells the main server about itself.
type Report struct {
	Version        string
	Implementation string
	Applied        string // hash of the snapshot it runs
	Error          string // its last error applying it
	LimitsError    string // why the speed limits do not hold there
	Peers          []wg.PeerStat
	// Removed are the last statistics of the peers it removed, numbered
	// since the worker's start Run: one that comes again is known by that.
	Removed []RemovedPeer
	Run     string
	// Seq is higher with each report of a run; 0: not known.
	Seq int64
}

// RemovedPeer is a peer that a worker removed.
type RemovedPeer struct {
	wg.PeerStat
	N int64
}

// MaxReportRemoved bounds the removed peers that a worker can send.
const MaxReportRemoved = 1 << 12

// maxLastReadings is how often one report can say what a client moved last that
// the location does not serve any more, besides once for each time that it was
// given the client again: a peer can be added and removed again before the
// worker reports it.
const maxLastReadings = 4

// removals is what was taken in of a worker's Report.Removed.
type removals struct {
	run string
	n   int64
	seq int64 // of the last report
	// before are the runs that this one replaced, the last ones: a report of
	// one can come late, or two run at the same time.
	before []removals
	back   int // how often it was one of them again
}

// of returns s for a report of run.
func (s removals) of(run string) removals {
	if s.run == run {
		return s
	}
	next, before := removals{run: run, back: s.back}, s.before
	if i := slices.IndexFunc(before, func(b removals) bool { return b.run == run }); i >= 0 {
		next.n, next.seq, next.back = before[i].n, before[i].seq, s.back+1
		before = slices.Delete(slices.Clone(before), i, i+1)
	}
	if s.run != "" {
		before = append(slices.Clone(before), removals{run: s.run, n: s.n, seq: s.seq})
	}
	next.before = before[max(len(before)-maxRuns, 0):]
	return next
}

// maxRuns is how many of them are kept.
const maxRuns = 16

// servedKey is a key that a location was given, and the client that had it.
type servedKey struct {
	client *store.Client
	since  time.Time // when the location was given it with this client first
	has    time.Time // when it had applied that; zero: that is not known
	until  time.Time // when it was no longer given; zero: it still is
	heard  time.Time // when the worker reported first since then
	told   bool      // the worker said since then what it moved last
	before bool      // or, once, what it moved before it was added again
	again  int       // how often it was given the key again after a time without it
	former []formerKey
}

// readings returns how many of a peer's last readings can count for s once it
// is not given the key any more: the location removed the peer no more often
// than it was given the key, and sometimes when it was made anew.
func (s servedKey) readings() int { return maxLastReadings + s.again }

// formerKey is a client that had a key before another one got it: a peer that
// was added when it had it is its, though its statistics come later.
type formerKey struct {
	servedKey
	left int // how many readings still count for it
}

// maxFormer is how many of them are kept for a key, the last ones.
const maxFormer = 16

// addedSlack is by how much a worker's word of when it added a peer can
// differ from this server's clock (see cluster.clockSlack), in whole seconds.
const addedSlack = 6 * time.Second

const (
	// servedAfter is for how long after the worker's first report since then
	// what the key moved still counts: one that has contact again may report
	// before it removes the peer.
	servedAfter = 15 * time.Minute
	// servedLong is for how long that report is waited for.
	servedLong = 30 * 24 * time.Hour
)

// over reports whether what the key moved does not count any more.
func (s servedKey) over(now time.Time) bool {
	return !s.heard.IsZero() && now.Sub(s.heard) >= servedAfter || !s.until.IsZero() && now.Sub(s.until) >= servedLong
}

// NoteGiven records that the location id is given the snapshot snap: what its
// clients moved there counts, see LocationReport.
func (svc *Service) NoteGiven(id string, snap *Snapshot) {
	now, clients := time.Now(), snap.served
	svc.statsMu.Lock()
	defer svc.statsMu.Unlock()
	if svc.served == nil {
		svc.served = map[string]map[string]servedKey{}
	}
	if svc.givenFrom == nil {
		svc.givenFrom = map[string]time.Time{}
	}
	if svc.givenFrom[id].IsZero() {
		svc.givenFrom[id] = now
	}
	delete(svc.givenHash, id) // until NoteHash
	next := make(map[string]servedKey, len(clients))
	for _, c := range clients {
		next[c.PublicKey] = servedKey{client: c, since: now}
	}
	for k, s := range svc.served[id] {
		away := !s.until.IsZero()
		if !away {
			s.until = now
			if id == store.MainLocation { // read all the time, without a report
				s.heard = now
			}
		}
		n, ok := next[k]
		switch {
		case !ok && !s.over(now):
			next[k] = s
		case ok:
			former := s.former
			if s.client == nil || s.client.ID == n.client.ID {
				n.since, n.has, n.again = s.since, s.has, s.again
				if away {
					n.again++
				}
			} else {
				s.former = nil
				former = append(slices.Clone(former), formerKey{s, s.readings()})
			}
			n.former = joinFormer(slices.DeleteFunc(slices.Clone(former), func(f formerKey) bool { return f.over(now) }))
			next[k] = n
		}
	}
	svc.served[id] = next
}

// joinFormer leaves maxFormer of the former clients of a key: two of the same
// owner, one after the other, become one, or else the two oldest. None goes
// away: what it moved would count for nobody, and accounts that pass a key to
// each other quickly enough could go on beyond their limits.
func joinFormer(former []formerKey) []formerKey {
	for len(former) > maxFormer {
		i := 1
		for i < len(former) && former[i-1].client.OwnerID != former[i].client.OwnerID {
			i++
		}
		if i == len(former) {
			i = 1
		}
		former[i].since, former[i].left = former[i-1].since, former[i-1].left+former[i].left
		former = slices.Delete(former, i-1, i)
	}
	return former
}

// servedTo returns the client that had the key public at the location id when
// a peer with it was added there, and whether that is sure; nil when nothing
// is known of the key. That it was another one than the last is said only so
// often: a worker cannot go on counting for a client it had.
func (svc *Service) servedTo(id, public string, added time.Time) (*store.Client, bool) {
	svc.statsMu.Lock()
	defer svc.statsMu.Unlock()
	s := svc.served[id][public]
	if id != store.MainLocation && !added.IsZero() {
		added = added.Add(addedSlack)
	}
	if !added.Before(s.since) && !added.IsZero() {
		return s.client, s.client != nil
	}
	now := time.Now()
	oldest := -1
	for i := len(s.former) - 1; i >= 0; i-- {
		f := &s.former[i]
		if f.left <= 0 || f.over(now) {
			continue
		}
		if oldest = i; !added.IsZero() && !added.Before(f.since) {
			f.left--
			return f.client, true
		}
	}
	if oldest >= 0 {
		s.former[oldest].left--
		return s.former[oldest].client, false
	}
	return s.client, false
}

// servedSince returns since when the location id is given the client c with the
// key it has, and since when it has applied that; zero: not yet.
func (svc *Service) servedSince(id string, c *store.Client) (since, has time.Time) {
	svc.statsMu.Lock()
	defer svc.statsMu.Unlock()
	if s := svc.served[id][c.PublicKey]; s.until.IsZero() && s.client != nil && s.client.ID == c.ID {
		return s.since, s.has
	}
	return time.Time{}, time.Time{}
}

// givenTo reports whether the location id was last given the key of c for c, as
// far as known here, and not for another client.
func (svc *Service) givenTo(id string, c *store.Client) bool {
	svc.statsMu.Lock()
	defer svc.statsMu.Unlock()
	s := svc.served[id][c.PublicKey]
	return s.client == nil || !s.until.IsZero() || s.client.ID == c.ID
}

// NoteHash records the hash that the worker of the location id will know the
// snapshot by which NoteGiven was told last.
func (svc *Service) NoteHash(id, hash string) {
	svc.statsMu.Lock()
	defer svc.statsMu.Unlock()
	if svc.givenHash == nil {
		svc.givenHash = map[string]string{}
	}
	svc.givenHash[id] = hash
}

// noteApplied records that the location id has applied what it was given last.
// The caller holds statsMu.
func (svc *Service) noteApplied(id string, now time.Time) {
	for k, s := range svc.served[id] {
		if s.until.IsZero() && s.has.IsZero() {
			s.has = now
			svc.served[id][k] = s
		}
	}
}

// LocationStatus is the last report of a worker.
type LocationStatus struct {
	LastSeen       time.Time
	Version        string
	Implementation string
	Applied        string
	Error          string
	LimitsError    string
	// Complete is whether the last report had no error, and clients if the
	// location serves any: its worker does what it should and can tell who
	// is connected.
	Complete bool
}

// Online reports whether the worker was in contact in the last two minutes.
func (st LocationStatus) Online(now time.Time) bool {
	return !st.LastSeen.IsZero() && now.Sub(st.LastSeen) < 2*time.Minute
}

// MaxReportPeers bounds the clients whose statistics a worker can send.
const MaxReportPeers = 1 << 16

// remoteStale is when a worker's statistics are dropped.
const remoteStale = 10 * time.Minute

// ErrWorkerReplaced is returned for a report of a worker that is no
// longer its location's: it was replaced, or the location was deleted.
var ErrWorkerReplaced = errors.New("core: the location has another worker")

// ErrReportLate is returned for a report that is older than one that was taken
// in.
var ErrReportLate = errors.New("core: there was a later report")

// maxReportedError is how much of a worker's error is kept, in characters.
const maxReportedError = 500

// reportedError makes one line of what a worker reports as its error: that of
// a tool can have several, and be long.
func reportedError(s string) string {
	// Format characters (such as bidirectional overrides) could make the
	// message read differently than it is.
	s = strings.Join(strings.Fields(strings.Map(func(c rune) rune {
		switch {
		case unicode.IsControl(c):
			return ' '
		case unicode.Is(unicode.Cf, c), c == utf8.RuneError:
			return -1
		}
		return c
	}, s)), " ")
	if r := []rune(s); len(r) > maxReportedError {
		s = string(r[:maxReportedError-1]) + "…"
	}
	return s
}

// LocationReport records a report of the worker of l, whose key pin is
// l.TLSPin, and its clients' statistics. It returns ErrWorkerReplaced, and
// records nothing, if that worker is no longer the location's, and
// ErrReportLate if it had a later one of the same run.
func (svc *Service) LocationReport(ctx context.Context, l *store.Location, r Report) error {
	now := time.Now()
	if !versionRe.MatchString(r.Version) {
		r.Version = "unknown"
	}
	if !validImplementation(r.Implementation) {
		r.Implementation = "unknown"
	}
	if len(r.Applied) != 64 || !idRe.MatchString(r.Applied) {
		r.Applied = ""
	}
	r.Error, r.LimitsError = reportedError(r.Error), reportedError(r.LimitsError)
	if len(r.Peers) > MaxReportPeers {
		r.Peers = r.Peers[:MaxReportPeers]
	}
	if r.Run = strings.ToValidUTF8(r.Run, ""); len(r.Run) > 64 {
		r.Run = ""
	}
	// A worker's statistics count only for the clients it serves, so a
	// worker cannot make a client of another location look connected.
	keys, may, err := svc.servedKeys(ctx, l)
	if err != nil {
		svc.Log.Warn("cannot check a worker's statistics; ignoring them", "location", l.ID, "err", err)
	}
	peers := make([]wg.PeerStat, 0, len(r.Peers))
	listed := make(map[string]bool, len(r.Peers))
	for _, p := range r.Peers {
		p.Run = r.Run
		listed[p.PublicKey] = true
		if keys[p.PublicKey] {
			peers = append(peers, p)
		}
	}
	r.Peers = peers
	// One that cannot read its interface sends none.
	complete := err == nil && r.Error == "" && (len(peers) > 0 || len(keys) == 0)
	// A join changes the key, then resets the status: the report counts
	// only if its worker is still the location's after this reading and
	// no reset came in between. The database is read without the lock,
	// so a slow database does not hold up the statistics of the others.
	svc.statsMu.Lock()
	gen := svc.statsGen[l.ID]
	svc.statsMu.Unlock()
	cur, err := svc.Store.GetLocation(ctx, l.ID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && (l.TLSPin == "" || cur.TLSPin != l.TLSPin)) {
		err = ErrWorkerReplaced
	}
	if err != nil {
		return err
	}
	prev, err := svc.takeReport(l, r, gen, now, complete, keys, may, listed)
	if err != nil {
		return err
	}
	// The database records contact at most once a minute, and only while
	// the worker is still the location's.
	if prev == nil || now.Sub(time.Unix(cur.LastSeen, 0)).Abs() >= time.Minute || prev.Version != r.Version || cur.AppVersion != r.Version {
		if err := svc.Store.TouchLocation(ctx, l.ID, l.TLSPin, now.Unix(), r.Implementation, r.Version); err != nil {
			svc.Log.Warn("recording worker contact failed", "location", l.ID, "err", err)
		}
	}
	return nil
}

// takeReport takes in a report for LocationReport, unless the location's
// statistics were reset since gen, and returns the status before it. keys are
// the clients that the location serves (nil if that is not known), may those
// that may use it, and listed those that the report has.
func (svc *Service) takeReport(l *store.Location, r Report, gen uint64, now time.Time, complete bool, keys, may, listed map[string]bool) (*LocationStatus, error) {
	svc.statsMu.Lock()
	defer svc.statsMu.Unlock() // also at a panic, after which the server goes on
	if svc.statsGen[l.ID] != gen {
		return nil, ErrWorkerReplaced
	}
	was := svc.removals[l.ID]
	seen := was.of(r.Run)
	if r.Seq > 0 && r.Seq <= seen.seq {
		// It was on its way for long: its counters are lower than those of a
		// later one, and would seem to have begun anew.
		return nil, ErrReportLate
	}
	if seen.back > was.back && seen.back%360 == 3 {
		svc.Log.Warn("two workers report as the same one: was its state directory copied to another host? Each worker needs its own; remove one of the two", "location", l.ID, "name", l.Name)
	}
	if svc.locStatus == nil {
		svc.locStatus = map[string]*LocationStatus{}
		svc.remote = map[string]*wg.Collector{}
	}
	prev := svc.locStatus[l.ID]
	svc.locStatus[l.ID] = &LocationStatus{LastSeen: now, Version: r.Version, Implementation: r.Implementation, Applied: r.Applied, Error: r.Error, LimitsError: r.LimitsError, Complete: complete}
	c := svc.remote[l.ID]
	if c == nil {
		c = wg.NewCollector(nil, svc.Cfg.WireGuard.StatsInterval, time.Hour, svc.Log)
		svc.remote[l.ID] = c
	}
	if svc.removals == nil {
		svc.removals = map[string]removals{}
	}
	seen.seq = max(seen.seq, r.Seq)
	// What a client moved last counts also when the location does not serve
	// it any more, as after its access ended, but only once and not long
	// after that: a worker cannot go on counting for it. Nothing is known of
	// what the location was given before this server was started, so there
	// it is enough that the client may use it.
	if svc.givenFrom == nil {
		svc.givenFrom = map[string]time.Time{}
	}
	if svc.givenFrom[l.ID].IsZero() {
		svc.givenFrom[l.ID] = now
	}
	given, from := svc.served[l.ID], svc.givenFrom[l.ID]
	if given == nil {
		given = map[string]servedKey{}
		if svc.served == nil {
			svc.served = map[string]map[string]servedKey{}
		}
		svc.served[l.ID] = given
	}
	for k, s := range given {
		if keys == nil {
			break
		}
		for i := range s.former {
			if s.former[i].heard.IsZero() {
				s.former[i].heard = now
			}
		}
		if keys[k] {
			s = servedKey{client: s.client, since: s.since, has: s.has, again: s.again, former: s.former}
		} else {
			if s.until.IsZero() {
				s.until = now
			}
			if s.heard.IsZero() {
				s.heard = now
			}
		}
		given[k] = s
	}
	if r.Applied != "" && r.Applied == svc.givenHash[l.ID] {
		svc.noteApplied(l.ID, now)
	}
	var removed []wg.PeerStat
	last := map[string]int{} // how often a key's still counts, though it is not served
	for _, p := range r.Removed {
		if p.N <= seen.n {
			continue
		}
		seen.n = p.N
		left, known := last[p.PublicKey]
		if !known && !keys[p.PublicKey] {
			s, ok := given[p.PublicKey]
			if !ok && may[p.PublicKey] && now.Sub(from) < servedAfter {
				s, ok = servedKey{until: now, heard: now}, true
			}
			counts := ok && !s.told && !s.over(now)
			if counts {
				left = s.readings()
			}
			if counts && keys != nil {
				if listed[p.PublicKey] && !s.before {
					s.before = true // it was added again, and is removed once more
				} else {
					s.told = true
				}
				given[p.PublicKey] = s
			}
		}
		if left > 0 || keys[p.PublicKey] {
			p.Run = r.Run
			removed = append(removed, p.PeerStat)
		}
		last[p.PublicKey] = left - 1
	}
	svc.removals[l.ID] = seen
	c.IngestAll(r.Peers, removed, now) // before a later report
	return prev, nil
}

// LocationStatusOf returns the last report of a worker location.
func (svc *Service) LocationStatusOf(id string) (LocationStatus, bool) {
	svc.statsMu.Lock()
	defer svc.statsMu.Unlock()
	st, ok := svc.locStatus[id]
	if !ok {
		return LocationStatus{}, false
	}
	return *st, true
}

// LocationStat is a client's statistics at one location.
type LocationStat struct {
	Location string
	Stat     wg.PeerStat
}

// collectors returns the main server's collector and those of the workers
// that reported recently, keyed by location.
func (svc *Service) collectors() map[string]*wg.Collector {
	out := map[string]*wg.Collector{store.MainLocation: svc.Collector}
	svc.statsMu.Lock()
	defer svc.statsMu.Unlock()
	now := time.Now()
	for id, c := range svc.remote {
		if st := svc.locStatus[id]; st != nil && now.Sub(st.LastSeen) < remoteStale {
			out[id] = c
		}
	}
	return out
}

// keySeen reports whether the statistics know the key public at any location,
// also of a worker that has not reported for a while, or whether they were
// not read yet: those of this server, or of a worker for the clients of
// group, which may still have a client with the key. The statistics of other
// workers do not count for a client in this group.
func (svc *Service) keySeen(ctx context.Context, public, group string) bool {
	if at, _ := svc.Collector.Healthy(); at.IsZero() {
		return true
	}
	workers, err := svc.Store.ListLocations(ctx)
	if err != nil {
		return true
	}
	groups, err := svc.Store.LocationGroups(ctx)
	if err != nil {
		return true
	}
	if _, ok := svc.Collector.Stat(public); ok {
		return true
	}
	svc.statsMu.Lock()
	defer svc.statsMu.Unlock()
	for _, l := range workers {
		if l.Joined() && l.Enabled && svc.remote[l.ID] == nil && slices.Contains(groups[group], l.ID) {
			return true
		}
	}
	for _, c := range svc.remote {
		if _, ok := c.Stat(public); ok {
			return true
		}
	}
	return false
}

// PeerStats returns every peer's statistics across all locations: traffic
// added up, and the handshake and endpoint of the latest location.
func (svc *Service) PeerStats() map[string]wg.PeerStat {
	out := map[string]wg.PeerStat{}
	for _, c := range svc.collectors() {
		for k, st := range c.All() {
			if cur, ok := out[k]; ok {
				st.RxBytes = wg.AddBytes(st.RxBytes, cur.RxBytes)
				st.TxBytes = wg.AddBytes(st.TxBytes, cur.TxBytes)
				if cur.LatestHandshake.After(st.LatestHandshake) {
					st.LatestHandshake, st.Endpoint = cur.LatestHandshake, cur.Endpoint
				}
			}
			out[k] = st
		}
	}
	return out
}

// PeerStat returns one peer's statistics across all locations.
func (svc *Service) PeerStat(pub string) (wg.PeerStat, bool) {
	var (
		out wg.PeerStat
		has bool
	)
	for _, st := range svc.PeerStatsAt(pub) {
		if !has || st.Stat.LatestHandshake.After(out.LatestHandshake) {
			out.LatestHandshake, out.Endpoint = st.Stat.LatestHandshake, st.Stat.Endpoint
		}
		out.PublicKey = pub
		out.RxBytes = wg.AddBytes(out.RxBytes, st.Stat.RxBytes)
		out.TxBytes = wg.AddBytes(out.TxBytes, st.Stat.TxBytes)
		has = true
	}
	return out, has
}

// PeerStatsAt returns a peer's statistics at each location that has them.
func (svc *Service) PeerStatsAt(pub string) []LocationStat {
	var out []LocationStat
	for id, c := range svc.collectors() {
		if st, ok := c.Stat(pub); ok {
			out = append(out, LocationStat{Location: id, Stat: st})
		}
	}
	slices.SortFunc(out, func(a, b LocationStat) int { return strings.Compare(a.Location, b.Location) })
	return out
}

// LocationPeerStats returns the statistics of the clients at one location,
// by public key (nil when its worker has not reported recently).
func (svc *Service) LocationPeerStats(id string) map[string]wg.PeerStat {
	if c := svc.collectors()[id]; c != nil {
		return c.All()
	}
	return nil
}

// PeerHistory returns a peer's throughput history at the location of its
// latest handshake.
func (svc *Service) PeerHistory(pub string) []wg.Sample {
	best, at := "", time.Time{}
	for _, st := range svc.PeerStatsAt(pub) {
		if best == "" || st.Stat.LatestHandshake.After(at) {
			best, at = st.Location, st.Stat.LatestHandshake
		}
	}
	if best == "" {
		return nil
	}
	return svc.collectors()[best].History(pub)
}

// statsState is the part of Service that tracks workers.
type statsState struct {
	statsMu   sync.Mutex
	remote    map[string]*wg.Collector
	locStatus map[string]*LocationStatus
	statsGen  map[string]uint64               // per location, counts the resets
	served    map[string]map[string]servedKey // per location, by public key
	givenFrom map[string]time.Time            // per location: when it was given something first, as far as known here
	removals  map[string]removals
	givenHash map[string]string // see NoteHash

	changeMu sync.Mutex
	changed  chan struct{}
}

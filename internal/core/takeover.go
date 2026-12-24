package core

import (
	"cmp"
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// MaxTakeOverPeers bounds how many clients are taken over at once.
const MaxTakeOverPeers = 1000

// maxTakeOverProblems bounds how many problems a plan lists.
const maxTakeOverProblems = 50

// Note is a text for the user: a key of the translations and what goes into
// it.
type Note struct {
	Key  string
	Args []any
}

// TakeOverPlan is what taking over an existing WireGuard server does: its
// key, port and networks become those of this server and its peers clients,
// so that the devices go on without a change.
type TakeOverPlan struct {
	PublicKey string // of the server taken over
	// NewKey: this server gets its key and settings. Otherwise it has them
	// already, and only clients are added.
	NewKey        bool
	Before, After Settings
	// Port is the one that the devices connect to: After.ListenPort, unless
	// this server keeps its own (KeepPort), which that one leads to.
	Port     int
	KeepPort bool
	// OwnAddress are the server's addresses that were those of their
	// networks, for which it gets others.
	OwnAddress []string
	Peers      []TakeOverPeer
	Ignored    []string // settings of the file that are left out
	// Problems are why it cannot be taken over (none: it can).
	Problems []Note

	private  string
	raw      string // the stored settings, and whether there are any
	had      bool
	ownKey   string
	used     map[netip.Addr]bool
	existing []*store.Client
	routing  *Routing
}

// TakeOverPeer is a peer of the server that is taken over.
type TakeOverPeer struct {
	Line          int
	Name, Email   string
	PublicKey     string
	PSK, Endpoint bool
	Addresses     []netip.Prefix // none: it gets a free one
	Routed        []netip.Prefix
	NoRoute       []netip.Prefix // those of Routed that this server makes no route to
	Known         bool           // there is a client with this key already

	psk string
}

// TakeOverChoice is what an administrator chose for a peer of the plan.
type TakeOverChoice struct {
	Take bool
	Name string
}

var quickNotes = map[wg.QuickErrorKind]string{
	wg.QuickNoText:   "takeover.err_text",
	wg.QuickLine:     "takeover.err_line",
	wg.QuickSection:  "takeover.err_section",
	wg.QuickSetting:  "takeover.err_setting",
	wg.QuickValue:    "takeover.err_value",
	wg.QuickMissing:  "takeover.err_missing",
	wg.QuickTwice:    "takeover.err_twice",
	wg.QuickNoServer: "takeover.err_no_server",
}

func (p *TakeOverPlan) problem(key string, args ...any) {
	if len(p.Problems) < maxTakeOverProblems {
		p.Problems = append(p.Problems, Note{key, args})
	} else if len(p.Problems) == maxTakeOverProblems {
		p.Problems = append(p.Problems, Note{Key: "import.err_more"})
	}
}

// PlanTakeOver reads data, the configuration of a WireGuard server
// (wg0.conf), and says what taking it over would do. It changes nothing. With
// keepPort this server goes on to listen on its own port, as in a container
// whose ports are published. from is the address the administrator is
// connected from, which no route may cut off.
func (svc *Service) PlanTakeOver(ctx context.Context, data []byte, keepPort bool, from netip.Addr) (*TakeOverPlan, error) {
	p := &TakeOverPlan{KeepPort: keepPort, used: map[netip.Addr]bool{}}
	q, errs := wg.ParseQuick(data)
	for _, e := range errs {
		n := Note{Key: quickNotes[e.Kind]}
		if e.Line > 0 {
			n.Args = append(n.Args, e.Line)
		}
		if e.What != "" {
			n.Args = append(n.Args, e.What)
		}
		p.Problems = append(p.Problems, n)
	}
	if len(errs) > 0 {
		return p, nil
	}
	p.private, p.Ignored = q.PrivateKey, q.Ignored
	var err error
	if p.PublicKey, err = wg.PublicKey(q.PrivateKey); err != nil {
		return nil, err
	}
	if p.routing = svc.Routing(ctx, from, p.PublicKey); p.routing.Unknown {
		p.problem("settings.err_routed_database")
	}
	if p.raw, p.had, err = svc.Store.GetSetting(ctx, settingsKey); err != nil {
		return nil, err
	}
	if p.Before, err = decodeSettings(svc.Cfg, p.raw, p.had); err != nil {
		return nil, err
	}
	if p.After, err = decodeSettings(svc.Cfg, p.raw, p.had); err != nil { // sharing nothing
		return nil, err
	}
	if p.ownKey, err = svc.ServerPublicKey(ctx); err != nil {
		return nil, err
	}
	if p.existing, err = svc.Store.ListClients(ctx, storeAll); err != nil {
		return nil, err
	}
	p.NewKey, p.Port = p.PublicKey != p.ownKey, p.After.ListenPort

	if svc.Distributed() && p.After.MainLocationOff {
		p.problem("takeover.err_main_off")
	}
	if q.ListenPort > 0 {
		p.Port = q.ListenPort
	}
	switch n := len(q.Peers); {
	case n == 0:
		p.problem("takeover.err_no_peers")
	case n > MaxTakeOverPeers:
		p.problem("takeover.err_too_many", n, MaxTakeOverPeers)
		return p, nil
	case n == 1 && q.Peers[0].Endpoint && slices.ContainsFunc(q.Peers[0].AllowedIPs, func(a netip.Prefix) bool { return a.Bits() == 0 }):
		p.problem("takeover.err_client_config")
		return p, nil
	}
	if p.NewKey {
		// The clients there are know this server by its own key.
		if n := len(p.existing); n > 0 {
			p.problem("takeover.err_clients", n)
			return p, nil
		}
		svc.planSettings(p, q)
	}
	if len(p.Problems) == 0 {
		p.planPeers(q)
	}
	return p, nil
}

// planSettings plans the settings that come from the file.
func (svc *Service) planSettings(p *TakeOverPlan, q *wg.QuickConfig) {
	awg := svc.Cfg.WireGuard.Implementation == "amneziawg"
	switch {
	case len(q.Unsupported) > 0 && awg:
		p.problem("takeover.err_amnezia_newer", strings.Join(q.Unsupported, ", "))
	case !awg && (q.Amnezia.Enabled() || len(q.Unsupported) > 0):
		p.problem("takeover.err_amnezia")
	case awg:
		p.After.Amnezia = q.Amnezia
	}
	if q.ListenPort == 0 {
		p.problem("takeover.err_missing", q.Line, "ListenPort")
	}
	if len(q.Addresses) == 0 {
		p.problem("takeover.err_no_address")
		return
	}
	var taken map[netip.Addr]bool
	for i, a := range q.Addresses {
		if a.IsSingleIP() {
			p.problem("takeover.err_address_net", a.Addr().String())
			return
		}
		if a.Addr().Is6() && svc.Cfg.WireGuard.Implementation != "mock" && !ipv6Available() {
			p.problem("takeover.err_ipv6", a.String())
			return
		}
		if a.Addr() != a.Masked().Addr() || a.Bits() >= a.Addr().BitLen()-1 {
			continue // a network of two addresses has none of its own, and is too small
		}
		// The address of the network itself, which some programs give the
		// server. The devices do not need to know which it has.
		if taken == nil {
			taken = map[netip.Addr]bool{}
			for _, peer := range q.Peers {
				for _, n := range peer.AllowedIPs {
					taken[n.Addr()] = true
				}
			}
		}
		free, err := wg.Allocate([]netip.Prefix{a}, taken)
		if err != nil {
			p.problem("takeover.err_no_free_server", a.Addr().String())
			return
		}
		q.Addresses[i] = netip.PrefixFrom(free[0].Addr(), a.Bits())
		p.OwnAddress = append(p.OwnAddress, a.Addr().String())
	}
	for _, a := range q.Addresses {
		if addr, cut := p.routing.CutsOffVPN(a); cut {
			p.problem("settings.err_routed_cut", a.Masked().String(), addr.String())
		}
	}
	p.After.Addresses = wg.Strings(q.Addresses)
	if !p.KeepPort {
		p.After.ListenPort = p.Port
	}
	// What new clients are told.
	if p.Port != p.After.ListenPort || wg.HasPort(p.After.Endpoint) {
		p.After.Endpoint = wg.WithPort(p.After.Endpoint, p.Port)
	}
	if q.MTU > 0 {
		p.After.MTU = q.MTU
	}
	if err := p.After.Validate(); err != nil {
		for _, e := range strings.Split(err.Error(), "\n") {
			p.problem("takeover.err_settings", e)
		}
	}
}

// planPeers plans the clients: the address each has in the VPN, the networks
// behind it, and that nothing is there twice. WireGuard itself sends what
// two peers have to the last one; here that is a mistake to be corrected.
func (p *TakeOverPlan) planPeers(q *wg.QuickConfig) {
	nets := p.After.ServerNetworks()
	for _, n := range nets {
		p.used[n.Addr()] = true
	}
	known := map[string]bool{}
	var routes []routedNet
	added := map[netip.Prefix]bool{} // to the routes of the settings
	for _, c := range p.existing {
		known[c.PublicKey] = true
		addrs, _ := wg.ParsePrefixes(c.Addresses)
		for _, a := range addrs {
			p.used[a.Addr()] = true
		}
		rs, _ := wg.ParsePrefixes(c.RoutedIPs)
		for _, r := range rs {
			routes = append(routes, routedNet{r.Masked(), 0})
		}
	}
	lines := map[string]int{}
	for _, qp := range q.Peers {
		t := TakeOverPeer{Line: qp.Line, Name: qp.Name, PublicKey: qp.PublicKey, PSK: qp.PresharedKey != "", Endpoint: qp.Endpoint && !q.Saved, psk: qp.PresharedKey}
		if e, ok := NormalizeEmail(qp.Email); ok {
			t.Email = e
		}
		if first, dup := lines[qp.PublicKey]; dup {
			p.problem("takeover.err_key_twice", qp.Line, first)
			continue
		}
		lines[qp.PublicKey] = qp.Line
		if qp.PublicKey == p.PublicKey {
			p.problem("takeover.err_key_server", qp.Line)
			continue
		}
		if t.Known = known[qp.PublicKey]; t.Known {
			p.Peers = append(p.Peers, t)
			continue
		}
		family := map[bool]bool{}
		for _, a := range qp.AllowedIPs {
			if len(t.Routed) > maxListEntries {
				break
			}
			switch {
			case wg.ContainedIn(a, nets) && a.IsSingleIP():
				switch {
				case slices.Contains(t.Addresses, a):
				case p.used[a.Addr()]:
					p.problem("takeover.err_address_taken", qp.Line, a.Addr().String())
				case family[a.Addr().Is4()]:
					p.problem("takeover.err_address_more", qp.Line, a.Addr().String())
				default:
					family[a.Addr().Is4()], p.used[a.Addr()] = true, true
					t.Addresses = append(t.Addresses, a)
				}
			case slices.ContainsFunc(nets, func(n netip.Prefix) bool { return a.Masked().Overlaps(n.Masked()) }):
				p.problem("takeover.err_network_vpn", qp.Line, a.Masked().String())
			default:
				if m := a.Masked(); !slices.Contains(t.Routed, m) {
					t.Routed = append(t.Routed, m)
				}
			}
		}
		if len(t.Routed) > maxListEntries {
			p.problem("takeover.err_networks_many", qp.Line, maxListEntries)
			continue
		}
		for _, r := range t.Routed {
			routes = append(routes, routedNet{r, qp.Line})
			if !p.routing.can(r) || len(p.Before.RoutedNetworks)+len(added) >= maxRoutedNetworks {
				t.NoRoute = append(t.NoRoute, r)
			} else {
				added[r] = true
			}
		}
		if t.Name == "" && len(t.Addresses) > 0 {
			t.Name = t.Addresses[0].Addr().String()
		} else if t.Name == "" {
			t.Name = "peer " + t.PublicKey[:8]
		}
		p.Peers = append(p.Peers, t)
	}
	p.checkOverlaps(routes)
}

// routedNet is a network behind the peer in line, or behind a client (0).
type routedNet struct {
	net  netip.Prefix
	line int
}

// checkOverlaps names the networks that are behind two peers, or behind a
// peer and a client.
func (p *TakeOverPlan) checkOverlaps(routes []routedNet) {
	// A network comes before those in it.
	slices.SortFunc(routes, func(a, b routedNet) int {
		return cmp.Or(a.net.Addr().Compare(b.net.Addr()), a.net.Bits()-b.net.Bits(), a.line-b.line)
	})
	var found []Note
	var around []routedNet // the networks that the last one is in
	for _, r := range routes {
		for len(around) > 0 && !around[len(around)-1].net.Overlaps(r.net) {
			around = around[:len(around)-1]
		}
		if i := slices.IndexFunc(around, func(o routedNet) bool { return o.line != r.line }); i >= 0 {
			if o := around[i]; o.line > r.line {
				found = append(found, Note{"takeover.err_network_taken", []any{o.line, o.net.String(), r.net.String()}})
			} else {
				found = append(found, Note{"takeover.err_network_taken", []any{r.line, r.net.String(), o.net.String()}})
			}
		}
		around = append(around, r)
	}
	slices.SortStableFunc(found, func(a, b Note) int { return a.Args[0].(int) - b.Args[0].(int) })
	for _, n := range found {
		p.problem(n.Key, n.Args...)
	}
}

// ErrTakeOver is returned with the plan that has the problems.
var ErrTakeOver = errors.New("core: the server cannot be taken over")

// TakeOver takes over the server with the configuration data: the peers that
// choices, one for each of PlanTakeOver's, takes become clients in group, and
// everything is stored in one step or not at all. It is not applied until
// Sync. ErrTakeOver says that the plan it returns has problems, such as a
// client that was made since it was shown. Without clients and an error, all
// that choices takes are clients already.
func (svc *Service) TakeOver(ctx context.Context, data []byte, choices []TakeOverChoice, keepPort bool, from netip.Addr, group, by string) (*TakeOverPlan, []*store.Client, error) {
	svc.syncMu.Lock()
	defer svc.syncMu.Unlock()
	for try := 0; ; try++ {
		p, err := svc.PlanTakeOver(ctx, data, keepPort, from)
		if err != nil {
			return nil, nil, err
		}
		if len(p.Problems) > 0 {
			return p, nil, ErrTakeOver
		}
		clients, err := svc.takeOver(ctx, p, choices, group, by)
		switch {
		case errors.Is(err, store.ErrChanged) || errors.Is(err, store.ErrConflict):
			// Another server that uses the database changed something.
			if try < 4 {
				continue
			}
			p.problem("takeover.err_changed")
		case errors.Is(err, store.ErrNoGroup):
			p.problem("takeover.err_group")
		case err != nil:
			return nil, nil, err
		}
		if len(p.Problems) > 0 {
			return p, nil, ErrTakeOver
		}
		return p, clients, nil
	}
}

func (svc *Service) takeOver(ctx context.Context, p *TakeOverPlan, choices []TakeOverChoice, group, by string) ([]*store.Client, error) {
	if len(choices) != len(p.Peers) {
		p.problem("takeover.err_changed")
		return nil, nil
	}
	if svc.Distributed() {
		may, err := svc.Store.LocationGroups(ctx)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(may[group], store.MainLocation) {
			if _, err := svc.Store.GetGroup(ctx, group); group != "" && errors.Is(err, store.ErrNotFound) {
				return nil, store.ErrNoGroup
			}
			p.problem("takeover.err_group_location")
			return nil, nil
		}
	}
	nets := p.After.ServerNetworks()
	v := &ValidationError{}
	t := &store.TakeOver{Name: settingsKey, Old: p.raw, Had: p.had, KeyName: settingServerPublic, KeyWas: p.ownKey, Known: p.existing}
	routes, err := wg.ParsePrefixes(p.Before.RoutedNetworks)
	if err != nil {
		return nil, err
	}
	again := false
	for i, peer := range p.Peers {
		if !choices[i].Take || peer.Known {
			again = again || choices[i].Take
			continue
		}
		if len(peer.Addresses) == 0 {
			// Not an address that another peer of the file has, whether
			// or not it is taken now: its device can come later.
			var err error
			if peer.Addresses, err = wg.Allocate(nets, p.used); err != nil {
				p.problem("takeover.err_no_free", peer.Line)
				return nil, nil
			}
			for _, a := range peer.Addresses {
				p.used[a.Addr()] = true
			}
		}
		in := ClientInput{
			Name: choices[i].Name, Email: peer.Email, Enabled: true, Keepalive: -1, GroupID: group,
			Addresses: wg.Strings(peer.Addresses), RoutedIPs: wg.Strings(peer.Routed),
		}
		if in.Name = strings.TrimSpace(in.Name); in.Name == "" {
			in.Name = peer.Name
		}
		if in.normalize(v); v.err() != nil {
			p.problem("takeover.err_client", peer.Line, strings.Join(v.Errs, "; "))
			return nil, nil
		}
		c := &store.Client{ID: secure.RandomID(), CreatedBy: by}
		c.HandedAt = svc.handedAt(ctx, c, peer.PublicKey, group)
		c.PublicKey = peer.PublicKey
		if peer.psk != "" {
			var err error
			if c.PresharedKey, err = svc.Box.SealString(peer.psk, aadPSK(c.ID)); err != nil {
				return nil, err
			}
		}
		apply(c, &in)
		t.Clients = append(t.Clients, c)
		for _, n := range peer.Routed {
			if !slices.Contains(peer.NoRoute, n) {
				routes = append(routes, n)
			}
		}
	}
	if len(t.Clients) == 0 && again {
		return nil, nil
	}
	if len(t.Clients) == 0 {
		p.problem("takeover.err_none_chosen")
		return nil, nil
	}
	if p.NewKey {
		sealed, err := svc.Box.SealString(p.private, "server:private_key")
		if err != nil {
			return nil, err
		}
		t.Keys = map[string]string{settingServerPrivate: sealed, settingServerPublic: p.PublicKey}
	}
	p.After.RoutedNetworks = wg.MaskedStrings(outermost(routes))
	if p.NewKey || !slices.Equal(p.After.RoutedNetworks, p.Before.RoutedNetworks) {
		if err := p.After.Validate(); err != nil {
			p.problem("takeover.err_settings", err.Error())
			return nil, nil
		}
		if t.Settings, err = encodeSettings(p.After); err != nil {
			return nil, err
		}
	}
	if err := svc.Store.TakeOverServer(ctx, t); err != nil {
		return nil, err
	}
	return t.Clients, nil
}

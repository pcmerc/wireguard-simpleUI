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

// TakeOverFile is the configuration of a server to take over, and what an
// administrator was shown of it.
type TakeOverFile struct {
	Data []byte
	// ID names what was shown: it can be confirmed once ("": nothing was).
	ID string
	// NoRoute are the networks that it said get no route, and get none then
	// even if they could have one by now.
	NoRoute []netip.Prefix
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
	// Table is the routing table that the file names instead of the usual
	// one, or "off": then no routes are made for it here either.
	Table string
	// Warnings are what is to be known before it is taken over.
	Warnings []Note
	// Used: this was confirmed before, and clients are gone since.
	Used bool
	// Problems are why it cannot be taken over (none: it can).
	Problems []Note

	private  string
	raw      string // the stored settings, and whether there are any
	had      bool
	ownKey   string
	once     string
	used     map[netip.Addr]bool
	noRoute  map[netip.Prefix]bool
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
	// Taken says which of its addresses or networks a client that is here
	// already has: it cannot be taken over.
	Taken *Note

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

// NoRoute returns the networks of the plan that get no route.
func (p *TakeOverPlan) NoRoute() []netip.Prefix {
	var out []netip.Prefix
	for _, peer := range p.Peers {
		out = append(out, peer.NoRoute...)
	}
	return out
}

// PlanTakeOver reads the configuration of a WireGuard server (wg0.conf), and
// says what taking it over would do. It changes nothing. With
// keepPort this server goes on to listen on its own port, as in a container
// whose ports are published. from is the address the administrator is
// connected from, which no route may cut off.
func (svc *Service) PlanTakeOver(ctx context.Context, f *TakeOverFile, keepPort bool, from []netip.Addr) (*TakeOverPlan, error) {
	p := &TakeOverPlan{KeepPort: keepPort, once: f.ID, used: map[netip.Addr]bool{}, noRoute: map[netip.Prefix]bool{}}
	for _, n := range f.NoRoute {
		p.noRoute[n] = true
	}
	q, errs := wg.ParseQuick(f.Data)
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
	p.private, p.Ignored, p.Table = q.PrivateKey, q.Ignored, q.Table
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
		if !wg.Routable(a) {
			p.problem("takeover.err_address_large", a.Masked().String())
		} else if addr, cut := p.routing.CutsOffVPN(a); cut {
			p.problem("settings.err_routed_cut", a.Masked().String(), addr.String())
		} else if own, ok := p.routing.Shares(a); ok {
			p.Warnings = append(p.Warnings, Note{"takeover.warn_shared", []any{a.Masked().String(), own.String()}})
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
	// What a client or the server has here. A peer that has it too was a
	// client that has another key now, or it changed here.
	here := map[netip.Addr]bool{}
	for _, n := range nets {
		p.used[n.Addr()], here[n.Addr()] = true, !p.NewKey
	}
	known := map[string]bool{}
	var routes []routedNet
	added := map[netip.Prefix]bool{} // to the routes of the settings
	for _, c := range p.existing {
		known[c.PublicKey] = true
		addrs, _ := wg.ParsePrefixes(c.Addresses)
		for _, a := range addrs {
			p.used[a.Addr()], here[a.Addr()] = true, true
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
				case here[a.Addr()]:
					t.Taken = &Note{"takeover.err_address_taken", []any{qp.Line, a.Addr().String()}}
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
			if p.Table != "" || p.noRoute[r] || !p.routing.can(r) || len(p.Before.RoutedNetworks)+len(added) >= maxRoutedNetworks {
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

// checkOverlaps names the networks that are behind two peers. A peer with one
// that is behind a client too cannot be taken over.
func (p *TakeOverPlan) checkOverlaps(routes []routedNet) {
	// A network comes before those in it.
	slices.SortFunc(routes, func(a, b routedNet) int {
		return cmp.Or(a.net.Addr().Compare(b.net.Addr()), a.net.Bits()-b.net.Bits(), a.line-b.line)
	})
	type pair struct{ a, b routedNet }
	var found []pair
	taken := map[int]*Note{}
	take := func(peer, client routedNet) {
		if taken[peer.line] == nil {
			taken[peer.line] = &Note{"takeover.err_network_taken", []any{peer.line, peer.net.String(), client.net.String()}}
		}
	}
	var around []routedNet // the networks that the last one is in
	for _, r := range routes {
		for len(around) > 0 && !around[len(around)-1].net.Overlaps(r.net) {
			around = around[:len(around)-1]
		}
		if r.line == 0 {
			for _, o := range around {
				if o.line != 0 {
					take(o, r)
				}
			}
		} else if i := slices.IndexFunc(around, func(o routedNet) bool { return o.line == 0 }); i >= 0 {
			take(r, around[i])
		} else if i := slices.IndexFunc(around, func(o routedNet) bool { return o.line != r.line }); i >= 0 {
			if o := around[i]; o.line > r.line {
				found = append(found, pair{o, r})
			} else {
				found = append(found, pair{r, o})
			}
		}
		around = append(around, r)
	}
	for i := range p.Peers {
		if t := &p.Peers[i]; t.Taken == nil {
			t.Taken = taken[t.Line]
		} else {
			taken[t.Line] = t.Taken
		}
	}
	slices.SortStableFunc(found, func(x, y pair) int { return x.a.line - y.a.line })
	for _, f := range found {
		if taken[f.a.line] == nil && taken[f.b.line] == nil {
			p.problem("takeover.err_network_taken", f.a.line, f.a.net.String(), f.b.net.String())
		}
	}
}

// ErrTakeOver is returned with the plan that has the problems.
var ErrTakeOver = errors.New("core: the server cannot be taken over")

// TakeOver takes over the server with the configuration f: the peers that
// choices, one for each of PlanTakeOver's, takes become clients in group, and
// everything is stored in one step or not at all. It is not applied until
// Sync. ErrTakeOver says that the plan it returns has problems, such as a
// client that was made since it was shown. Without clients and an error, all
// that choices takes are clients already.
func (svc *Service) TakeOver(ctx context.Context, f *TakeOverFile, choices []TakeOverChoice, keepPort bool, from []netip.Addr, group, by string) (*TakeOverPlan, []*store.Client, error) {
	svc.syncMu.Lock()
	defer svc.syncMu.Unlock()
	for try := 0; ; try++ {
		p, err := svc.PlanTakeOver(ctx, f, keepPort, from)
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
		case errors.Is(err, store.ErrOnce):
			p.Used = true
			p.problem("takeover.err_used")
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
	t := &store.TakeOver{Once: p.once, Name: settingsKey, Old: p.raw, Had: p.had, KeyName: settingServerPublic, KeyWas: p.ownKey, Known: p.existing}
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
		if peer.Taken != nil { // since it was shown
			p.problem(peer.Taken.Key, peer.Taken.Args...)
			return nil, nil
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

package core

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// hostNetworks and tunnelled look at the host; tests change them.
var (
	hostNetworks = wg.HostNetworks
	tunnelled    = wg.Tunnelled
)

// databaseLookup bounds how long looking up the address of the database takes.
const databaseLookup = 3 * time.Second

// Routing knows which networks behind clients the host can send to the
// interface without losing what it needs itself.
type Routing struct {
	own    []netip.Prefix // the networks the host is in
	direct []netip.Addr   // addresses it must go on to reach otherwise
	ipv6   bool
	// Unknown: the address of the database could not be looked up.
	Unknown bool
}

// Routing returns what the routes of this host must not cut off: the
// address from, which the administrator is connected from, and those of the
// database. Nothing is, when interfaces are not managed here. With public,
// the server with that key is taken over, and what it carries goes on.
func (svc *Service) Routing(ctx context.Context, from []netip.Addr, public string) *Routing {
	c := svc.Cfg.WireGuard
	if c.Implementation == "mock" || !c.ManageInterface {
		return &Routing{ipv6: true}
	}
	rt := &Routing{ipv6: ipv6Available()}
	var err error
	if rt.own, err = hostNetworks(c.Interface, public); err != nil {
		svc.Log.Warn("reading the networks of the host failed", "err", err)
	}
	for _, a := range from {
		if a = a.Unmap().WithZone(""); a.IsValid() {
			rt.direct = append(rt.direct, a)
		}
	}
	db, err := svc.databaseAddrs(ctx)
	if err != nil {
		svc.Log.Warn("looking up the address of the database failed", "err", err)
		rt.Unknown = true
	}
	rt.direct = append(rt.direct, db...)
	// What goes through this server's tunnel already goes on to do so.
	rt.direct = slices.DeleteFunc(rt.direct, func(a netip.Addr) bool { return tunnelled(ctx, a, c.Interface, public) })
	return rt
}

// databaseAddrs returns the addresses that the database has.
func (svc *Service) databaseAddrs(ctx context.Context) ([]netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, databaseLookup)
	defer cancel()
	var out []netip.Addr
	for _, host := range store.Hosts(svc.Cfg.Database.Driver, svc.Cfg.Database.DSN) {
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return out, err
		}
		for _, a := range addrs {
			out = append(out, a.Unmap().WithZone(""))
		}
	}
	return out, nil
}

// CutsOff returns the address that the host would no longer reach directly
// if it sent n to the interface.
func (rt *Routing) CutsOff(n netip.Prefix) (addr netip.Addr, cut bool) {
	return rt.cutsOff(n, n.Bits()) // the same network of the host goes first
}

// Shares returns the first network that the host is in and that n overlaps.
func (rt *Routing) Shares(n netip.Prefix) (own netip.Prefix, ok bool) {
	_, own, ok = wg.Overlaps([]netip.Prefix{n}, rt.own)
	return own, ok
}

// CutsOffVPN is CutsOff for the network n of the VPN itself.
func (rt *Routing) CutsOffVPN(n netip.Prefix) (addr netip.Addr, cut bool) {
	return rt.cutsOff(n.Masked(), n.Bits()+1)
}

func (rt *Routing) cutsOff(n netip.Prefix, first int) (netip.Addr, bool) {
	for _, a := range rt.direct {
		// A network that the host is in, of at least first bits, goes first.
		if n.Contains(a) && !slices.ContainsFunc(rt.own, func(o netip.Prefix) bool { return o.Bits() >= first && o.Contains(a) }) {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// can reports whether the host can have a route to n.
func (rt *Routing) can(n netip.Prefix) bool {
	_, cut := rt.CutsOff(n)
	return !cut && wg.Routable(n) && (rt.ipv6 || n.Addr().Is4()) && !wg.ContainedIn(n, rt.own)
}

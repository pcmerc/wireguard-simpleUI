package wg

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// ErrPoolExhausted is returned when no address is free.
var ErrPoolExhausted = errors.New("wg: address pool exhausted")

// ParsePrefixes parses a list of CIDRs (or bare addresses, treated as
// host routes) and returns them unmasked (host bits preserved).
func ParsePrefixes(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, err := ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// ParsePrefix parses a CIDR or bare address.
func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", s)
		}
		if p.Addr().Zone() != "" {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", s)
		}
		if p.Addr().Is4In6() {
			// An IPv4 network written as IPv6 (::ffff:a.b.c.d/n) is
			// one only from n = 96 on, and is the IPv4 /(n-96).
			if p.Bits() < 96 {
				return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", s)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid address %q", s)
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// MaskedStrings returns prefixes in canonical network form.
func MaskedStrings(ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.Masked().String())
	}
	return out
}

// Strings returns prefixes as strings, preserving host bits.
func Strings(ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

// Allocate returns one free host address (as /32 or /128) from each server
// network. used contains every address already assigned (including the
// server's own addresses).
func Allocate(serverNets []netip.Prefix, used map[netip.Addr]bool) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, n := range serverNets {
		a, err := nextFree(n, used)
		if err != nil {
			return nil, err
		}
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

func nextFree(n netip.Prefix, used map[netip.Addr]bool) (netip.Addr, error) {
	network := n.Masked()
	a := network.Addr().Next()
	const maxTries = 1 << 20
	for i := 0; i < maxTries && a.IsValid() && network.Contains(a); i++ {
		next := a.Next()
		// skip the IPv4 broadcast address
		if a.Is4() && !network.Contains(next) && network.Bits() < 31 {
			break
		}
		if !used[a] {
			return a, nil
		}
		a = next
	}
	return netip.Addr{}, fmt.Errorf("%w in %s", ErrPoolExhausted, network)
}

// Overlaps reports whether any prefix in a overlaps any prefix in b.
func Overlaps(a, b []netip.Prefix) (netip.Prefix, netip.Prefix, bool) {
	for _, x := range a {
		for _, y := range b {
			if x.Masked().Overlaps(y.Masked()) {
				return x, y, true
			}
		}
	}
	return netip.Prefix{}, netip.Prefix{}, false
}

// ContainedIn reports whether address p lies inside one of nets.
func ContainedIn(p netip.Prefix, nets []netip.Prefix) bool {
	for _, n := range nets {
		if n.Masked().Contains(p.Addr()) && p.Bits() >= n.Bits() {
			return true
		}
	}
	return false
}

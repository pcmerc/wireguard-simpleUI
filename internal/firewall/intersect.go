package firewall

import (
	"net/netip"
	"slices"
)

// ports returns the range of ports r allows; any port is 0 to 65535.
func (r Rule) ports() (from, to int) {
	if r.PortFrom == 0 {
		return 0, 65535
	}
	return r.PortFrom, max(r.PortFrom, r.PortTo)
}

// and returns the rule for what both r and o allow; ok is false when that
// is nothing.
func (r Rule) and(o Rule) (out Rule, ok bool) {
	if !r.Dest.Overlaps(o.Dest) {
		return Rule{}, false
	}
	out.Dest = r.Dest.Masked() // of two networks that overlap, one holds the other
	if o.Dest.Bits() > r.Dest.Bits() {
		out.Dest = o.Dest.Masked()
	}
	switch {
	case r.Proto == "":
		out.Proto = o.Proto
	case o.Proto == "" || o.Proto == r.Proto:
		out.Proto = r.Proto
	default:
		return Rule{}, false
	}
	a, b := r.ports()
	c, d := o.ports()
	from, to := max(a, c), min(b, d)
	if from > to {
		return Rule{}, false
	}
	if from == 0 {
		return out, true // any port
	}
	out.PortFrom = from
	if to > from {
		out.PortTo = to
	}
	return out, true
}

// covers reports whether r allows everything o does.
func (r Rule) covers(o Rule) bool {
	a, b := r.ports()
	c, d := o.ports()
	return r.Dest.Bits() <= o.Dest.Bits() && r.Dest.Overlaps(o.Dest) &&
		(r.Proto == "" || r.Proto == o.Proto) && a <= c && d <= b
}

// normalize gives rules that mean the same the same value.
func (r Rule) normalize() Rule {
	r.Dest = r.Dest.Masked()
	if r.PortTo == r.PortFrom {
		r.PortTo = 0
	}
	return r
}

// Simplify returns rules without duplicates and without those another one
// covers, in their order.
func Simplify(rules []Rule) []Rule {
	seen := make(map[Rule]bool, len(rules))
	byDest := map[netip.Prefix][]Rule{}
	lengths := map[int]bool{} // of the prefixes
	var all []Rule
	for _, r := range rules {
		if r = r.normalize(); seen[r] {
			continue
		}
		seen[r] = true
		all = append(all, r)
		byDest[r.Dest] = append(byDest[r.Dest], r)
		lengths[r.Dest.Bits()] = true
	}
	// Two different rules never cover each other, as they are normalized.
	return slices.DeleteFunc(all, func(r Rule) bool {
		for n := range lengths {
			if n > r.Dest.Bits() {
				continue
			}
			wider := netip.PrefixFrom(r.Dest.Addr(), n).Masked()
			if slices.ContainsFunc(byDest[wider], func(o Rule) bool { return o != r && o.covers(r) }) {
				return true
			}
		}
		return false
	})
}

// Intersect returns the rules for what both a and b allow, and at most limit
// of them. Leaving rules out only ever allows less; cut reports that it did.
// Two lists that are simplified make the fewest rules.
func Intersect(a, b []Rule, limit int) (out []Rule, cut bool) {
	seen := map[Rule]bool{}
	for _, x := range a {
		for _, y := range b {
			r, ok := x.and(y)
			if !ok || seen[r] {
				continue
			}
			if len(out) == limit {
				return out, true
			}
			seen[r] = true
			out = append(out, r)
		}
	}
	return out, false
}

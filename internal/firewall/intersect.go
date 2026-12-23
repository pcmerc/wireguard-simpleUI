package firewall

import "slices"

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

// Simplify returns rules without duplicates and without those another one
// covers, in their order, and at most limit of them. Dropping rules only
// ever allows less; cut reports that it did.
func Simplify(rules []Rule, limit int) (out []Rule, cut bool) {
	seen := make(map[Rule]bool, min(len(rules), limit))
	for _, r := range rules {
		r.Dest = r.Dest.Masked()
		if r.PortTo == r.PortFrom {
			r.PortTo = 0
		}
		if seen[r] {
			continue
		}
		if len(out) == limit {
			cut = true
			break
		}
		seen[r] = true
		out = append(out, r)
	}
	// Two different rules never cover each other, as they are normalized.
	all := out
	out = slices.DeleteFunc(slices.Clone(all), func(r Rule) bool {
		return slices.ContainsFunc(all, func(o Rule) bool { return o != r && o.covers(r) })
	})
	return out, cut
}

// Intersect returns the rules for what both a and b allow, simplified, and
// at most limit of them (see Simplify).
func Intersect(a, b []Rule, limit int) (out []Rule, cut bool) {
	var all []Rule
	seen := map[Rule]bool{}
	for _, x := range a {
		for _, y := range b {
			if r, ok := x.and(y); ok && !seen[r] {
				seen[r] = true
				all = append(all, r)
			}
		}
	}
	return Simplify(all, limit)
}

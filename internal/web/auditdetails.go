package web

import (
	"fmt"
	"slices"
	"strings"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// auditDetails builds the details of an audit entry from texts and lists.
// The store cuts details that are too long, which could hide the change that
// matters: a list that does not fit goes on in further entries.
type auditDetails struct {
	parts []string
	cur   string
}

// auditDetailBytes bounds one entry, less what entries adds to it.
const auditDetailBytes = store.MaxAuditDetails - 50

// text adds s, which is not split.
func (d *auditDetails) text(s string) {
	switch {
	case d.cur == "":
		d.cur = s
	case len(d.cur)+len("; ")+len(s) > auditDetailBytes:
		d.parts, d.cur = append(d.parts, d.cur), s
	default:
		d.cur += "; " + s
	}
}

// list adds label=[items].
func (d *auditDetails) list(label string, items []string) {
	open := label + "=["
	if len(items) == 0 {
		d.text(open + "]")
		return
	}
	d.text(open + items[0])
	for _, it := range items[1:] {
		if len(d.cur)+len(", ")+len(it) > auditDetailBytes {
			d.parts, d.cur = append(d.parts, d.cur+"]"), open+it
			continue
		}
		d.cur += ", " + it
	}
	d.cur += "]"
}

// change adds the items that were added to and removed from a list.
func (d *auditDetails) change(label string, before, after []string) {
	diff := func(what string, a, b []string) {
		var out []string
		for _, x := range a {
			if !slices.Contains(b, x) {
				out = append(out, x)
			}
		}
		if len(out) > 0 {
			d.list(label+" "+what, out)
		}
	}
	diff("added", after, before)
	diff("removed", before, after)
}

// entries returns the details of each entry to write.
func (d *auditDetails) entries() []string {
	out := append(slices.Clone(d.parts), d.cur)
	if len(out) > 1 {
		for i := range out {
			out[i] = fmt.Sprintf("(part %d of %d) %s", i+1, len(out), out[i])
		}
	}
	return out
}

// names returns the names of ids, sorted. One without a name, as when the
// names could not be read, is given by its ID.
func names(byID map[string]string, ids []string) []string {
	var out []string
	for _, id := range ids {
		if n, ok := byID[id]; ok {
			out = append(out, n)
		} else {
			out = append(out, "ID "+id)
		}
	}
	slices.SortFunc(out, strings.Compare)
	return slices.Compact(out)
}

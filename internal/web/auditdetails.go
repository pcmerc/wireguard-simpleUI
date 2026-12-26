package web

import (
	"cmp"
	"fmt"
	"reflect"
	"slices"
	"strconv"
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

// change adds the items that were added to and removed from a list, and
// returns whether the others are in the same order.
func (d *auditDetails) change(label string, before, after []string) bool {
	diff := func(what string, a, b []string) (common []string) {
		have := map[string]int{}
		for _, x := range b {
			have[x]++
		}
		var out []string
		for _, x := range a {
			if have[x]--; have[x] < 0 {
				out = append(out, x)
			} else {
				common = append(common, x)
			}
		}
		if len(out) > 0 {
			d.list(label+" "+what, out)
		}
		return common
	}
	return slices.Equal(diff("added", after, before), diff("removed", before, after))
}

// maxListDiff is how long both values of a list may be to be written whole.
const maxListDiff = 1000

// fields adds each field that differs between two values of the same struct
// type, under its name there, with both values. The credentials of the mail
// server are only named: with some providers the username is as secret as the
// password. So are notes, which are not for the log.
func (d *auditDetails) fields(before, after any) { d.differing(before, after, true) }

// values adds each field of v that differs from that of usual, as fields does,
// but without the usual value.
func (d *auditDetails) values(usual, v any) { d.differing(usual, v, false) }

func (d *auditDetails) differing(before, after any, both bool) {
	add := func(name, x, y string) {
		if both {
			d.text(fmt.Sprintf("%s: %s -> %s", name, x, y))
		} else {
			d.text(name + "=" + y)
		}
	}
	var walk func(name string, a, b reflect.Value)
	walk = func(name string, a, b reflect.Value) {
		if x, ok := a.Interface().(fmt.Stringer); ok && a.Kind() == reflect.Struct {
			if x, y := x.String(), b.Interface().(fmt.Stringer).String(); x != y {
				add(name, x, y)
			}
			return
		}
		if a.Kind() == reflect.Struct {
			if name != "" {
				name += "."
			}
			for i := range a.NumField() {
				f := a.Type().Field(i)
				tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
				if tag == "-" {
					continue
				}
				walk(name+cmp.Or(tag, f.Name), a.Field(i), b.Field(i))
			}
			return
		}
		if reflect.DeepEqual(a.Interface(), b.Interface()) {
			return
		}
		x, y := auditValue(a), auditValue(b)
		switch {
		case x == y: // both empty lists
		case name == "smtp.password" || name == "smtp.username" || name == "Notes":
			if both {
				d.text(name + " changed")
			}
		case a.Kind() == reflect.Slice && !both:
			d.list(name, auditItems(b))
		case a.Kind() == reflect.Slice && len(x)+len(y) > maxListDiff:
			if !d.change(name, auditItems(a), auditItems(b)) {
				d.text(name + ": in another order")
			}
		default:
			add(name, x, y)
		}
	}
	walk("", reflect.ValueOf(before), reflect.ValueOf(after))
}

func auditItems(v reflect.Value) []string {
	var items []string
	for i := range v.Len() {
		items = append(items, auditValue(v.Index(i)))
	}
	return items
}

// auditValue is a value as fields writes it.
func auditValue(v reflect.Value) string {
	switch v.Kind() {
	case reflect.Slice:
		return "[" + strings.Join(auditItems(v), ", ") + "]"
	case reflect.String:
		return auditText(v.String())
	}
	return fmt.Sprint(v)
}

// auditText is text that someone typed in as it is written in details:
// quoted when it could be taken for more than one value, or when it is not
// shown as it is, such as a character that turns the direction of writing.
func auditText(s string) string {
	if s == "" || strings.ContainsAny(s, "\",;>=[]") || strings.ContainsFunc(s, func(r rune) bool { return !strconv.IsPrint(r) }) {
		return strconv.Quote(s)
	}
	return s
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

// namer returns what names things by their IDs in the audit log. The names are
// read once, when they are needed, so that two lists can be compared also when
// somebody deletes one of the things in between.
func namer(read func() map[string]string) func(ids []string) []string {
	var byID map[string]string
	return func(ids []string) []string {
		if byID == nil && len(ids) > 0 {
			byID = read()
		}
		return names(byID, ids)
	}
}

// names returns the names of ids for details, sorted. One without a name, as when the
// names could not be read, is given by its ID.
func names(byID map[string]string, ids []string) []string {
	var out []string
	for _, id := range ids {
		if n, ok := byID[id]; ok {
			out = append(out, auditText(n))
		} else {
			out = append(out, "ID "+id)
		}
	}
	slices.SortFunc(out, strings.Compare)
	return slices.Compact(out)
}

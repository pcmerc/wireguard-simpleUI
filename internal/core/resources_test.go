package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

func peerOf(t *testing.T, snap *Snapshot, c *store.Client) SnapshotPeer {
	t.Helper()
	for _, p := range snap.Peers {
		if p.ID == c.ID {
			return p
		}
	}
	t.Fatalf("%s is not served", c.Name)
	return SnapshotPeer{}
}

// planned returns the client as the firewall gets it.
func planned(t *testing.T, snap *Snapshot, c *store.Client) firewall.Client {
	t.Helper()
	b, err := json.Marshal(snap) // as a worker reads it
	if err != nil {
		t.Fatal(err)
	}
	var got Snapshot
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	p, err := PlanFromSnapshot(&got, "wireguard", time.Now(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range p.Spec.Clients {
		if x.ID == c.ID {
			return x
		}
	}
	t.Fatalf("%s is not in the plan", c.Name)
	return firewall.Client{}
}

// within writes lists of rules, sorted, for comparing them.
func within(lists [][]firewall.Rule) string {
	var out []string
	for _, l := range lists {
		s := ruleStrings(l)
		slices.Sort(s)
		out = append(out, strings.Join(s, " "))
	}
	return strings.Join(out, " and ")
}

func TestGroupReach(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	var ids []string
	for name, rules := range map[string]string{"NAS": "192.168.1.10 tcp 443\n192.168.1.10 tcp 445", "Net": "10.20.0.0/16"} {
		r, err := svc.CreateResource(ctx, store.ResourceFields{Name: name, Rules: rules})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, r.ID)
	}
	mk := func(name string, a store.GroupAccess) string {
		g := &store.Group{Name: name, ClientQuota: -1}
		if err := svc.CreateGroup(ctx, g, nil, a); err != nil {
			t.Fatal(err)
		}
		return g.ID
	}
	open, both, none := mk("open", store.GroupAccess{Resources: ids}), mk("both", store.GroupAccess{Restricted: true, Resources: ids}), mk("none", store.GroupAccess{Restricted: true})
	for _, c := range []struct {
		name, group string
		filter      bool
		own         []string
		restricted  bool
		allow       string // sorted
		shown       string // what the client's page lists
	}{
		{"open", open, false, nil, false, "", ""},
		{"no group", "", false, nil, false, "", ""},
		{"own rules only", open, true, []string{"10.0.0.0/8"}, true, "10.0.0.0/8", "10.0.0.0/8"},
		{"own rules that allow nothing", "", true, nil, true, "", ""},
		{"own rules switched off", both, false, []string{"8.8.8.8"}, true, "10.20.0.0/16 192.168.1.10/32 tcp 443 192.168.1.10/32 tcp 445", "NAS: 192.168.1.10/32 tcp 443, 192.168.1.10/32 tcp 445; Net: 10.20.0.0/16"},
		{"group", both, false, nil, true, "10.20.0.0/16 192.168.1.10/32 tcp 443 192.168.1.10/32 tcp 445", "NAS: 192.168.1.10/32 tcp 443, 192.168.1.10/32 tcp 445; Net: 10.20.0.0/16"},
		{"group without resources", none, false, nil, true, "", ""},
		{"group without resources, own rules", none, true, []string{"0.0.0.0/0"}, true, "", ""},
		{"group, own rules that allow nothing", both, true, nil, true, "", "NAS: ; Net: "},
		{"own rules narrow the group", both, true, []string{"10.20.1.0/24 tcp", "192.168.1.0/24 tcp 440-444", "8.8.8.8"}, true, "10.20.1.0/24 tcp 192.168.1.10/32 tcp 443", "NAS: 192.168.1.10/32 tcp 443; Net: 10.20.1.0/24 tcp"},
		{"own rules never widen it", both, true, []string{"0.0.0.0/0"}, true, "10.20.0.0/16 192.168.1.10/32 tcp 443 192.168.1.10/32 tcp 445", "NAS: 192.168.1.10/32 tcp 443, 192.168.1.10/32 tcp 445; Net: 10.20.0.0/16"},
		{"own rules leave one resource", both, true, []string{"10.0.0.0/8"}, true, "10.20.0.0/16", "NAS: ; Net: 10.20.0.0/16"},
	} {
		t.Run(c.name, func(t *testing.T) {
			cl, err := svc.CreateClient(ctx, ClientInput{Name: c.name, Enabled: true, GroupID: c.group, FilterEnabled: c.filter, FilterRules: c.own, Keepalive: -1, DNS: []string{"10.8.0.1", "9.9.9.9"}}, "")
			if err != nil {
				t.Fatal(err)
			}
			snap, err := svc.MainSnapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			p := peerOf(t, snap, cl)
			// Every list by itself: the client's own, and its group's.
			var lists []string
			if c.group == both {
				lists = append(lists, "10.20.0.0/16 192.168.1.10/32 tcp 443 192.168.1.10/32 tcp 445")
			} else if c.group == none {
				lists = append(lists, "")
			}
			if c.filter {
				own := slices.Clone(cl.FilterRules)
				slices.Sort(own)
				lists = append(lists, strings.Join(own, " "))
			}
			if x := planned(t, snap, cl); x.Filter != c.restricted || within(x.Within) != strings.Join(lists, " and ") || len(p.Allow) > 0 {
				t.Errorf("filter %t, within %q; want %t, %q (%+v)", x.Filter, within(x.Within), c.restricted, lists, p)
			}
			// For a worker before 0.9.0: what all of them allow.
			flat, cut := snap.Flat()
			f := peerOf(t, flat, cl)
			slices.Sort(f.Allow)
			if got := strings.Join(f.Allow, " "); f.Filter != c.restricted || got != c.allow || len(f.Within) > 0 || len(flat.Lists) > 0 || len(cut) > 0 {
				t.Errorf("flat: filter %t, allow %q; want %t, %q (%+v)", f.Filter, got, c.restricted, c.allow, f)
			}
			if x := planned(t, flat, cl); c.restricted && (!x.Filter || within(x.Within) != c.allow) {
				t.Errorf("flat: within %q, want %q", within(x.Within), c.allow)
			}
			if len(peerOf(t, snap, cl).Within) != len(lists) {
				t.Error("making it flat changed the snapshot")
			}
			// DNS on the server stays open, as for any restricted client.
			if got := strings.Join(p.HostDNS, " "); c.restricted && got != "10.8.0.1" || !c.restricted && got != "" {
				t.Errorf("resolvers %v", p.HostDNS)
			}
			r, err := svc.ClientReach(ctx, cl)
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(r.Rules, ", ")
			if r.Group {
				var list []string
				for _, x := range r.Resources {
					list = append(list, x.Name+": "+strings.Join(x.Rules, ", "))
				}
				got = strings.Join(list, "; ")
			}
			if r.Restricted != c.restricted || r.Own != c.filter || r.Group != (c.group == both || c.group == none) || got != c.shown {
				t.Errorf("shown %q (%+v), want %q", got, r, c.shown)
			}
		})
	}
}

// Each change of a resource, a group or the clients without a group is
// applied to the clients at once, and to nobody else's.
func TestAccessChangesApply(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	g := &store.Group{Name: "staff", ClientQuota: -1}
	if err := svc.CreateGroup(ctx, g, nil, store.GroupAccess{}); err != nil {
		t.Fatal(err)
	}
	inGroup, err := svc.CreateClient(ctx, ClientInput{Name: "in", Enabled: true, GroupID: g.ID, Keepalive: -1}, "")
	if err != nil {
		t.Fatal(err)
	}
	without, err := svc.CreateClient(ctx, ClientInput{Name: "out", Enabled: true, Keepalive: -1}, "")
	if err != nil {
		t.Fatal(err)
	}
	// What the firewall was last given.
	check := func(when, in, out string) {
		t.Helper()
		for id, want := range map[string]string{inGroup.ID: in, without.ID: out} {
			got := "?"
			for _, c := range svc.applier.applied.Clients {
				if c.ID == id {
					got = "all"
					if c.Filter {
						got = within(c.Within)
					}
				}
			}
			if got != want {
				t.Errorf("%s: client %s may reach %q, want %q", when, id, got, want)
			}
		}
	}
	changes := svc.Changes()
	changed := func(when string) {
		t.Helper()
		select {
		case <-changes:
		default:
			t.Errorf("%s: workers are not told", when)
		}
		changes = svc.Changes()
	}
	check("at first", "all", "all")
	f := store.ResourceFields{Name: "NAS", Rules: "10.0.0.1", Groups: []string{g.ID}}
	r, err := svc.CreateResource(ctx, f)
	if err != nil {
		t.Fatal(err)
	}
	check("a resource alone restricts nobody", "all", "all")
	changed("a new resource")
	a := store.GroupAccess{Resources: []string{r.ID}}
	fields := func(restricted bool) store.GroupFields {
		b := a
		b.Restricted = restricted
		return store.GroupFormFields(g, nil, &b)
	}
	if _, err := svc.UpdateGroup(ctx, g.ID, fields(false), fields(true)); err != nil {
		t.Fatal(err)
	}
	check("the group is restricted", "10.0.0.1/32", "all")
	changed("the group")
	f.Rules = "10.0.0.1/32"
	want := f
	want.Rules, want.Groups = "10.0.0.2", []string{g.ID, ""}
	ch, err := svc.UpdateResource(ctx, r.ID, f, want)
	if err != nil || ch.After.Rules[0] != "10.0.0.2/32" || ch.Before.Rules[0] != "10.0.0.1/32" || len(ch.GroupsBefore) != 1 || len(ch.GroupsAfter) != 2 {
		t.Fatalf("%+v, %v", ch, err)
	}
	check("the resource changed", "10.0.0.2/32", "all")
	changed("the resource")
	if _, _, err := svc.UpdateNoGroupAccess(ctx, a, store.GroupAccess{Restricted: true, Resources: a.Resources}); err != nil {
		t.Fatal(err)
	}
	check("clients without a group are restricted", "10.0.0.2/32", "10.0.0.2/32")
	changed("clients without a group")
	if _, _, err := svc.DeleteResource(ctx, r.ID); err != nil {
		t.Fatal(err)
	}
	check("the resource is deleted", "", "")
	changed("the deletion")
}

func TestCheckResource(t *testing.T) {
	many := strings.Repeat("10.0.0.0/8\n", MaxResourceRules)
	var over strings.Builder
	for i := range MaxResourceRules + 1 {
		fmt.Fprintf(&over, "10.0.0.%d\n", i)
	}
	for _, c := range []struct{ name, rules, want string }{
		{"NAS", "10.0.0.1 TCP 443 \r\n\r\n10.0.0.1/32 tcp 443\n fd00::1/64", ""},
		{"NAS", many, ""},
		{"", "10.0.0.1", "name is required"},
		{"a\x00b", "10.0.0.1", "name is required"},
		{"NAS", " \n", "resource.err_no_rules"},
		{"NAS", "10.0.0.1; drop", "invalid rule"},
		{"NAS", over.String(), "resource.err_rules"},
	} {
		f := store.ResourceFields{Name: c.name, Rules: c.rules}
		err := checkResource(&f)
		var ve *ValidationError
		if c.want == "" && err != nil || c.want != "" && (!errors.As(err, &ve) || !strings.Contains(ve.Error(), c.want)) {
			t.Errorf("%q %.40q: %v, want %q", c.name, c.rules, err, c.want)
		}
		if c.want == "" && strings.HasPrefix(c.rules, "10.0.0.1") && f.Rules != "10.0.0.1/32 tcp 443\nfd00::/64" {
			t.Errorf("rules %q", f.Rules)
		}
	}
}

// Two lists can make more rules than a worker before 0.9.0 gets: the client
// then reaches less than they allow, never more. Others get both lists.
func TestFlatIsCut(t *testing.T) {
	snap := &Snapshot{Peers: []SnapshotPeer{{ID: "a", Filter: true, Within: []int{0, 1}}, {ID: "b", Filter: true, Within: []int{0, 1}},
		{ID: "c", Filter: true, Within: []int{0}}, {ID: "d", Filter: true, Within: []int{0, 2}}, {ID: "e"}}, Lists: make([][]string, 3)}
	for i := range 40 {
		snap.Lists[0] = append(snap.Lists[0], fmt.Sprintf("10.0.%d.0/24", i))
		snap.Lists[1] = append(snap.Lists[1], fmt.Sprintf("10.0.0.0/8 tcp %d", i+1))
	}
	snap.Lists[2] = snap.Lists[1][:25]
	flat, cut := snap.Flat()
	if !slices.Equal(cut, []string{"a", "b"}) {
		t.Errorf("cut %v", cut)
	}
	for i, want := range []int{maxFlatRules, maxFlatRules, 40, 1000, 0} {
		p := flat.Peers[i]
		if len(p.Allow) != want || p.Filter != (p.ID != "e") {
			t.Errorf("%s: filter %t, %d rules, want %d", p.ID, p.Filter, len(p.Allow), want)
		}
	}
	for _, r := range parseRules(flat.Peers[0].Allow) {
		if r.Proto != "tcp" || r.Dest.Bits() != 24 || r.PortFrom < 1 || r.PortFrom > 40 {
			t.Fatalf("allows %s", r)
		}
	}
}

// A client of a group that does not exist is one without a group.
func TestUnknownGroup(t *testing.T) {
	r := map[string]*store.Resource{"r": {Rules: []string{"10.0.0.1/32"}}, "s": {Rules: []string{"10.0.0.2/32"}}}
	a := &assignments{access: &store.Access{Groups: map[string]bool{"open": true, "closed": true},
		Restricted: map[string]bool{"": true, "closed": true, "gone": true},
		Resources:  map[string][]string{"": {"r"}, "closed": {"s", "none"}}, ByID: r}}
	for group, want := range map[string]string{"": "10.0.0.1/32", "open": "all", "closed": "10.0.0.2/32", "unknown": "10.0.0.1/32", "gone": ""} {
		restricted, lists := a.reach(&store.Client{GroupID: group})
		got := "all"
		if restricted {
			got = strings.Join(lists[0], " ")
		}
		if got != want || len(lists) > 1 {
			t.Errorf("group %q: %q, want %q", group, got, want)
		}
	}
}

// Clients share the lists of their groups.
func TestSnapshotLists(t *testing.T) {
	s := &Snapshot{}
	a, b := s.addList([]string{"x", "y"}), s.addList([]string{"z"})
	if c := s.addList([]string{"x", "y"}); a != 0 || b != 1 || c != a || len(s.Lists) != 2 {
		t.Errorf("%d %d %d, %v", a, b, c, s.Lists)
	}
	// A list that is not there allows nothing, and neither does none.
	kp, _ := wg.GenerateKeyPair()
	for _, within := range [][]int{{-1}, {2}, {0, 7}, nil} {
		s := &Snapshot{Enabled: true, ListenPort: 51820, Addresses: []string{"10.8.0.1/24"}, FirewallBackend: "nftables", Lists: [][]string{{"0.0.0.0/0"}, {}},
			Peers: []SnapshotPeer{{ID: "a1", PublicKey: kp.Public, AllowedIPs: []string{"10.8.0.2/32"}, Filter: true, Within: within}}}
		p, err := PlanFromSnapshot(s, "wireguard", time.Now(), slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		if c := p.Spec.Clients[0]; !c.Filter || !slices.ContainsFunc(c.Within, func(l []firewall.Rule) bool { return len(l) == 0 }) {
			t.Errorf("%v: %+v", within, c)
		}
	}
}

// A form that writes the same rules another way changes nothing that clients
// can reach; one that UpdateResource refuses does not either.
func TestChangesReach(t *testing.T) {
	shown := store.ResourceFields{Name: "NAS", Rules: "10.0.0.1/32 tcp 443\n10.0.0.2/32", Groups: []string{"", "a"}}
	for name, c := range map[string]struct {
		change func(*store.ResourceFields)
		want   bool
	}{
		"nothing":            {func(*store.ResourceFields) {}, false},
		"name, description":  {func(f *store.ResourceFields) { f.Name, f.Description = "Files", "x" }, false},
		"as a browser sends": {func(f *store.ResourceFields) { f.Rules = "10.0.0.1/32 tcp 443\r\n10.0.0.2/32\r\n" }, false},
		"written otherwise":  {func(f *store.ResourceFields) { f.Rules = " 10.0.0.1  tcp 443\n\n10.0.0.2\n10.0.0.2/32" }, false},
		"groups again":       {func(f *store.ResourceFields) { f.Groups = []string{"a", "", "a"} }, false},
		"another rule":       {func(f *store.ResourceFields) { f.Rules += "\n10.0.0.3" }, true},
		"another port":       {func(f *store.ResourceFields) { f.Rules = "10.0.0.1/32 tcp 444\n10.0.0.2/32" }, true},
		"a rule less":        {func(f *store.ResourceFields) { f.Rules = "10.0.0.2/32" }, true},
		"another group":      {func(f *store.ResourceFields) { f.Groups = []string{"", "a", "b"} }, true},
		"no longer no group": {func(f *store.ResourceFields) { f.Groups = []string{"a"} }, true},
		"refused":            {func(f *store.ResourceFields) { f.Rules = "0.0.0.0/99" }, false},
	} {
		want := shown
		c.change(&want)
		if got := ChangesReach(shown, want); got != c.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}

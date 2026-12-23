package core

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

func peerOf(t *testing.T, svc *Service, c *store.Client) SnapshotPeer {
	t.Helper()
	snap, err := svc.MainSnapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range snap.Peers {
		if p.ID == c.ID {
			return p
		}
	}
	t.Fatalf("%s is not served", c.Name)
	return SnapshotPeer{}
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
			p := peerOf(t, svc, cl)
			slices.Sort(p.Allow)
			if got := strings.Join(p.Allow, " "); p.Filter != c.restricted || got != c.allow {
				t.Errorf("filter %t, allow %q; want %t, %q", p.Filter, got, c.restricted, c.allow)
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
			if r.Restricted != c.restricted || r.Own != c.filter || r.Group != (c.group == both || c.group == none) || got != c.shown || r.Cut {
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
						got = strings.Join(ruleStrings(c.Allow), " ")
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
	if _, _, err := svc.UpdateGroup(ctx, g.ID, fields(false), fields(true)); err != nil {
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
	if err := svc.DeleteResource(ctx, r.ID); err != nil {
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

// With more rules than the firewall gets for a client, it reaches less
// than they allow, never more, and its page says so.
func TestReachIsCut(t *testing.T) {
	a := &assignments{access: &store.Access{Restricted: map[string]bool{"g": true}, Resources: map[string][]string{"g": {"r", "gone"}},
		ByID: map[string]*store.Resource{"r": {}}}}
	for i := range 40 {
		a.access.ByID["r"].Rules = append(a.access.ByID["r"].Rules, fmt.Sprintf("10.0.%d.0/24", i))
	}
	c := &store.Client{GroupID: "g", FilterEnabled: true}
	for i := range 40 {
		c.FilterRules = append(c.FilterRules, fmt.Sprintf("10.0.0.0/8 tcp %d", i+1))
	}
	restricted, allow, cut := a.reach(c)
	if !restricted || !cut || len(allow) != maxClientRules {
		t.Errorf("restricted %t, %d rules, cut %t", restricted, len(allow), cut)
	}
	c.FilterRules = c.FilterRules[:25]
	if _, allow, cut := a.reach(c); cut || len(allow) != 1000 {
		t.Errorf("%d rules, cut %t", len(allow), cut)
	}
}

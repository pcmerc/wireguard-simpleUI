package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// What a restored backup holds is not checked beyond its types. Whatever is
// in a value: a restore stores it or changes nothing, and a client reaches
// no more, and connects from no more addresses, than before.
func TestDamagedValuesOpenNothing(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	svc.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	res, err := svc.CreateResource(ctx, store.ResourceFields{Name: "NAS", Rules: "10.1.0.1/32 tcp 445\n10.1.0.2/32"})
	if err != nil {
		t.Fatal(err)
	}
	mk := func(name string, a store.GroupAccess) *store.Group {
		g := &store.Group{Name: name, ClientQuota: -1}
		if err := svc.CreateGroup(ctx, g, nil, a); err != nil {
			t.Fatal(err)
		}
		return g
	}
	open, closed := mk("open", store.GroupAccess{}), mk("closed", store.GroupAccess{Restricted: true, Resources: []string{res.ID}})
	// Without a group a client reaches nothing.
	if _, _, err := svc.UpdateNoGroupAccess(ctx, store.GroupAccess{}, store.GroupAccess{Restricted: true}); err != nil {
		t.Fatal(err)
	}
	loc := mkLocation(t, svc, "far", open.ID, closed.ID)
	join(t, svc, loc, pinOf("ab"))
	u := &store.User{Username: "ann", Role: "user"}
	if _, err := svc.Store.CreateMember(ctx, u, []string{closed.ID}); err != nil {
		t.Fatal(err)
	}
	for _, in := range []ClientInput{
		{Name: "free", Enabled: true, GroupID: open.ID},
		{Name: "ruled", Enabled: true, GroupID: open.ID, FilterEnabled: true, FilterRules: []string{"10.2.0.0/16 udp 53", "10.3.0.1/32"}, RoutedIPs: []string{"192.168.7.0/24"}},
		{Name: "grouped", Enabled: true, GroupID: closed.ID, OwnerID: u.ID, PresharedKey: true},
		{Name: "both", Enabled: true, GroupID: closed.ID, FilterEnabled: true, FilterRules: []string{"10.1.0.1/32"}, ExpiresAt: time.Now().Add(time.Hour).Unix()},
		{Name: "off", Enabled: false, GroupID: open.ID},
	} {
		if _, err := svc.CreateClient(ctx, in, ""); err != nil {
			t.Fatal(err)
		}
	}
	d, err := svc.Store.Export(ctx, store.ExportLimits{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	load := func() *store.Dump {
		var d store.Dump
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&d); err != nil {
			t.Fatal(err)
		}
		return &d
	}
	// plans are what the clients may do, by location and client.
	plans := func() (map[string]firewall.Client, error) {
		out := map[string]firewall.Client{}
		add := func(where string, s *Snapshot, err error) error {
			if err != nil {
				return err
			}
			p, err := PlanFromSnapshot(s, "wireguard", time.Now(), svc.Log)
			if err != nil {
				return err
			}
			if len(p.PeerIDs) != len(p.Spec.Clients) {
				t.Fatalf("%d peers, rules for %d", len(p.PeerIDs), len(p.Spec.Clients))
			}
			for _, c := range p.Spec.Clients {
				out[where+c.ID] = c
			}
			return nil
		}
		s, err := svc.MainSnapshot(ctx)
		if err := add("main ", s, err); err != nil {
			return nil, err
		}
		all, err := svc.Store.ListLocations(ctx)
		if err != nil {
			return nil, err
		}
		for _, l := range all {
			s, err := svc.LocationSnapshot(ctx, l)
			if err := add("far ", s, err); err != nil {
				return nil, err
			}
		}
		return out, nil
	}
	first, err := plans()
	if err != nil || len(first) != 8 {
		t.Fatal(len(first), err)
	}
	// reaches reports whether c allows what goes to a, tcp port 445.
	reaches := func(c firewall.Client, a string) bool {
		if !c.Filter {
			return true
		}
		ok := len(c.Within) > 0
		for _, l := range c.Within {
			ok = ok && slices.ContainsFunc(l, func(r firewall.Rule) bool {
				return r.Dest.Contains(netip.MustParseAddr(a)) && (r.Proto == "" || r.Proto == "tcp" && (r.PortFrom == 0 || r.PortFrom == 445))
			})
		}
		return ok
	}
	damage := map[string]func(s string) string{
		"empty": func(string) string { return "" },
		"null":  func(string) string { return "null" },
		"half":  func(s string) string { return s[:len(s)/2] },
		"text":  func(string) string { return "\x00\xff'\"\n--" },
		"list":  func(string) string { return `[1,null,"x",{}]` },
		"map":   func(string) string { return `{"addresses":7,"x":[]}` },
		"upper": strings.ToUpper,
		"twice": func(s string) string { return s + s },
		"junk in it": func(s string) string {
			return strings.Replace(s, "10.", "310.", 1)
		},
	}
	refused, stopped, tried := 0, 0, 0
	for _, table := range slices.Sorted(maps.Keys(d.Tables)) {
		if table == "audit_log" {
			continue
		}
		for i := range d.Tables[table] {
			for _, column := range slices.Sorted(maps.Keys(d.Tables[table][i])) {
				// Without the row that restricts it, a group is not
				// restricted: what a row belongs to is left as it is.
				if _, ok := d.Tables[table][i][column].(string); !ok || column == "id" || strings.HasSuffix(column, "_id") {
					continue
				}
				for _, how := range slices.Sorted(maps.Keys(damage)) {
					dump := load()
					row := dump.Tables[table][i]
					was := row[column].(string)
					row[column] = damage[how](was)
					if row[column] == was {
						continue
					}
					what := fmt.Sprintf("%s.%s: %s of %q", table, column, how, was)
					tried++
					if err := svc.Store.Import(ctx, dump, nil); err != nil {
						refused++
						continue
					}
					now, err := plans()
					if err != nil {
						stopped++
						continue
					}
					for id, c := range now {
						f, ok := first[id]
						if !ok {
							t.Errorf("%s: a new client %s", what, id)
							continue
						}
						for _, s := range c.Sources {
							if !slices.ContainsFunc(f.Sources, func(o netip.Prefix) bool { return o.Contains(s.Addr()) && o.Bits() <= s.Bits() }) && column != "addresses" && column != "routed_ips" {
								t.Errorf("%s: %s has %s, not %s", what, id, c.Sources, f.Sources)
							}
						}
						for _, a := range []string{"10.1.0.1", "10.1.0.2", "10.2.0.1", "10.3.0.1", "10.9.9.9", "8.8.8.8"} {
							if reaches(c, a) && !reaches(f, a) {
								t.Errorf("%s: %s reaches %s", what, id, a)
							}
						}
					}
				}
			}
		}
	}
	t.Logf("%d tried, %d refused, %d not applied", tried, refused, stopped)
}

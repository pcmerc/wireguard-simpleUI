package store_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
)

// A location and the groups that may use it are stored together or not at
// all, the main server's with the settings.
func TestLocationWithGroups(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	g := &Group{Name: "staff"}
	if err := s.CreateGroup(ctx, g); err != nil {
		t.Fatal(err)
	}
	groups := func(id string) (out []string) {
		t.Helper()
		m, err := s.LocationGroups(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for g, ids := range m {
			if slices.Contains(ids, id) {
				out = append(out, g)
			}
		}
		slices.Sort(out)
		return out
	}
	if err := s.CreateLocation(ctx, &Location{Name: "bad", Settings: "{}"}, g.ID, "missing"); !errors.Is(err, ErrNoGroup) {
		t.Fatalf("created for a missing group: %v", err)
	}
	if all, err := s.ListLocations(ctx); err != nil || len(all) != 0 {
		t.Fatalf("stored: %v %v", all, err)
	}
	l := &Location{Name: "fra", Settings: "{}"}
	if err := s.CreateLocation(ctx, l, g.ID, ""); err != nil {
		t.Fatal(err)
	}
	if got := groups(l.ID); !slices.Equal(got, []string{"", g.ID}) {
		t.Fatalf("groups %q", got)
	}
	version := LocationVersion(l, []string{g.ID, ""}) // in any order
	if err := s.UpdateLocation(ctx, &Location{ID: l.ID, Name: "x", Settings: "{}"}, LocationVersion(l, []string{g.ID}), nil); !errors.Is(err, ErrChanged) {
		t.Fatalf("changed with an old version: %v", err)
	}
	was := *l
	if err := s.UpdateLocation(ctx, &Location{ID: l.ID, Name: "ber", Settings: `{"mtu":1400}`}, version, []string{"missing"}); !errors.Is(err, ErrNoGroup) {
		t.Fatalf("changed for a missing group: %v", err)
	}
	if got, err := s.GetLocation(ctx, l.ID); err != nil || got.Name != "fra" || got.Settings != "{}" || len(groups(l.ID)) != 2 {
		t.Fatalf("stored: %+v %q %v", got, groups(l.ID), err)
	}
	l.Name, l.Settings = "ber", `{"mtu":1400}`
	if err := s.UpdateLocation(ctx, l, version, []string{g.ID}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateLocation(ctx, &was, version, []string{g.ID, ""}); !errors.Is(err, ErrChanged) {
		t.Fatalf("changed back with the version before: %v", err)
	}
	if got, err := s.GetLocation(ctx, l.ID); err != nil || got.Name != "ber" || !slices.Equal(groups(l.ID), []string{g.ID}) {
		t.Fatalf("stored: %+v %q %v", got, groups(l.ID), err)
	}

	if err := s.ReplaceSetting(ctx, "x", "", false, "1", &MainGroups{Was: groups(MainLocation), Is: []string{"missing"}}, nil); !errors.Is(err, ErrNoGroup) {
		t.Fatalf("setting with a missing group: %v", err)
	}
	if _, had, err := s.GetSetting(ctx, "x"); had || err != nil {
		t.Fatalf("setting stored: %t %v", had, err)
	}
	if err := s.ReplaceSetting(ctx, "x", "", false, "1", &MainGroups{Was: []string{g.ID}, Is: []string{""}}, nil); !errors.Is(err, ErrChanged) {
		t.Fatalf("setting with other groups than there are: %v", err)
	}
	if _, had, err := s.GetSetting(ctx, "x"); had || err != nil || len(groups(MainLocation)) != 2 {
		t.Fatalf("setting stored: %t %v", had, err)
	}
	if err := s.ReplaceSetting(ctx, "x", "", false, "1", &MainGroups{Was: []string{g.ID, ""}, Is: []string{""}}, nil); err != nil {
		t.Fatal(err)
	}
	if v, _, err := s.GetSetting(ctx, "x"); v != "1" || err != nil || !slices.Equal(groups(MainLocation), []string{""}) {
		t.Fatalf("setting %q %v, groups %q", v, err, groups(MainLocation))
	}
}

func TestLocations(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	l := &Location{Name: "Frankfurt", Enabled: true, Settings: `{"endpoint":"fra.example.com"}`}
	if err := s.CreateLocation(ctx, l); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateLocation(ctx, &Location{Name: "Frankfurt", Settings: "{}"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate name: %v", err)
	}
	got, err := s.GetLocation(ctx, l.ID)
	if err != nil || got.Name != "Frankfurt" || !got.Enabled || got.Settings != l.Settings || got.Joined() {
		t.Fatalf("get: %+v %v", got, err)
	}
	version := LocationVersion(got, nil)
	got.Name, got.Enabled, got.Settings = "FRA", false, "{}"
	if err := s.UpdateLocation(ctx, got, version, nil); err != nil {
		t.Fatal(err)
	}
	// An update that changes nothing (MySQL then counts no rows) still works.
	if err := s.UpdateLocation(ctx, got, LocationVersion(got, nil), nil); err != nil {
		t.Fatalf("unchanged update: %v", err)
	}
	if err := s.UpdateLocation(ctx, &Location{ID: "missing"}, "", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update missing: %v", err)
	}
	list, err := s.ListLocations(ctx)
	if err != nil || len(list) != 1 || list[0].Name != "FRA" || list[0].Enabled {
		t.Fatalf("list: %v %v", list, err)
	}
	if _, err := s.GetLocationByPin(ctx, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty pin: %v", err)
	}
}

// A join token works once, only before it expires, and only for the
// location it was made for.
func TestJoinLocation(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	a := &Location{Name: "a", Enabled: true, Settings: "{}"}
	b := &Location{Name: "b", Enabled: true, Settings: "{}"}
	for _, l := range []*Location{a, b} {
		if err := s.CreateLocation(ctx, l); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SetLocationJoin(ctx, a.ID, "hash-a", 1000); err != nil {
		t.Fatal(err)
	}
	if err := s.SetLocationJoin(ctx, "missing", "x", 1000); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing location: %v", err)
	}
	for _, c := range []struct {
		name, hash string
		at         int64
	}{{"unknown", "hash-b", 10}, {"empty", "", 10}, {"expired", "hash-a", 1000}} {
		if _, err := s.JoinLocation(ctx, c.hash, c.at, "pin", "pub", "wireguard", "1"); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if _, err := s.JoinLocation(ctx, "hash-a", 10, "", "pub", "wireguard", "1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("empty pin: %v", err)
	}

	// Used concurrently, the token still works once.
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		wins int
	)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.JoinLocation(ctx, "hash-a", 10, "pin-a", "pub-a", "amneziawg", "0.7.0"); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("token used %d times", wins)
	}
	got, err := s.GetLocationByPin(ctx, "pin-a")
	if err != nil || got.ID != a.ID || got.PublicKey != "pub-a" || got.Implementation != "amneziawg" ||
		got.AppVersion != "0.7.0" || got.JoinHash != "" || got.JoinExpires != 0 || got.JoinedAt != 10 || !got.Joined() {
		t.Fatalf("joined: %+v %v", got, err)
	}
	if _, err := s.JoinLocation(ctx, "hash-a", 10, "pin-x", "pub", "wireguard", "1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second use: %v", err)
	}
	if err := s.TouchLocation(ctx, a.ID, "pin-a", 50, "wireguard", "0.7.1"); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetLocation(ctx, a.ID)
	if got.LastSeen != 50 || got.AppVersion != "0.7.1" || got.Implementation != "wireguard" {
		t.Fatalf("touch: %+v", got)
	}
	// A worker that was replaced records nothing.
	if err := s.TouchLocation(ctx, a.ID, "pin-old", 60, "wireguard", "0.0.1"); err != nil {
		t.Fatal(err)
	}
	if got, _ = s.GetLocation(ctx, a.ID); got.LastSeen != 50 || got.AppVersion != "0.7.1" {
		t.Fatalf("touch by a replaced worker: %+v", got)
	}
}

func TestLocationAssignments(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	g := &Group{Name: "staff", ClientQuota: -1}
	if err := s.CreateGroup(ctx, g); err != nil {
		t.Fatal(err)
	}
	m, err := s.LocationGroups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(m[g.ID], []string{MainLocation}) {
		t.Fatalf("a new group should use the main location: %v", m)
	}
	l := &Location{Name: "fra", Enabled: true, Settings: "{}"}
	if err := s.CreateLocation(ctx, l); err != nil {
		t.Fatal(err)
	}
	if err := s.SetLocationGroups(ctx, l.ID, []string{g.ID, ""}); err != nil {
		t.Fatal(err)
	}
	c := &Client{Name: "laptop", PublicKey: "pub", Addresses: []string{"10.8.0.2/32"}, GroupID: g.ID}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := s.SetClientLocations(ctx, c.ID, []string{l.ID}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.ClientLocationIDs(ctx, c.ID); !slices.Equal(got, []string{l.ID}) {
		t.Fatalf("client locations %v", got)
	}
	m, _ = s.LocationGroups(ctx)
	if !slices.Contains(m[g.ID], l.ID) || !slices.Contains(m[""], l.ID) {
		t.Fatalf("groups %v", m)
	}

	// A client narrowed to the location alone would fall back to all of
	// its group's locations, so the location stays.
	var we *WidenError
	if err := s.DeleteLocation(ctx, l.ID); !errors.As(err, &we) || !slices.Equal(we.ClientIDs, []string{c.ID}) {
		t.Fatalf("deleting the only location of a client: %v", err)
	}
	if _, err := s.GetLocation(ctx, l.ID); err != nil {
		t.Fatalf("location deleted: %v", err)
	}
	if err := s.SetClientLocations(ctx, c.ID, []string{l.ID, MainLocation}); err != nil {
		t.Fatal(err)
	}

	// Deleting the location removes its assignments.
	if err := s.DeleteLocation(ctx, l.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteLocation(ctx, l.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
	m, _ = s.LocationGroups(ctx)
	cl, _ := s.ClientLocations(ctx)
	if slices.Contains(m[g.ID], l.ID) || slices.Contains(m[""], l.ID) || !slices.Equal(cl[c.ID], []string{MainLocation}) {
		t.Fatalf("assignments left: %v %v", m, cl)
	}

	// Deleting a client or a group removes theirs.
	if err := s.SetClientLocations(ctx, c.ID, []string{MainLocation}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	if cl, _ := s.ClientLocations(ctx); len(cl) != 0 {
		t.Fatalf("client assignments left: %v", cl)
	}
	if _, err := s.DeleteGroup(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	if m, _ := s.LocationGroups(ctx); len(m[g.ID]) != 0 {
		t.Fatalf("group assignments left: %v", m)
	}
}

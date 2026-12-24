package store_test

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
)

func newGroup(t *testing.T, s *Store, name string, a GroupAccess) *Group {
	t.Helper()
	g := &Group{Name: name, ClientQuota: -1}
	if err := s.CreateGroupWithMembers(context.Background(), g, nil, a); err != nil {
		t.Fatal(err)
	}
	return g
}

func newResource(t *testing.T, s *Store, name string, groups []string, rules ...string) *Resource {
	t.Helper()
	r := &Resource{Name: name, Rules: rules}
	if err := s.CreateResource(context.Background(), r, groups); err != nil {
		t.Fatal(err)
	}
	return r
}

func groupAccess(t *testing.T, s *Store, id string) GroupAccess {
	t.Helper()
	a, err := s.GroupAccess(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func TestResources(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	g := newGroup(t, s, "staff", GroupAccess{})
	nas := newResource(t, s, "NAS", []string{g.ID, "", g.ID}, "192.168.1.10/32 tcp 445")
	newResource(t, s, "Git", nil, "192.168.1.11/32 tcp 22")
	r, groups, err := s.GetResource(ctx, nas.ID)
	if err != nil || r.Name != "NAS" || !slices.Equal(r.Rules, nas.Rules) || !sameSet(groups, []string{"", g.ID}) || r.CreatedAt == 0 {
		t.Fatalf("%+v %v %v", r, groups, err)
	}
	if list, err := s.ListResources(ctx); err != nil || len(list) != 2 || list[0].Name != "Git" {
		t.Fatalf("list %v, %v", list, err)
	}
	if err := s.CreateResource(ctx, &Resource{Name: "NAS"}, nil); !errors.Is(err, ErrConflict) {
		t.Errorf("a second NAS: %v", err)
	}
	if err := s.CreateResource(ctx, &Resource{Name: "x"}, []string{"missing"}); !errors.Is(err, ErrNoGroup) {
		t.Errorf("a missing group: %v", err)
	}
	if list, _ := s.ListResources(ctx); len(list) != 2 {
		t.Errorf("a refused resource was stored: %d", len(list))
	}

	// The form writes only what was changed in it.
	shown := ResourceFormFields(r, groups)
	other := shown
	other.Description, other.Groups = "files", []string{g.ID} // someone else takes away ""
	if _, _, _, _, err := s.UpdateResourceForm(ctx, nas.ID, shown, other); err != nil {
		t.Fatal(err)
	}
	want := shown
	want.Rules = "192.168.1.10/32 tcp 443\n192.168.1.10/32 tcp 445"
	before, after, oldGroups, groups, err := s.UpdateResourceForm(ctx, nas.ID, shown, want)
	if err != nil || after.Description != "files" || len(after.Rules) != 2 || len(before.Rules) != 1 || !slices.Equal(groups, []string{g.ID}) || !slices.Equal(oldGroups, []string{g.ID}) {
		t.Fatalf("%+v -> %+v, %v -> %v, %v", before, after, oldGroups, groups, err)
	}
	want.Rules = "192.168.1.10/32"
	var ce *ChangedError
	if _, _, _, _, err := s.UpdateResourceForm(ctx, nas.ID, shown, want); !errors.As(err, &ce) || !errors.Is(err, ErrResourceChanged) || !slices.Equal(ce.Fields, []string{"rules"}) {
		t.Fatalf("changed meanwhile: %v", err)
	}
	if r, _, _ := s.GetResource(ctx, nas.ID); len(r.Rules) != 2 {
		t.Errorf("a refused save wrote %v", r.Rules)
	}
	// Groups are added, "" too, and an unknown one is refused as a whole.
	shown = ResourceFormFields(after, groups)
	want = shown
	want.Groups = []string{""}
	if _, _, _, got, err := s.UpdateResourceForm(ctx, nas.ID, shown, want); err != nil || !slices.Equal(got, []string{""}) {
		t.Fatalf("groups %v, %v", got, err)
	}
	shown.Groups, want.Groups = []string{""}, []string{"missing"}
	if _, _, _, _, err := s.UpdateResourceForm(ctx, nas.ID, shown, want); !errors.Is(err, ErrNoGroup) {
		t.Errorf("a missing group: %v", err)
	}
	if _, got, _ := s.GetResource(ctx, nas.ID); !slices.Equal(got, []string{""}) {
		t.Errorf("a refused save changed the groups: %v", got)
	}
	want = shown
	want.Name = "Git"
	if _, _, _, _, err := s.UpdateResourceForm(ctx, nas.ID, shown, want); !errors.Is(err, ErrConflict) {
		t.Errorf("a name in use: %v", err)
	}
	if _, _, _, _, err := s.UpdateResourceForm(ctx, "missing", shown, shown); !errors.Is(err, ErrNotFound) {
		t.Errorf("a missing resource: %v", err)
	}

	if _, _, err := s.DeleteResource(ctx, nas.ID); err != nil {
		t.Fatal(err)
	}
	if a := groupAccess(t, s, ""); len(a.Resources) != 0 {
		t.Errorf("still assigned: %+v", a)
	}
	if _, _, err := s.DeleteResource(ctx, nas.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting it again: %v", err)
	}
}

func TestGroupRuleLimit(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	rules := func(n int) (out []string) {
		for i := range n {
			out = append(out, fmt.Sprintf("10.0.0.0/8 tcp %d", i+1))
		}
		return out
	}
	g := newGroup(t, s, "staff", GroupAccess{})
	a := newResource(t, s, "a", []string{g.ID}, rules(MaxGroupRules-1)...)
	b := newResource(t, s, "b", nil, rules(1)...)
	c := newResource(t, s, "c", nil, rules(2)...)
	shown := groupAccess(t, s, g.ID)
	want := GroupAccess{Resources: []string{a.ID, c.ID}}
	if _, _, err := s.UpdateGroupAccess(ctx, g.ID, shown, want); !errors.Is(err, ErrTooManyRules) {
		t.Errorf("over the limit from the group: %v", err)
	}
	want.Resources = []string{a.ID, b.ID}
	if _, _, err := s.UpdateGroupAccess(ctx, g.ID, shown, want); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	f := ResourceFormFields(b, []string{g.ID})
	more := f
	more.Rules = strings.Join(rules(2), "\n")
	if _, _, _, _, err := s.UpdateResourceForm(ctx, b.ID, f, more); !errors.Is(err, ErrTooManyRules) {
		t.Errorf("over the limit from the resource: %v", err)
	}
	if err := s.CreateResource(ctx, &Resource{Name: "d", Rules: rules(1)}, []string{g.ID}); !errors.Is(err, ErrTooManyRules) {
		t.Errorf("over the limit from a new resource: %v", err)
	}
	if got := groupAccess(t, s, g.ID); !sameSet(got.Resources, want.Resources) {
		t.Errorf("a refused change was written: %v", got.Resources)
	}
}

func TestGroupAccess(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	a, b, c := newResource(t, s, "a", nil, "10.0.0.1/32"), newResource(t, s, "b", nil, "10.0.0.2/32"), newResource(t, s, "c", nil, "10.0.0.3/32")
	g := newGroup(t, s, "staff", GroupAccess{Restricted: true, Resources: []string{a.ID}})
	if got := groupAccess(t, s, g.ID); !got.Restricted || !slices.Equal(got.Resources, []string{a.ID}) {
		t.Fatalf("created with %+v", got)
	}
	if got := groupAccess(t, s, ""); got.Restricted || len(got.Resources) != 0 {
		t.Fatalf("clients without a group: %+v", got)
	}

	// Two forms opened at the same time: each keeps the other's change.
	shown := groupAccess(t, s, g.ID)
	if _, _, err := s.UpdateGroupAccess(ctx, g.ID, shown, GroupAccess{Restricted: true, Resources: []string{a.ID, b.ID}}); err != nil {
		t.Fatal(err)
	}
	before, after, err := s.UpdateGroupAccess(ctx, g.ID, shown, GroupAccess{Restricted: true, Resources: []string{c.ID}})
	if err != nil || !sameSet(before.Resources, []string{a.ID, b.ID}) || !sameSet(after.Resources, []string{b.ID, c.ID}) || !after.Restricted {
		t.Fatalf("%+v -> %+v, %v", before, after, err)
	}
	// Whoever leaves the box alone does not undo the other's tick.
	if _, after, err = s.UpdateGroupAccess(ctx, g.ID, after, GroupAccess{Resources: after.Resources}); err != nil || after.Restricted {
		t.Fatalf("%+v, %v", after, err)
	}
	if _, after, err = s.UpdateGroupAccess(ctx, g.ID, shown, shown); err != nil || after.Restricted {
		t.Fatalf("a stale form restricted it: %+v, %v", after, err)
	}
	for _, id := range []string{"", g.ID} {
		if _, after, err = s.UpdateGroupAccess(ctx, id, GroupAccess{}, GroupAccess{Restricted: true}); err != nil || !after.Restricted {
			t.Fatalf("%q: %+v, %v", id, after, err)
		}
	}

	if _, _, err := s.UpdateGroupAccess(ctx, "missing", GroupAccess{}, GroupAccess{Restricted: true}); !errors.Is(err, ErrNoGroup) {
		t.Errorf("a missing group: %v", err)
	}
	if _, _, err := s.UpdateGroupAccess(ctx, g.ID, GroupAccess{}, GroupAccess{Resources: []string{"missing"}}); !errors.Is(err, ErrNoResource) {
		t.Errorf("a missing resource: %v", err)
	}
	if err := s.CreateGroupWithMembers(ctx, &Group{Name: "x"}, nil, GroupAccess{Restricted: true, Resources: []string{"missing"}}); !errors.Is(err, ErrNoResource) {
		t.Errorf("a new group with a missing resource: %v", err)
	}
	if _, err := s.GetGroupByName(ctx, "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the refused group exists: %v", err)
	}

	// The group form saves it with the rest, and leaves it alone when its
	// fields do not have it (a form opened before the upgrade).
	f := GroupFormFields(g, nil, nil)
	w := f
	w.Name, w.Access = "team", &GroupAccess{}
	if _, err := s.UpdateGroupForm(ctx, g.ID, f, w); err != nil || !groupAccess(t, s, g.ID).Restricted {
		t.Fatalf("a form without access changed it: %v", err)
	}
	now := groupAccess(t, s, g.ID)
	f = GroupFormFields(&Group{Name: "team", ClientQuota: -1}, nil, &now)
	w = f
	w.Access = &GroupAccess{Resources: []string{a.ID}}
	if _, err := s.UpdateGroupForm(ctx, g.ID, f, w); err != nil {
		t.Fatal(err)
	}
	if got := groupAccess(t, s, g.ID); got.Restricted || !slices.Equal(got.Resources, []string{a.ID}) {
		t.Errorf("%+v", got)
	}

	acc, err := s.ReadAccess(ctx)
	if err != nil || len(acc.Restricted) != 1 || !acc.Restricted[""] || !slices.Equal(acc.Resources[g.ID], []string{a.ID}) || len(acc.ByID) != 3 || acc.ByID[a.ID].Rules[0] != "10.0.0.1/32" {
		t.Errorf("%+v, %v", acc, err)
	}
}

// A group is not deleted while its clients could then reach more.
func TestDeleteRestrictedGroup(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name        string
		group, none GroupAccess // resources by name
		clients     bool
		ok          bool
	}{
		{"not restricted", GroupAccess{}, GroupAccess{}, true, true},
		{"restricted, without clients", GroupAccess{Restricted: true}, GroupAccess{}, false, true},
		{"restricted", GroupAccess{Restricted: true, Resources: []string{"a", "b"}}, GroupAccess{}, true, false},
		{"without a group they reach the same", GroupAccess{Restricted: true, Resources: []string{"a", "b"}}, GroupAccess{Restricted: true, Resources: []string{"a", "b"}}, true, true},
		{"without a group they reach less", GroupAccess{Restricted: true, Resources: []string{"a", "b"}}, GroupAccess{Restricted: true, Resources: []string{"b"}}, true, true},
		{"without a group they reach more", GroupAccess{Restricted: true, Resources: []string{"a"}}, GroupAccess{Restricted: true, Resources: []string{"a", "b"}}, true, false},
		{"resources without a restriction", GroupAccess{Restricted: true, Resources: []string{"a"}}, GroupAccess{Resources: []string{"a"}}, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := open(t)
			ids := map[string]string{"a": newResource(t, s, "a", nil, "10.0.0.1/32").ID, "b": newResource(t, s, "b", nil, "10.0.0.2/32").ID}
			for _, a := range []*GroupAccess{&c.group, &c.none} {
				a.Resources = slices.Clone(a.Resources)
				for i, n := range a.Resources {
					a.Resources[i] = ids[n]
				}
			}
			g := newGroup(t, s, "staff", c.group)
			if _, _, err := s.UpdateGroupAccess(ctx, "", GroupAccess{}, c.none); err != nil {
				t.Fatal(err)
			}
			if c.clients {
				if err := s.CreateClient(ctx, &Client{Name: "laptop", PublicKey: "k", GroupID: g.ID}); err != nil {
					t.Fatal(err)
				}
			}
			_, err := s.DeleteGroup(ctx, g.ID)
			var we *WidenError
			if c.ok && err != nil {
				t.Fatal(err)
			} else if !c.ok && (!errors.As(err, &we) || !we.Access || len(we.ClientIDs) != 1) {
				t.Fatalf("deleted: %v", err)
			}
			a := groupAccess(t, s, g.ID)
			if c.ok && (a.Restricted || len(a.Resources) > 0) {
				t.Errorf("its access is left: %+v", a)
			}
			if !c.ok && !a.Restricted {
				t.Error("the refused deletion lifted the restriction")
			}
		})
	}
}

// What SameReach says of a form is what saving it does: when it is the same,
// nothing of the access changes, whatever is stored and whatever the form
// says it showed.
func TestSameReach(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	rnd := rand.New(rand.NewPCG(1, 2))
	ids := []string{newResource(t, s, "A", nil, "10.1.0.1/32").ID, newResource(t, s, "B", nil, "10.1.0.2/32").ID}
	access := func() GroupAccess {
		a := GroupAccess{Restricted: rnd.IntN(2) == 0, SignInHours: int64(rnd.IntN(2) * 8)}
		for range rnd.IntN(4) {
			a.Resources = append(a.Resources, ids[rnd.IntN(2)]) // also twice
		}
		a.ClientBandwidth.Down = rnd.IntN(2) * 5
		return a
	}
	reach := func(a GroupAccess) string {
		slices.Sort(a.Resources)
		return fmt.Sprint(a.Restricted, a.SignInHours, slices.Compact(a.Resources))
	}
	same, changed := 0, 0
	for i := range 400 {
		stored, shown, want := access(), access(), access()
		stored.Resources = groupSetOf(stored.Resources)
		if i%2 == 0 {
			shown = stored
		}
		if i%4 == 0 {
			want.Restricted, want.SignInHours, want.Resources = shown.Restricted, shown.SignInHours, append(slices.Clone(shown.Resources), "")
			slices.Reverse(want.Resources)
		}
		g := newGroup(t, s, fmt.Sprint("g", i), stored)
		before, after, err := s.UpdateGroupAccess(ctx, g.ID, shown, want)
		var ce *ChangedError
		if err != nil && !errors.As(err, &ce) {
			t.Fatal(err)
		}
		if err != nil || reach(before) == reach(after) {
			after = groupAccess(t, s, g.ID)
			if reach(after) != reach(stored) {
				t.Fatalf("refused, and changed: %+v %+v", stored, after)
			}
			same++
			continue
		}
		changed++
		if shown.SameReach(want) {
			t.Fatalf("stored %+v shown %+v want %+v: changed without a confirmation", stored, shown, want)
		}
	}
	if same < 50 || changed < 50 {
		t.Errorf("%d saves changed nothing, %d did", same, changed)
	}
	a := GroupAccess{Restricted: true, Resources: ids, SignInHours: 8}
	for name, b := range map[string]GroupAccess{
		"restriction": {Resources: ids, SignInHours: 8},
		"resources":   {Restricted: true, Resources: ids[:1], SignInHours: 8},
		"hours":       {Restricted: true, Resources: ids, SignInHours: 9},
	} {
		if a.SameReach(b) || b.SameReach(a) {
			t.Errorf("another %s counts as the same", name)
		}
	}
	b := a
	b.ClientBandwidth.Down, b.MemberBandwidth.Down = 5, 5
	if !a.SameReach(b) {
		t.Error("other limits count as another access")
	}
}

func groupSetOf(ids []string) []string {
	out := slices.Clone(ids)
	slices.Sort(out)
	return slices.Compact(out)
}

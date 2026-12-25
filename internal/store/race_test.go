package store_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// The checks that keep clients from using more locations read rows that
// other changes write. These tests run such changes at the same time and
// check that no client ends up with more locations than either change
// alone would give it. On SQLite they pass trivially; make test-db runs them
// on PostgreSQL and MySQL.

func raceRounds() int {
	if os.Getenv("WGSUI_TEST_DB_DRIVER") == "" {
		return 10
	}
	return 60
}

// together runs the functions at the same time and returns their errors.
func together(fns ...func() error) []error {
	errs := make([]error, len(fns))
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, fn := range fns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = fn()
		}()
	}
	close(start)
	wg.Wait()
	return errs
}

func mkLocations(t *testing.T, s *Store, prefix string, n int, groups ...string) []*Location {
	t.Helper()
	ctx := context.Background()
	var out []*Location
	for i := range n {
		l := &Location{Name: fmt.Sprintf("%s-%d", prefix, i), Enabled: true, Settings: "{}"}
		if err := s.CreateLocation(ctx, l); err != nil {
			t.Fatal(err)
		}
		if err := s.SetLocationGroups(ctx, l.ID, groups); err != nil {
			t.Fatal(err)
		}
		out = append(out, l)
	}
	return out
}

// Two deletions of the two locations a client is narrowed to: one of them
// must see the other and refuse.
func TestRaceDeleteNarrowedLocations(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	g := &Group{Name: "g"}
	if err := s.CreateGroup(ctx, g); err != nil {
		t.Fatal(err)
	}
	for i := range raceRounds() {
		ls := mkLocations(t, s, fmt.Sprintf("r%d", i), 3, g.ID)
		c := &Client{Name: fmt.Sprintf("c%d", i), PublicKey: fmt.Sprintf("k%d", i), GroupID: g.ID}
		if err := s.CreateClient(ctx, c, ls[0].ID, ls[1].ID); err != nil {
			t.Fatal(err)
		}
		errs := together(
			func() error { return s.DeleteLocation(ctx, ls[0].ID) },
			func() error { return s.DeleteLocation(ctx, ls[1].ID) },
		)
		var we *WidenError
		for _, err := range errs {
			if err != nil && !errors.As(err, &we) {
				t.Fatal(err)
			}
		}
		ids, err := s.ClientLocationIDs(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(ids) == 0 {
			t.Fatalf("round %d: the client is no longer narrowed (%v)", i, errs)
		}
	}
}

// A client narrowed to a location while that location is deleted: either
// the deletion refuses, or the narrowing fails because the location is
// gone; the client never ends up not narrowed.
func TestRaceNarrowWhileDeletingLocation(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	g := &Group{Name: "g"}
	if err := s.CreateGroup(ctx, g); err != nil {
		t.Fatal(err)
	}
	for i := range raceRounds() {
		ls := mkLocations(t, s, fmt.Sprintf("r%d", i), 2, g.ID)
		c := &Client{Name: fmt.Sprintf("c%d", i), PublicKey: fmt.Sprintf("k%d", i), GroupID: g.ID}
		if err := s.CreateClient(ctx, c, ls[1].ID); err != nil {
			t.Fatal(err)
		}
		errs := together(
			func() error { return s.DeleteLocation(ctx, ls[0].ID) },
			func() error { return s.SetClientLocations(ctx, c.ID, []string{ls[0].ID}) },
		)
		var we *WidenError
		if errs[0] != nil && !errors.As(errs[0], &we) {
			t.Fatal(errs[0])
		}
		if errs[1] != nil && !errors.Is(errs[1], ErrNoLocation) {
			t.Fatal(errs[1])
		}
		ids, err := s.ClientLocationIDs(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(ids) == 0 {
			t.Fatalf("round %d: the client is no longer narrowed (%v)", i, errs)
		}
	}
}

// A client created, or moved, into a group while the group is deleted:
// either it is saved first and the deletion narrows it, or the save fails
// because the group is gone. It never joins the clients without a group
// unnarrowed.
func TestRaceSaveClientWhileDeletingGroup(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	// Clients without a group may use main and extra; the groups main only.
	mkLocations(t, s, "extra", 1, "")
	for i := range raceRounds() {
		g := &Group{Name: fmt.Sprintf("g%d", i)}
		if err := s.CreateGroup(ctx, g); err != nil {
			t.Fatal(err)
		}
		first := &Client{Name: fmt.Sprintf("first%d", i), PublicKey: fmt.Sprintf("f%d", i), GroupID: g.ID}
		if err := s.CreateClient(ctx, first); err != nil {
			t.Fatal(err)
		}
		created := &Client{Name: fmt.Sprintf("new%d", i), PublicKey: fmt.Sprintf("n%d", i), GroupID: g.ID}
		moved := &Client{Name: fmt.Sprintf("moved%d", i), PublicKey: fmt.Sprintf("m%d", i)}
		if err := s.CreateClient(ctx, moved); err != nil {
			t.Fatal(err)
		}
		version := ClientVersion(moved, nil)
		moved.GroupID = g.ID
		errs := together(
			func() error { _, err := s.DeleteGroup(ctx, g.ID); return err },
			func() error { return s.CreateClient(ctx, created) },
			func() error { return s.UpdateClient(ctx, moved, version) },
		)
		if errs[0] != nil {
			t.Fatal(errs[0])
		}
		for j, c := range []*Client{created, moved} {
			if errs[j+1] != nil {
				if !errors.Is(errs[j+1], ErrNoGroup) {
					t.Fatal(errs[j+1])
				}
				continue
			}
			got, err := s.GetClient(ctx, c.ID)
			if err != nil {
				t.Fatal(err)
			}
			ids, err := s.ClientLocationIDs(ctx, c.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.GroupID != "" {
				t.Fatalf("round %d: %s is in a deleted group", i, c.Name)
			}
			if len(ids) != 1 || ids[0] != MainLocation {
				t.Fatalf("round %d: %s may use %v, not main only", i, c.Name, ids)
			}
		}
	}
}

// Two join tokens used at the same time by the same worker: only one
// location takes its pin.
func TestRaceJoinSamePin(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	for i := range raceRounds() {
		ls := mkLocations(t, s, fmt.Sprintf("r%d", i), 2)
		for _, l := range ls {
			if err := s.SetLocationJoin(ctx, l.ID, "h-"+l.ID, 1000); err != nil {
				t.Fatal(err)
			}
		}
		pin := fmt.Sprintf("pin-%d", i)
		errs := together(
			func() error {
				_, err := s.JoinLocation(ctx, "h-"+ls[0].ID, 10, pin, "pub", "wireguard", "1")
				return err
			},
			func() error {
				_, err := s.JoinLocation(ctx, "h-"+ls[1].ID, 10, pin, "pub", "wireguard", "1")
				return err
			},
		)
		if errs[0] == nil && errs[1] == nil {
			t.Fatalf("round %d: both locations took the same pin", i)
		}
	}
}

var errRunning = errors.New("a service runs")

// A restore and a service that records that it runs at the same time:
// either the restore sees the record and changes nothing, or the record is
// written after the restore, never lost in between.
func TestRaceImportWhileServiceStarts(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	for i := range raceRounds() {
		d, err := s.Export(ctx, ExportLimits{})
		if err != nil {
			t.Fatal(err)
		}
		id := fmt.Sprintf("svc%d", i)
		errs := together(
			func() error {
				return s.Import(ctx, d, func(all []*Instance) error {
					if len(all) > 0 {
						return errRunning
					}
					return nil
				})
			},
			func() error { return s.MarkRunning(ctx, &Instance{ID: id, Host: "h", PID: 1, At: 1}) },
		)
		if errs[1] != nil || (errs[0] != nil && !errors.Is(errs[0], errRunning)) {
			t.Fatal(errs)
		}
		all, err := s.Instances(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(all) != 1 || all[0].ID != id {
			t.Fatalf("round %d: records %v after %v", i, all, errs)
		}
		if err := s.MarkStopped(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
}

// A client's owner saves its form while an administrator disables it with a
// writer that does not take the assignment lock: the disable is never lost.
// Either it commits first and the save is refused, or it waits for the save.
func TestRaceDisableWhileSaving(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	c := &Client{Name: "c", PublicKey: "k", Enabled: true}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	refused := 0
	for i := range raceRounds() * 5 {
		cur, err := s.GetClient(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !cur.Enabled {
			if err := s.SetClientEnabled(ctx, cur, true); err != nil {
				t.Fatal(err)
			}
			cur.Enabled = true
		}
		version := ClientVersion(cur, nil)
		form := *cur
		form.Notes = fmt.Sprintf("edit %d", i)
		admin := *cur
		errs := together(
			func() error { return s.SetClientEnabled(ctx, &admin, false) },
			func() error { return s.UpdateClient(ctx, &form, version) },
		)
		if errs[0] != nil {
			t.Fatal(errs[0])
		}
		switch {
		case errors.Is(errs[1], ErrChanged):
			refused++
		case errs[1] != nil:
			t.Fatal(errs[1])
		}
		got, err := s.GetClient(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Enabled {
			t.Fatalf("round %d: the administrator's disable was undone by the save", i)
		}
	}
	t.Logf("%d saves refused", refused)
}

// A save of a form that showed the client before an administrator narrowed
// it is refused, also when it would remove the narrowing.
func TestStaleSaveKeepsNarrowing(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	g := &Group{Name: "g"}
	if err := s.CreateGroup(ctx, g); err != nil {
		t.Fatal(err)
	}
	ls := mkLocations(t, s, "n", 2, g.ID)
	c := &Client{Name: "c", PublicKey: "k", Enabled: true, GroupID: g.ID}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	shown := ClientVersion(c, nil)
	if err := s.SetClientLocations(ctx, c.ID, []string{ls[0].ID}); err != nil {
		t.Fatal(err)
	}
	form := *c
	form.Notes = "edited"
	if err := s.UpdateClientLocations(ctx, &form, shown, nil); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale save that removes the narrowing: %v", err)
	}
	if err := s.UpdateClient(ctx, &form, shown); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale save: %v", err)
	}
	if ids, _ := s.ClientLocationIDs(ctx, c.ID); len(ids) != 1 || ids[0] != ls[0].ID {
		t.Fatalf("narrowing after the refused saves: %v", ids)
	}
	if got, _ := s.GetClient(ctx, c.ID); got.Notes != "" {
		t.Fatal("a refused save was written")
	}
	// The version of what is stored now is accepted.
	if err := s.UpdateClientLocations(ctx, &form, ClientVersion(c, []string{ls[0].ID}), nil); err != nil {
		t.Fatal(err)
	}
	if ids, _ := s.ClientLocationIDs(ctx, c.ID); len(ids) != 0 {
		t.Fatalf("narrowing after the save: %v", ids)
	}
	if err := s.UpdateClient(ctx, &form, ""); err == nil {
		t.Fatal("a save without a version was accepted")
	}
}

// Creations for one owner at the same moment, with a limit: exactly as many
// as the limit is are created, whatever the order, and the others are
// refused with ErrQuota.
func TestRaceCreateWithinQuota(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	const limit, tries = 2, 8
	for i := range raceRounds() {
		u := &User{Username: fmt.Sprintf("owner%d", i), Role: "user", ClientQuota: -1}
		if err := s.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
		fns := make([]func() error, tries)
		for j := range fns {
			c := &Client{Name: fmt.Sprintf("c%d-%d", i, j), PublicKey: fmt.Sprintf("q%d-%d", i, j), OwnerID: u.ID}
			fns[j] = func() error { return s.CreateClientWithin(ctx, c, limit) }
		}
		created := 0
		for _, err := range together(fns...) {
			switch {
			case err == nil:
				created++
			case !errors.Is(err, ErrQuota):
				t.Fatal(err)
			}
		}
		n, err := s.CountClientsOwnedBy(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if created != limit || n != limit {
			t.Fatalf("round %d: %d creations succeeded and the owner has %d clients, want %d", i, created, n, limit)
		}
	}
	// No limit, and a limit of none.
	u := &User{Username: "unlimited", Role: "user", ClientQuota: -1}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	for j := range 3 {
		if err := s.CreateClientWithin(ctx, &Client{Name: "u", PublicKey: fmt.Sprintf("u%d", j), OwnerID: u.ID}, -1); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.CreateClientWithin(ctx, &Client{Name: "z", PublicKey: "z0", OwnerID: u.ID}, 0); !errors.Is(err, ErrQuota) {
		t.Fatalf("limit 0: %v, want ErrQuota", err)
	}
}

// An account that is in use can be disabled: its sessions are written all the
// time.
func TestDisableWhileInUse(t *testing.T) {
	ctx := t.Context()
	s := open(t)
	newUser(t, s, &User{Username: "root", Role: "admin", PasswordHash: "pw"})
	for i := range 15 {
		u := &User{Username: fmt.Sprint("u", i), Role: "user", PasswordHash: "pw"}
		newUser(t, s, u)
		at := time.Now().Unix()
		id := func(k int) string { return fmt.Sprintf("%064d", i*100+k) }
		for k := range 20 {
			if err := s.CreateSession(ctx, &Session{IDHash: id(k), UserID: u.ID, CreatedAt: at, LastSeen: at, ExpiresAt: at + 3600}, SessionFor{}); err != nil {
				t.Fatal(err)
			}
		}
		shown := FormFields(u, nil)
		want := shown
		want.Disabled = true
		errs := together(func() error {
			for k := range 20 {
				_ = s.TouchSession(ctx, id(k), at+1)
			}
			return nil
		}, func() error { _, _, _, err := s.UpdateUserForm(ctx, u.ID, shown, want); return err })
		if errs[1] != nil {
			t.Fatal(errs[1])
		}
	}
}

// A new account and its groups are saved together or not at all, also when
// several are created at the same moment.
func TestCreateUserWithGroups(t *testing.T) {
	ctx := t.Context()
	s := open(t)
	var groups []string
	for i := range 4 {
		g := &Group{Name: fmt.Sprint("g", i), ClientQuota: -1}
		if err := s.CreateGroup(ctx, g); err != nil {
			t.Fatal(err)
		}
		groups = append(groups, g.ID)
	}
	storetest.Exec(t, s, `ALTER TABLE group_members RENAME TO gone`)
	if err := s.CreateUser(ctx, &User{Username: "alice", Role: "user", ClientQuota: -1}, groups...); err == nil || errors.Is(err, ErrConflict) {
		t.Errorf("when groups cannot be written: %v", err)
	}
	storetest.Exec(t, s, `ALTER TABLE gone RENAME TO group_members`)
	if _, err := s.GetUserByUsername(ctx, "alice"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an account without its groups: %v", err)
	}
	for i := range 25 {
		create := func(k int) func() error {
			return func() error {
				u := &User{Username: fmt.Sprintf("u%d-%d", i, k), Role: "user", ClientQuota: -1}
				if err := s.CreateUser(ctx, u, groups...); err != nil {
					return err
				}
				if ids, err := s.UserGroupIDs(ctx, u.ID); err != nil || len(ids) != len(groups) {
					return fmt.Errorf("%d groups, %v", len(ids), err)
				}
				return nil
			}
		}
		if err := errors.Join(together(create(0), create(1), create(2))...); err != nil {
			t.Fatal(err)
		}
	}
}

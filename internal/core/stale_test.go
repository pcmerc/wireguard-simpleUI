package core

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

type staleEnv struct {
	svc           *Service
	c             *store.Client
	wide, narrow  *store.Group
	owner, other  *store.User
	extraLocation *store.Location
}

// staleSetup returns a client of owner in the group wide, which may use a
// location that the group narrow may not.
func staleSetup(t *testing.T) *staleEnv {
	t.Helper()
	ctx := context.Background()
	var fail atomic.Bool
	e := &staleEnv{svc: syncService(t, &fail)}
	e.wide, e.narrow = &store.Group{Name: "wide"}, &store.Group{Name: "narrow"}
	for _, g := range []*store.Group{e.wide, e.narrow} {
		if err := e.svc.Store.CreateGroup(ctx, g); err != nil {
			t.Fatal(err)
		}
	}
	e.extraLocation = &store.Location{Name: "extra", Enabled: true, Settings: "{}"}
	if err := e.svc.Store.CreateLocation(ctx, e.extraLocation); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Store.SetLocationGroups(ctx, e.extraLocation.ID, []string{e.wide.ID}); err != nil {
		t.Fatal(err)
	}
	e.owner = &store.User{Username: "owner", Role: "user", ClientQuota: -1}
	e.other = &store.User{Username: "other", Role: "user", ClientQuota: -1}
	for _, u := range []*store.User{e.owner, e.other} {
		if err := e.svc.Store.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	c, err := e.svc.CreateClient(ctx, ClientInput{Name: "c", Enabled: true, Keepalive: -1, GroupID: e.wide.ID, OwnerID: e.owner.ID}, "")
	if err != nil {
		t.Fatal(err)
	}
	e.c = c
	return e
}

func (e *staleEnv) load(t *testing.T) *store.Client {
	t.Helper()
	c, err := e.svc.Store.GetClient(context.Background(), e.c.ID)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// restrict is what an administrator does: move the client to the narrow
// group, give it to another owner, turn its filter on and disable it.
func (e *staleEnv) restrict(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	fresh := e.load(t)
	in := formInput(t, e.svc, fresh)
	in.GroupID, in.OwnerID = e.narrow.ID, e.other.ID
	in.FilterEnabled, in.FilterRules = true, []string{"10.0.0.1/32 tcp 443"}
	if err := e.svc.UpdateClient(ctx, fresh, in); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetClientsEnabled(ctx, []*store.Client{fresh}, false, nil); err != nil {
		t.Fatal(err)
	}
}

func (e *staleEnv) checkRestricted(t *testing.T) *store.Client {
	t.Helper()
	got := e.load(t)
	if got.GroupID != e.narrow.ID || got.OwnerID != e.other.ID || got.Enabled || !got.FilterEnabled {
		t.Fatalf("the restriction was undone: narrow group %t, other owner %t, enabled %t, filter %t",
			got.GroupID == e.narrow.ID, got.OwnerID == e.other.ID, got.Enabled, got.FilterEnabled)
	}
	return got
}

// A key or preshared key change of a client loaded before an
// administrator's change writes the keys only; when the client's group or
// owner, which decide who may change it, changed meanwhile, it is refused.
func TestKeyChangesKeepOtherChanges(t *testing.T) {
	ctx := context.Background()
	e := staleSetup(t)
	stale := e.load(t)
	// The administrator turns the filter on and disables the client.
	fresh := e.load(t)
	in := formInput(t, e.svc, fresh)
	in.FilterEnabled, in.FilterRules = true, []string{"10.0.0.1/32 tcp 443"}
	if err := e.svc.UpdateClient(ctx, fresh, in); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetClientsEnabled(ctx, []*store.Client{fresh}, false, nil); err != nil {
		t.Fatal(err)
	}
	kept := func() *store.Client {
		t.Helper()
		got := e.load(t)
		if got.Enabled || !got.FilterEnabled {
			t.Fatalf("the administrator's change was undone: enabled %t, filter %t", got.Enabled, got.FilterEnabled)
		}
		return got
	}
	if err := e.svc.SetPresharedKey(ctx, stale, true); err != nil {
		t.Fatal(err)
	}
	if got := kept(); !got.HasPSK() {
		t.Fatal("the preshared key was not saved")
	}
	if err := e.svc.RotateKeys(ctx, stale, ""); err != nil {
		t.Fatal(err)
	}
	if got := kept(); got.PublicKey != stale.PublicKey || got.PublicKey == e.c.PublicKey || !got.HasPSK() {
		t.Fatal("the new keys were not saved")
	}
	if err := e.svc.SetPresharedKey(ctx, stale, false); err != nil {
		t.Fatal(err)
	}
	if got := kept(); got.HasPSK() {
		t.Fatal("the preshared key was not removed")
	}
	server, err := e.svc.ServerPublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var ve *ValidationError
	if err := e.svc.RotateKeys(ctx, stale, server); !errors.As(err, &ve) {
		t.Fatalf("the server's own key as a client key: %v", err)
	}

	// Moved to another group and owner: the access checked with the
	// loaded client no longer holds.
	e.restrict(t)
	before := e.checkRestricted(t)
	if err := e.svc.SetPresharedKey(ctx, stale, true); !errors.Is(err, store.ErrChanged) {
		t.Fatalf("preshared key of a moved client: %v", err)
	}
	if err := e.svc.RotateKeys(ctx, stale, ""); !errors.Is(err, store.ErrChanged) {
		t.Fatalf("keys of a moved client: %v", err)
	}
	if _, err := e.svc.SetClientsEnabled(ctx, []*store.Client{stale}, true, nil); !errors.Is(err, store.ErrChanged) {
		t.Fatalf("enabling a moved client: %v", err)
	}
	if got := e.checkRestricted(t); got.HasPSK() || got.PublicKey != before.PublicKey {
		t.Fatal("a refused change was saved")
	}
	stale = e.load(t)
	if err := e.svc.Store.DeleteClient(ctx, stale); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetPresharedKey(ctx, stale, true); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("preshared key of a deleted client: %v", err)
	}
	if err := e.svc.RotateKeys(ctx, stale, ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("keys of a deleted client: %v", err)
	}
}

// The client form writes back the fields it leaves alone, so it is refused
// when the client changed after it was loaded.
func TestClientFormRefusedWhenChanged(t *testing.T) {
	ctx := context.Background()
	e := staleSetup(t)
	stale := e.load(t)
	// The form shows the client before the administrator restricts it.
	in := formInput(t, e.svc, stale)
	e.restrict(t)
	in.Notes = "new laptop"
	err := e.svc.UpdateClient(ctx, stale, in)
	var ve *ValidationError
	if !errors.As(err, &ve) || !slices.Equal(ve.Errs, []string{"client.err_changed"}) {
		t.Fatalf("update of a changed client: %v", err)
	}
	if stale.Notes != "" || stale.GroupID != e.wide.ID {
		t.Fatal("the refused update changed the loaded client")
	}
	if got := e.checkRestricted(t); got.Notes != "" {
		t.Fatal("the refused update was saved")
	}

	// It is saved when nothing changed meanwhile; locations too.
	fresh := e.load(t)
	in = formInput(t, e.svc, fresh)
	in.Notes, in.SetLocations, in.Locations = "new laptop", true, []string{store.MainLocation}
	if err := e.svc.UpdateClient(ctx, fresh, in); err != nil {
		t.Fatal(err)
	}
	if got := e.checkRestricted(t); got.Notes != "new laptop" {
		t.Fatal("the update was not saved")
	}
	if ids, _ := e.svc.Store.ClientLocationIDs(ctx, e.c.ID); !slices.Equal(ids, []string{store.MainLocation}) {
		t.Fatalf("narrowed to %v", ids)
	}

	// Keys are not form fields: a key change does not refuse the form,
	// and the form does not undo it.
	before := e.load(t)
	rotated := e.load(t)
	if err := e.svc.RotateKeys(ctx, rotated, ""); err != nil {
		t.Fatal(err)
	}
	in = formInput(t, e.svc, before)
	in.Notes = "rotated"
	if err := e.svc.UpdateClient(ctx, before, in); err != nil {
		t.Fatal(err)
	}
	if got := e.load(t); got.PublicKey != rotated.PublicKey || got.PrivateKey != rotated.PrivateKey || got.Notes != "rotated" {
		t.Fatal("the form undid the key change")
	}
	if before.PublicKey != rotated.PublicKey {
		t.Fatal("the saved client does not hold the stored keys")
	}
}

// Owners keep changing the preshared key of their client while an
// administrator restricts it: the restriction always stays.
func TestKeyChangesRaceAdminChange(t *testing.T) {
	ctx := context.Background()
	e := staleSetup(t)
	for range 10 {
		reset := e.load(t)
		in := formInput(t, e.svc, reset)
		in.GroupID, in.OwnerID, in.Enabled, in.FilterEnabled, in.FilterRules = e.wide.ID, e.owner.ID, true, false, nil
		if err := e.svc.UpdateClient(ctx, reset, in); err != nil {
			t.Fatal(err)
		}
		var stop atomic.Bool
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for !stop.Load() {
					snap, err := e.svc.Store.GetClient(ctx, e.c.ID)
					if err != nil || snap.OwnerID != e.owner.ID { // out of the owner's scope now
						return
					}
					_ = e.svc.SetPresharedKey(ctx, snap, true)
				}
			})
		}
		time.Sleep(5 * time.Millisecond)
		e.restrict(t)
		time.Sleep(10 * time.Millisecond)
		stop.Store(true)
		wg.Wait()
		e.checkRestricted(t)
	}
}

// A worker's snapshot never mixes a client's group from before a change
// with its narrowing from after it.
//
// Before: the client is in group A (main, X), narrowed to main.
// After:  in group B (main, Y), narrowed to main and X (X is not B's).
// Neither lets worker X serve the client.
func TestSnapshotReadsOneState(t *testing.T) {
	ctx := context.Background()
	var fail atomic.Bool
	svc := syncService(t, &fail)
	svc.Cfg.Cluster.Mode = config.ModeMain
	ga, gb := &store.Group{Name: "A"}, &store.Group{Name: "B"}
	for _, g := range []*store.Group{ga, gb} {
		if err := svc.Store.CreateGroup(ctx, g); err != nil {
			t.Fatal(err)
		}
	}
	x := &store.Location{Name: "X", Enabled: true, Settings: "{}"}
	y := &store.Location{Name: "Y", Enabled: true, Settings: "{}"}
	for _, l := range []*store.Location{x, y} {
		if err := svc.Store.CreateLocation(ctx, l); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.Store.SetLocationGroups(ctx, x.ID, []string{ga.ID}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.SetLocationGroups(ctx, y.ID, []string{gb.ID}); err != nil {
		t.Fatal(err)
	}
	c, err := svc.CreateClient(ctx, ClientInput{Name: "c", Enabled: true, Keepalive: -1, GroupID: ga.ID,
		SetLocations: true, Locations: []string{store.MainLocation}}, "")
	if err != nil {
		t.Fatal(err)
	}
	locX, err := svc.Store.GetLocation(ctx, x.ID)
	if err != nil {
		t.Fatal(err)
	}
	var stop atomic.Bool
	var seen, fetches atomic.Int64
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() { // workers fetching their snapshot
			for !stop.Load() {
				snap, err := svc.LocationSnapshot(ctx, locX)
				fetches.Add(1)
				if err == nil && len(snap.Peers) > 0 {
					seen.Add(1)
				}
			}
		})
	}
	deadline := time.Now().Add(2 * time.Second)
	flips := 0
	for time.Now().Before(deadline) && seen.Load() == 0 {
		cur, err := svc.Store.GetClient(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		next := *cur
		locs := []string{store.MainLocation}
		if cur.GroupID == ga.ID {
			next.GroupID, locs = gb.ID, append(locs, x.ID)
		} else {
			next.GroupID = ga.ID
		}
		n, err := svc.Store.ClientLocationIDs(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.Store.UpdateClientLocations(ctx, &next, store.ClientVersion(cur, n), locs); err != nil {
			t.Fatal(err)
		}
		flips++
	}
	stop.Store(true)
	wg.Wait()
	if n := seen.Load(); n > 0 {
		t.Fatalf("after %d changes, %d of %d snapshots let X serve the client", flips, n, fetches.Load())
	}
}

// formInput is InputFromClient of c with the version that a form showing c
// (and the client's narrowing as stored now) sends.
func formInput(t testing.TB, svc *Service, c *store.Client) ClientInput {
	t.Helper()
	in := InputFromClient(c)
	n, err := svc.Store.ClientLocationIDs(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	in.Version = store.ClientVersion(c, n)
	return in
}

// A deletion or a one-time link with a client loaded before it moved to
// another group and owner is refused, unless the access is checked again
// with the client as it is now and still holds: then a disable or a
// deletion by an administrator, for one, is not lost to a move.
func TestMovedClientNeedsAccessAgain(t *testing.T) {
	ctx := context.Background()
	e := staleSetup(t)
	stale := e.load(t)
	fresh := e.load(t)
	in := formInput(t, e.svc, fresh)
	in.GroupID, in.OwnerID = e.narrow.ID, e.other.ID
	if err := e.svc.UpdateClient(ctx, fresh, in); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateOneTimeLink(ctx, stale, false, e.owner, ""); !errors.Is(err, store.ErrChanged) {
		t.Fatalf("a link to a moved client: %v", err)
	}
	if _, err := e.svc.DeleteClients(ctx, []*store.Client{stale}, nil); !errors.Is(err, store.ErrChanged) {
		t.Fatalf("deleting a moved client: %v", err)
	}
	// The owner it was loaded with may no longer change it.
	ownerOnly := func(c *store.Client) bool { return c.OwnerID == e.owner.ID }
	if _, err := e.svc.DeleteClients(ctx, []*store.Client{stale}, ownerOnly); !errors.Is(err, store.ErrChanged) {
		t.Fatalf("deleting a client moved out of reach: %v", err)
	}
	if _, err := e.svc.SetClientsEnabled(ctx, []*store.Client{stale}, false, ownerOnly); !errors.Is(err, store.ErrChanged) {
		t.Fatalf("disabling a client moved out of reach: %v", err)
	}
	if got := e.load(t); !got.Enabled || got.GroupID != e.narrow.ID {
		t.Fatalf("a refused change was saved: enabled %t, moved %t", got.Enabled, got.GroupID == e.narrow.ID)
	}
	// An administrator still may.
	all := func(*store.Client) bool { return true }
	if _, err := e.svc.SetClientsEnabled(ctx, []*store.Client{stale}, false, all); err != nil {
		t.Fatalf("an administrator disabling a moved client: %v", err)
	}
	if got := e.load(t); got.Enabled || got.GroupID != e.narrow.ID || got.OwnerID != e.other.ID {
		t.Fatalf("after the disable: enabled %t, moved %t", got.Enabled, got.GroupID == e.narrow.ID && got.OwnerID == e.other.ID)
	}
	if _, err := e.svc.DeleteClients(ctx, []*store.Client{stale}, all); err != nil {
		t.Fatalf("an administrator deleting a moved client: %v", err)
	}
	if _, err := e.svc.Store.GetClient(ctx, e.c.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the moved client was not deleted: %v", err)
	}
}

// A context marked by BoundAudit, such as the shutdown's, bounds the
// write by its deadline and its cancellation.
func TestBoundAuditKeepsDeadline(t *testing.T) {
	var fail atomic.Bool
	svc := syncService(t, &fail)
	ctx, cancel := context.WithDeadline(BoundAudit(context.Background()), time.Now().Add(-time.Second))
	defer cancel()
	if err := svc.AuditErr(ctx, nil, "192.0.2.1", "auth.summary", "", ""); err == nil {
		t.Fatal("entry written after its context's deadline")
	}
	ctx, cancel = context.WithCancel(BoundAudit(context.Background()))
	cancel()
	if err := svc.AuditErr(ctx, nil, "192.0.2.1", "auth.summary", "", ""); err == nil {
		t.Fatal("entry written with its context cancelled")
	}
}

// Any other context's deadline does not bound the write: a request that
// ran up to its deadline is still recorded.
func TestAuditOutlivesRequestDeadline(t *testing.T) {
	var fail atomic.Bool
	svc := syncService(t, &fail)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if err := svc.AuditErr(ctx, nil, "192.0.2.1", "client.deleted", "c", ""); err != nil {
		t.Fatalf("entry not written after the request's deadline: %v", err)
	}
}

// An audit entry is written whatever happened to the caller's context: a
// request whose client went away is still recorded.
func TestAuditIgnoresCancel(t *testing.T) {
	var fail atomic.Bool
	svc := syncService(t, &fail)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := svc.AuditErr(ctx, nil, "192.0.2.1", "client.config_downloaded", "c", ""); err != nil {
		t.Fatal(err)
	}
	all, _, err := svc.Store.ListAudit(context.Background(), store.AuditFilter{}, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, a := range all {
		if a.Action == "client.config_downloaded" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d entries written with a cancelled context, want 1", n)
	}
}

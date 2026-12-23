package core

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// gatedClient returns a client of a new user in a group whose clients need
// a sign-in every hours, and a session of that user.
func gatedClient(t *testing.T, svc *Service, name string, hours int64) (g *store.Group, u *store.User, c *store.Client) {
	t.Helper()
	ctx := context.Background()
	g = &store.Group{Name: name, ClientQuota: -1}
	if err := svc.CreateGroup(ctx, g, nil, store.GroupAccess{SignInHours: hours}); err != nil {
		t.Fatal(err)
	}
	u = &store.User{Username: name, Role: "user", PasswordHash: "x"}
	if err := svc.Store.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	newSession(t, svc, u)
	c, err := svc.CreateClient(ctx, ClientInput{Name: name, Enabled: true, Keepalive: -1, GroupID: g.ID, OwnerID: u.ID}, "")
	if err != nil {
		t.Fatal(err)
	}
	return g, u, c
}

func newSession(t *testing.T, svc *Service, u *store.User) {
	t.Helper()
	ss := &store.Session{IDHash: u.ID, UserID: u.ID, CreatedAt: 1, LastSeen: 1, ExpiresAt: 1 << 40}
	if err := svc.Store.CreateSession(context.Background(), ss, store.SessionFor{}); err != nil {
		t.Fatal(err)
	}
}

// connected returns whether the interface has the client as a peer.
func connected(t *testing.T, svc *Service, c *store.Client) bool {
	t.Helper()
	peers, err := svc.Device.Peers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return slices.ContainsFunc(peers, func(p wg.PeerStat) bool { return p.PublicKey == c.PublicKey })
}

func TestLockedClients(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	g, u, c := gatedClient(t, svc, "bob", 12)
	loc := mkLocation(t, svc, "fra", g.ID)
	if err := svc.Store.SetLocationGroups(ctx, store.MainLocation, []string{g.ID}); err != nil {
		t.Fatal(err)
	}
	exempt, err := svc.CreateClient(ctx, ClientInput{Name: "server", Enabled: true, Keepalive: -1, GroupID: g.ID, SignInExempt: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	// served returns until when each server serves the client: -1 not at all.
	served := func() (main, worker int64) {
		t.Helper()
		out := []int64{-1, -1}
		m, err := svc.MainSnapshot(ctx)
		if err != nil {
			t.Fatal(err)
		}
		w, err := svc.LocationSnapshot(ctx, loc)
		if err != nil {
			t.Fatal(err)
		}
		for i, snap := range []*Snapshot{m, w} {
			for _, p := range snap.Peers {
				if p.ID == c.ID {
					out[i] = p.ExpiresAt
				}
			}
			if peerOf(t, snap, exempt).ExpiresAt != 0 {
				t.Error("the exempt client has an end")
			}
		}
		return out[0], out[1]
	}
	if m, w := served(); m != -1 || w != -1 || connected(t, svc, c) {
		t.Fatal("served while locked", m, w)
	}
	until, err := svc.UnlockClient(ctx, c, u.ID, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if m, w := served(); m != until || w != until || !connected(t, svc, c) {
		t.Fatalf("served until %d and %d, not %d", m, w, until)
	}
	if keys, err := svc.servedKeys(ctx, loc); err != nil || !keys[c.PublicKey] {
		t.Error(keys, err)
	}

	// The client's own expiry counts too, whichever comes first.
	in := InputFromClient(c)
	in.Version, in.ExpiresAt = store.ClientVersion(c, nil), time.Now().Add(time.Hour).Unix()
	if err := svc.UpdateClient(ctx, c, in); err != nil {
		t.Fatal(err)
	}
	if m, w := served(); m != in.ExpiresAt || w != in.ExpiresAt {
		t.Errorf("served until %d and %d, not %d", m, w, in.ExpiresAt)
	}

	// Nothing to do yet; then the owner's sessions end.
	if err := svc.applyLocks(ctx, time.Now()); err != nil || !connected(t, svc, c) {
		t.Fatal("disconnected early", err)
	}
	if err := svc.Store.DeleteUserSessions(ctx, u.ID, ""); err != nil {
		t.Fatal(err)
	}
	if err := svc.applyLocks(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if m, w := served(); m != -1 || w != -1 || connected(t, svc, c) {
		t.Fatal("still served", m, w)
	}
	if keys, err := svc.servedKeys(ctx, loc); err != nil || keys[c.PublicKey] || !keys[exempt.PublicKey] {
		t.Error(keys, err)
	}
}

// When the time is up the client is disconnected, also while the database
// cannot be reached, and nobody else is.
func TestUnlockTimeIsUp(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	_, u, c := gatedClient(t, svc, "bob", 1)
	other := mkClient(t, svc, "other", "")
	if _, err := svc.UnlockClient(ctx, c, u.ID, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.applyLocks(ctx, time.Now().Add(59*time.Minute)); err != nil || !connected(t, svc, c) {
		t.Fatal("disconnected early", err)
	}
	if err := svc.dropEnded(ctx, time.Now().Add(59*time.Minute)); err != nil || !connected(t, svc, c) {
		t.Fatal("disconnected early", err)
	}
	if err := svc.Store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := svc.applyLocks(ctx, time.Now().Add(time.Hour)); err == nil {
		t.Error("no error without a database")
	}
	// One that waits for the database does not hold it up.
	svc.syncMu.Lock()
	defer svc.syncMu.Unlock()
	if err := svc.dropEnded(ctx, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if connected(t, svc, c) {
		t.Error("still connected")
	}
	if !connected(t, svc, other) {
		t.Error("a client without sign-ins was disconnected")
	}
}

// Before anything was applied there is nothing to do; when the first
// synchronisation fails, it is tried again.
func TestApplyLocksRetriesTheFirstSync(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	c := mkClient(t, svc, "laptop", "")
	if err := svc.Device.ClearPeers(ctx); err != nil {
		t.Fatal(err)
	}
	svc.applied, svc.wgErr = nil, nil
	if err := svc.dropEnded(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := svc.applyLocks(ctx, time.Now()); err != nil || connected(t, svc, c) {
		t.Fatal("did not wait for the first synchronisation", err)
	}
	svc.wgErr = errors.New("the database was not there")
	if err := svc.applyLocks(ctx, time.Now()); err != nil || !connected(t, svc, c) {
		t.Fatal("not tried again", err)
	}
}

// The running service notices a lock without being told by the one who
// made it, and at once when it is asked to look.
func TestWatchUnlocks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc := mainService(t)
	_, u, c := gatedClient(t, svc, "bob", 1)
	if _, err := svc.UnlockClient(ctx, c, u.ID, u.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { svc.watchUnlocks(ctx); close(done) }()
	if err := svc.Store.SetPassword(ctx, u.ID, "new", false, ""); err != nil {
		t.Fatal(err)
	}
	svc.CheckUnlocks()
	svc.CheckUnlocks() // does not wait
	for end := time.Now().Add(5 * time.Second); connected(t, svc, c); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("still connected")
		}
	}
	cancel()
	<-done
}

func TestSignInHoursLimits(t *testing.T) {
	ctx := context.Background()
	svc := mainService(t)
	g, _, _ := gatedClient(t, svc, "bob", 12)
	for h, ok := range map[int64]bool{-1: false, 0: true, 1: true, store.MaxSignInHours: true, store.MaxSignInHours + 1: false} {
		a := store.GroupAccess{SignInHours: h}
		if err := svc.CreateGroup(ctx, &store.Group{Name: time.Duration(h).String()}, nil, a); (err == nil) != ok {
			t.Errorf("new group, %d hours: %v", h, err)
		}
		cur, err := svc.Store.GroupAccess(ctx, g.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.UpdateGroup(ctx, g.ID, store.GroupFormFields(g, nil, &cur), store.GroupFormFields(g, nil, &a)); (err == nil) != ok {
			t.Errorf("group, %d hours: %v", h, err)
		}
		none, err := svc.Store.GroupAccess(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := svc.UpdateNoGroupAccess(ctx, none, a); (err == nil) != ok {
			t.Errorf("no group, %d hours: %v", h, err)
		}
	}
}

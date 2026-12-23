package cluster

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// A client that needs a sign-in connects through a worker while it is
// unlocked only, and locking it reaches the worker without further ado.
func TestWorkerServesUnlockedClients(t *testing.T) {
	m := newMain(t)
	ctx, cancel := context.WithCancel(context.Background())
	background := make(chan struct{})
	go func() { m.svc.RunBackground(ctx); close(background) }()
	t.Cleanup(func() { cancel(); <-background })
	l := m.location(t, "fra")
	always := m.client(t, "always")

	g := &store.Group{Name: "gated", ClientQuota: -1}
	if err := m.svc.CreateGroup(ctx, g, nil, store.GroupAccess{SignInHours: 12}); err != nil {
		t.Fatal(err)
	}
	if err := m.svc.Store.SetLocationGroups(ctx, l.ID, []string{m.group.ID, g.ID}); err != nil {
		t.Fatal(err)
	}
	u := &store.User{Username: "bob", Role: "user", PasswordHash: "x"}
	if err := m.svc.Store.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	signIn := func(id string) {
		t.Helper()
		now := time.Now().Unix()
		ss := &store.Session{IDHash: id, UserID: u.ID, CreatedAt: now, LastSeen: now, ExpiresAt: now + 3600}
		if err := m.svc.Store.CreateSession(ctx, ss, store.SessionFor{}); err != nil {
			t.Fatal(err)
		}
	}
	signIn("one")
	c, err := m.svc.CreateClient(ctx, core.ClientInput{Name: "laptop", Enabled: true, Keepalive: -1, GroupID: g.ID, OwnerID: u.ID}, "")
	if err != nil {
		t.Fatal(err)
	}

	w := newWorker(t, t.TempDir(), newBox(t), m.token(t, l))
	start(t, w)
	serves := func(what string, cs ...*store.Client) {
		t.Helper()
		eventually(t, what, func() bool { return slices.Equal(peersOf(t, w.Device), keys(cs...)) })
	}
	serves("only the client that needs no sign-in", always)
	if _, err := m.svc.UnlockClient(ctx, c, u.ID, "one"); err != nil {
		t.Fatal(err)
	}
	serves("both once it is unlocked", always, c)

	// Signing out everywhere locks it.
	if err := m.svc.Store.DeleteUserSessions(ctx, u.ID, ""); err != nil {
		t.Fatal(err)
	}
	m.svc.CheckUnlocks()
	serves("the locked client is dropped", always)

	// And the end of the unlock is part of what a worker is sent.
	signIn("two")
	until, err := m.svc.UnlockClient(ctx, c, u.ID, "two")
	if err != nil {
		t.Fatal(err)
	}
	snap, err := m.svc.LocationSnapshot(ctx, l)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range snap.Peers {
		if p.ID == c.ID && p.ExpiresAt != until {
			t.Errorf("sent until %s, not %s", time.Unix(p.ExpiresAt, 0), time.Unix(until, 0))
		}
	}
	serves("both again", always, c)
}

// A worker without its main server disconnects a client when its unlock
// ends, not at the next regular check.
func TestOfflineWorkerEndsUnlocks(t *testing.T) {
	ctx := context.Background()
	m := newMain(t)
	l := m.location(t, "fra")
	always := m.client(t, "always")
	until := time.Now().Add(3 * time.Second).Unix()
	c, err := m.svc.CreateClient(ctx, core.ClientInput{Name: "laptop", Enabled: true, Keepalive: -1, GroupID: m.group.ID, ExpiresAt: until}, "")
	if err != nil {
		t.Fatal(err)
	}
	w := newWorker(t, t.TempDir(), newBox(t), m.token(t, l))
	w.tick = time.Hour
	start(t, w)
	eventually(t, "both are served", func() bool { return slices.Equal(peersOf(t, w.Device), keys(always, c)) })
	m.svc.Store.Close()
	eventually(t, "the client whose time is up is dropped", func() bool { return slices.Equal(peersOf(t, w.Device), keys(always)) })
	if early := time.Until(time.Unix(until, 0)); early > 0 {
		t.Error("dropped early by", early)
	}
}

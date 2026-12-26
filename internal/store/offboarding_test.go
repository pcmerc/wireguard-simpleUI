package store_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// owned returns a user with three clients: one that works like any other,
// one that goes on without its owner, and one that is disabled.
func owned(t *testing.T, s *Store) (u *User, plain, shared, off *Client) {
	t.Helper()
	ctx := context.Background()
	u = newUser(t, s, &User{Username: "alice", Role: "user", PasswordHash: "pw"})
	plain = &Client{Name: "laptop", PublicKey: "k-laptop", Enabled: true, OwnerID: u.ID}
	shared = &Client{Name: "printer", PublicKey: "k-printer", Enabled: true, OwnerID: u.ID, KeepWithoutOwner: true, KeepUnused: true}
	off = &Client{Name: "old", PublicKey: "k-old", OwnerID: u.ID}
	for _, c := range []*Client{plain, shared, off} {
		if err := s.CreateClient(ctx, c); err != nil {
			t.Fatal(err)
		}
		if err := s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: "l-" + c.Name, ExpiresAt: time.Now().Unix() + 3600}, c, nil); err != nil {
			t.Fatal(err)
		}
	}
	return u, plain, shared, off
}

func links(t *testing.T, s *Store, c *Client) int {
	t.Helper()
	n, err := s.CountActiveOneTimeLinks(context.Background(), c.ID, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestDeleteUserDisablesClients(t *testing.T) {
	s := storetest.Open(t)
	ctx := context.Background()
	u, plain, shared, off := owned(t, s)
	names, err := s.DeleteUser(ctx, u.ID)
	if err != nil || !slices.Equal(names, []string{"laptop"}) {
		t.Fatal(names, err)
	}
	for c, want := range map[*Client]bool{plain: false, shared: true, off: false} {
		got, err := s.GetClient(ctx, c.ID)
		if err != nil || got.Enabled != want || got.OwnerID != "" || got.KeepWithoutOwner != c.KeepWithoutOwner || got.KeepUnused != c.KeepUnused {
			t.Errorf("%s: %+v %v", c.Name, got, err)
		}
		if n := links(t, s, c); n != 0 {
			t.Errorf("%s: %d links", c.Name, n)
		}
	}
}

func TestDisableUserAndClients(t *testing.T) {
	s := storetest.Open(t)
	ctx := context.Background()
	u, plain, shared, _ := owned(t, s)
	form := func(disabled bool) {
		t.Helper()
		cur, err := s.GetUser(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		shown := FormFields(cur, nil)
		want := shown
		want.Disabled = disabled
		if _, err := s.UpdateUserForm(ctx, u.ID, shown, want); err != nil {
			t.Fatal(err)
		}
	}
	form(true)
	a, err := s.ReadAccess(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !a.OwnerOff(plain) || a.OwnerOff(shared) || a.OwnerOff(&Client{}) || a.OwnerOff(&Client{OwnerID: "other"}) {
		t.Error("wrong clients are cut off")
	}
	if off, err := s.DisabledUsers(ctx); err != nil || len(off) != 1 || !off[u.ID] {
		t.Error(off, err)
	}
	if links(t, s, plain) != 0 {
		t.Error("a link to a client that is cut off is kept")
	}
	if c, err := s.GetClient(ctx, plain.ID); err != nil || !c.Enabled || c.IdleFrom != 0 {
		t.Errorf("%+v %v", c, err)
	}
	form(false)
	if c, err := s.GetClient(ctx, plain.ID); err != nil || time.Now().Unix()-c.IdleFrom > 60 {
		t.Errorf("%+v %v", c, err)
	}
	if off, err := s.DisabledUsers(ctx); err != nil || len(off) != 0 {
		t.Error(off, err)
	}
}

// Whatever makes a client usable again starts the time anew.
func TestIdleFrom(t *testing.T) {
	s := storetest.Open(t)
	ctx := context.Background()
	u, plain, _, _ := owned(t, s)
	idle := func(what string, anew bool, change func(c *Client) error) {
		t.Helper()
		c, err := s.GetClient(ctx, plain.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := change(c); err != nil {
			t.Fatal(what, err)
		}
		got, err := s.GetClient(ctx, plain.ID)
		if err != nil {
			t.Fatal(err)
		}
		if (got.IdleFrom != 0) != anew {
			t.Errorf("%s: %d", what, got.IdleFrom)
		}
		storetest.Exec(t, s, "UPDATE clients SET idle_from = 0")
	}
	save := func(change func(c *Client)) func(*Client) error {
		return func(c *Client) error {
			v := ClientVersion(c, nil)
			change(c)
			return s.UpdateClient(ctx, c, v)
		}
	}
	idle("another name", false, save(func(c *Client) { c.Name = "laptop2" }))
	idle("disabled", false, func(c *Client) error { return s.SetClientEnabled(ctx, c, false) })
	idle("enabled", true, func(c *Client) error { return s.SetClientEnabled(ctx, c, true) })
	idle("disabled in the form", false, save(func(c *Client) { c.Enabled = false }))
	idle("enabled in the form", true, save(func(c *Client) { c.Enabled = true }))
	idle("another owner", true, save(func(c *Client) { c.OwnerID = "" }))
	idle("the owner again", true, save(func(c *Client) { c.OwnerID = u.ID }))
}

func TestDisableUnusedClient(t *testing.T) {
	s := storetest.Open(t)
	ctx := context.Background()
	_, plain, shared, off := owned(t, s)
	try := func(what string, c *Client, since int64, want bool) {
		t.Helper()
		done, err := s.DisableUnusedClient(ctx, c, since, &AuditEntry{Action: "client.unused", Target: what})
		if err != nil || done != want {
			t.Errorf("%s: %t %v", what, done, err)
		}
		if _, n, err := s.ListAudit(ctx, AuditFilter{Actions: []string{"client.unused"}}, 1, 0); err != nil || n == 1 != want && what != "deleted" {
			t.Errorf("%s: %d audit entries (%v)", what, n, err)
		}
	}
	try("one that is kept", shared, 100, false)
	try("one that is disabled", off, 100, false)
	stale := *plain
	stale.IdleFrom = 1
	try("enabled again meanwhile", &stale, 100, false)
	stale = *plain
	stale.OwnerID = "other"
	try("given away meanwhile", &stale, 100, false)
	if err := s.SaveHistory(ctx, &HistoryBatch{Mark: 1, Activity: []Activity{{ClientID: plain.ID, LocationID: MainLocation, LastSeen: 200}}}); err != nil {
		t.Fatal(err)
	}
	try("used meanwhile", plain, 199, false)
	if c, err := s.GetClient(ctx, plain.ID); err != nil || !c.Enabled {
		t.Fatalf("%+v %v", c, err)
	}
	try("unused", plain, 200, true)
	if c, err := s.GetClient(ctx, plain.ID); err != nil || c.Enabled {
		t.Errorf("%+v %v", c, err)
	}
	try("deleted", &Client{ID: "none"}, 200, false)
}

func TestWatchedDays(t *testing.T) {
	s := storetest.Open(t)
	ctx := context.Background()
	today := time.Now().Unix() / 86400
	for _, day := range []int64{today, today, today - 1, today - MaxUnusedDays - 5} {
		if err := s.WatchedDay(ctx, []string{MainLocation, "fra"}, day); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PurgeHistory(ctx, 1); err != nil {
		t.Fatal(err)
	}
	days, err := s.WatchedDays(ctx)
	if err != nil || len(days) != 2 || len(days["fra"]) != 2 || !days[MainLocation][today] || !days[MainLocation][today-1] {
		t.Error(days, err)
	}
	if err := s.ClearHistory(ctx); err != nil {
		t.Fatal(err)
	}
	if days, err := s.WatchedDays(ctx); err != nil || len(days) != 0 {
		t.Error(days, err)
	}
}

// Nobody is given a client that is cut off with its owner's account.
func TestLinkOfDisabledOwner(t *testing.T) {
	s := storetest.Open(t)
	ctx := context.Background()
	u, plain, shared, _ := owned(t, s)
	link := func(c *Client, hash string) error {
		return s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: hash, ExpiresAt: time.Now().Unix() + 3600}, c, nil)
	}
	storetest.Exec(t, s, "UPDATE app_users SET disabled = TRUE WHERE id = '"+u.ID+"'")
	if err := link(plain, "a"); !errors.Is(err, ErrOwnerDisabled) {
		t.Error(err)
	}
	if err := link(shared, "b"); err != nil {
		t.Error("one that works without its owner:", err)
	}
	storetest.Exec(t, s, "UPDATE app_users SET disabled = FALSE WHERE id = '"+u.ID+"'")
	if err := link(plain, "a"); err != nil {
		t.Error(err)
	}
}

func TestClientsOff(t *testing.T) {
	s := storetest.Open(t)
	ctx := context.Background()
	if o, err := s.ClientsOff(ctx); err != nil || o != (ClientsOff{}) {
		t.Fatalf("%+v %v", o, err)
	}
	u, _, _, _ := owned(t, s)
	want := func(when string, n int) {
		t.Helper()
		all, err := s.ListClients(ctx, ClientScope{All: true})
		if err != nil {
			t.Fatal(err)
		}
		var counted ClientsOff
		for _, c := range all {
			counted.Add(c)
		}
		if o, err := s.ClientsOff(ctx); err != nil || o != counted || o.Count != n || o.Last == 0 {
			t.Errorf("%s: %+v, counted %+v (%v)", when, o, counted, err)
		}
	}
	want("one was", 1)
	if _, err := s.DeleteUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	want("account deleted", 2)
}

// A client that is saved while the account of its owner is deleted is either
// disabled with it or refused, but does not go on.
func TestClientOfDeletedOwner(t *testing.T) {
	s := storetest.Open(t)
	ctx := context.Background()
	u, plain, _, _ := owned(t, s)
	free := &Client{Name: "free", PublicKey: "k-free", Enabled: true}
	if err := s.CreateClient(ctx, free); err != nil {
		t.Fatal(err)
	}
	version := ClientVersion(free, nil)
	done := make(chan error)
	go func() {
		var err error
		for i := 0; err == nil && i < 2000; i++ {
			err = s.CreateClient(ctx, &Client{Name: "new", PublicKey: fmt.Sprintf("k-%d", i), Enabled: true, OwnerID: u.ID})
		}
		done <- err
	}()
	if _, err := s.DeleteUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrNoOwner) {
		t.Errorf("a new client of a deleted account: %v", err)
	}
	free.OwnerID = u.ID
	if err := s.UpdateClient(ctx, free, version); !errors.Is(err, ErrNoOwner) {
		t.Errorf("a client given to a deleted account: %v", err)
	}
	all, err := s.ListClients(ctx, ClientScope{All: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range all {
		if c.OwnerID != "" || c.Enabled && !c.KeepWithoutOwner && c.ID != free.ID {
			t.Errorf("%s goes on: owner %q", c.Name, c.OwnerID)
		}
	}
	if c, err := s.GetClient(ctx, plain.ID); err != nil || c.Enabled {
		t.Errorf("%+v %v", c, err)
	}
}

// What earlier versions left of such clients.
func TestReleaseOrphans(t *testing.T) {
	s := storetest.Open(t)
	ctx := context.Background()
	u, plain, shared, off := owned(t, s)
	other := newUser(t, s, &User{Username: "bob", Role: "user", PasswordHash: "pw"})
	own := &Client{Name: "phone", PublicKey: "k-phone", Enabled: true, OwnerID: u.ID, CreatedBy: u.ID, Email: "own@example.test"}
	theirs := &Client{Name: "bobs", PublicKey: "k-bobs", Enabled: true, OwnerID: other.ID, Email: "bob@example.test"}
	free := &Client{Name: "free", PublicKey: "k-free", Enabled: true}
	for _, c := range []*Client{own, theirs, free} {
		if err := s.CreateClient(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	storetest.Exec(t, s, "UPDATE clients SET email = 'given@example.test' WHERE name = 'laptop'")
	if names, err := s.ReleaseOrphans(ctx); err != nil || len(names) != 0 {
		t.Fatalf("nothing to do: %q %v", names, err)
	}
	storetest.Exec(t, s, "DELETE FROM app_users WHERE id = '"+u.ID+"'")
	if names, err := s.ReleaseOrphans(ctx); err != nil || !slices.Equal(names, []string{"laptop", "phone"}) {
		t.Errorf("disabled: %q %v", names, err)
	}
	for _, x := range []struct {
		c     *Client
		on    bool
		owner string
		email string
		links int
	}{{plain, false, "", "given@example.test", 0}, {shared, true, "", "", 0}, {off, false, "", "", 0}, {own, false, "", "", 0}, {theirs, true, other.ID, "bob@example.test", 0}, {free, true, "", "", 0}} {
		got, err := s.GetClient(ctx, x.c.ID)
		if err != nil || got.Enabled != x.on || got.OwnerID != x.owner || got.Email != x.email || links(t, s, x.c) != x.links {
			t.Errorf("%s: %+v %v", x.c.Name, got, err)
		}
	}
}

// One that is being disabled for not being used when the server stops is
// finished, together with its audit entry.
func TestUnusedClientAtStop(t *testing.T) {
	s := storetest.Open(t)
	_, plain, _, _ := owned(t, s)
	free := storetest.Uncommitted(t, s, "UPDATE clients SET notes = 'x' WHERE id = '"+plain.ID+"'")
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		time.Sleep(200 * time.Millisecond)
		cancel()
		time.Sleep(200 * time.Millisecond)
		free()
	}()
	done, err := s.DisableUnusedClient(ctx, plain, 100, &AuditEntry{Action: "client.unused", Target: plain.Name})
	c, gerr := s.GetClient(t.Context(), plain.ID)
	_, n, aerr := s.ListAudit(t.Context(), AuditFilter{Actions: []string{"client.unused"}}, 1, 0)
	if err != nil || !done || gerr != nil || c.Enabled || aerr != nil || n != 1 {
		t.Errorf("done %t, %d entries: %v %v %v; %+v", done, n, err, gerr, aerr, c)
	}
}

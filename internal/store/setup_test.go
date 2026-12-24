package store_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// A setup link registers the key of the device once, in the place of the
// stored one, and ends whatever was granted to the old key.
func TestSetupClient(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	at := time.Now().Unix()
	u := &User{Username: "bob", Role: "user"}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	c := &Client{Name: "laptop", PublicKey: "old", PrivateKey: "sealed", PresharedKey: "psk", Enabled: true, OwnerID: u.ID}
	other := &Client{Name: "other", PublicKey: "taken", Enabled: true}
	for _, c := range []*Client{c, other} {
		if err := s.CreateClient(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	link := func(hash, kind string, of *Client, expires int64) {
		t.Helper()
		if err := s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: hash, Kind: kind, ExpiresAt: expires}, of, nil); err != nil {
			t.Fatal(err)
		}
	}
	link("config", LinkConfig, c, at+60)
	link("setup", LinkSetup, c, at+60)
	link("second", LinkSetup, c, at+60)
	link("late", LinkSetup, c, at-1)
	link("theirs", LinkSetup, other, at+60)
	entry := func() *AuditEntry { return &AuditEntry{Action: "otl.setup", Target: "laptop"} }
	setup := func(hash, key string, want bool) {
		t.Helper()
		if ok, err := s.SetupClient(ctx, hash, at, c, key, entry()); err != nil || ok != want {
			t.Errorf("%s: %v %v", hash, ok, err)
		}
	}
	stored := func(want string, managed bool) {
		t.Helper()
		if got, err := s.GetClient(ctx, c.ID); err != nil || got.PublicKey != want || got.Managed() != managed || got.PresharedKey != "psk" {
			t.Fatalf("%+v %v", got, err)
		}
	}

	setup("config", "new", false) // hands out the configuration
	setup("late", "new", false)
	setup("theirs", "new", false) // to another client
	setup("none", "new", false)
	if ok, err := s.ConsumeOneTimeLink(ctx, "setup", at, nil); ok || err != nil {
		t.Errorf("used up as a link to the configuration: %v %v", ok, err)
	}
	// One with a key that is in use costs nothing.
	if ok, err := s.SetupClient(ctx, "setup", at, c, "taken", entry()); ok || !errors.Is(err, ErrConflict) {
		t.Errorf("a key in use: %v %v", ok, err)
	}
	if err := s.SetClientEnabled(ctx, c, false); err != nil {
		t.Fatal(err)
	}
	setup("setup", "new", false)
	if err := s.SetClientEnabled(ctx, c, true); err != nil {
		t.Fatal(err)
	}
	storetest.Exec(t, s, fmt.Sprintf("UPDATE clients SET expires_at = %d WHERE id = '%s'", at, c.ID))
	setup("setup", "new", false)
	storetest.Exec(t, s, fmt.Sprintf("UPDATE clients SET expires_at = 0 WHERE id = '%s'", c.ID))
	stored("old", true)
	storetest.Exec(t, s, fmt.Sprintf("INSERT INTO client_unlocks (client_id, user_id, unlocked_at, unlocked_until) VALUES ('%s', '%s', %d, %d)", c.ID, u.ID, at, at+3600))

	setup("setup", "new", true)
	stored("new", false)
	setup("setup", "newer", false)  // once
	setup("second", "newer", false) // revoked with the change
	if ok, err := s.ConsumeOneTimeLink(ctx, "config", at, nil); ok || err != nil {
		t.Errorf("the link to the old configuration still works: %v %v", ok, err)
	}
	if l, err := s.GetOneTimeLink(ctx, "theirs", at); err != nil || l.Kind != LinkSetup {
		t.Errorf("another client's link: %+v %v", l, err)
	}
	if u, err := s.Unlocks(ctx); err != nil || len(u) != 0 {
		t.Errorf("the new key is unlocked: %v %v", u, err)
	}
	stored("new", false)
	if e, _, err := s.ListAudit(ctx, AuditFilter{}, 10, 0); err != nil || len(e) != 1 || e[0].Action != "otl.setup" {
		t.Errorf("%v %v", e, err)
	}

	if err := s.DeleteClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	setup("setup", "new", false)
}

// Whoever is first gets the client, also when all open the link at once.
func TestSetupClientOnce(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	c := &Client{Name: "laptop", PublicKey: "old", KeyPending: true, Enabled: true}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"a", "b"} {
		if err := s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: h, Kind: LinkSetup, ExpiresAt: time.Now().Unix() + 60}, c, nil); err != nil {
			t.Fatal(err)
		}
	}
	keys := []string{"k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7"}
	won := make([]bool, len(keys))
	var wg sync.WaitGroup
	for i, k := range keys {
		wg.Go(func() {
			ok, err := s.SetupClient(ctx, []string{"a", "b"}[i%2], time.Now().Unix(), c, k, &AuditEntry{Action: "otl.setup"})
			if err != nil {
				t.Error(err)
			}
			won[i] = ok
		})
	}
	wg.Wait()
	first := ""
	for i, ok := range won {
		if ok && first != "" {
			t.Error("two of them did")
		}
		if ok {
			first = keys[i]
		}
	}
	if got, err := s.GetClient(ctx, c.ID); err != nil || first == "" || got.PublicKey != first || got.KeyPending {
		t.Errorf("%q %+v %v", first, got, err)
	}
	if _, n, err := s.ListAudit(ctx, AuditFilter{}, 10, 0); err != nil || n != 1 {
		t.Errorf("%d entries (%v)", n, err)
	}
}

// A link to a client ends when the client gets another owner or group:
// whoever has it got it from its people before.
func TestLinksEndWithMove(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	bob, carol := &User{Username: "bob", Role: "user"}, &User{Username: "carol", Role: "user"}
	for _, u := range []*User{bob, carol} {
		if err := s.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	it, sales := &Group{Name: "it", ClientQuota: -1}, &Group{Name: "sales", ClientQuota: -1}
	for _, g := range []*Group{it, sales} {
		if err := s.CreateGroup(ctx, g); err != nil {
			t.Fatal(err)
		}
	}
	c := &Client{Name: "laptop", PublicKey: "k", Enabled: true, OwnerID: bob.ID, GroupID: it.ID}
	other := &Client{Name: "other", PublicKey: "o", Enabled: true}
	for _, c := range []*Client{c, other} {
		if err := s.CreateClient(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	link := func(hash string, of *Client) {
		t.Helper()
		if err := s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: hash, Kind: LinkSetup, ExpiresAt: time.Now().Unix() + 60}, of, nil); err != nil {
			t.Fatal(err)
		}
	}
	works := func(hash string) bool {
		t.Helper()
		_, err := s.GetOneTimeLink(ctx, hash, time.Now().Unix())
		if err != nil && !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
		return err == nil
	}
	link("other", other)
	for i, step := range []struct {
		name string
		do   func() error
		want bool
	}{
		{"renamed", func() error {
			c.Name = "renamed"
			return s.UpdateClient(ctx, c, ClientVersion(reloadClient(t, s, c), nil))
		}, true},
		{"another owner", func() error {
			c.OwnerID = carol.ID
			return s.UpdateClient(ctx, c, ClientVersion(reloadClient(t, s, c), nil))
		}, false},
		{"another group", func() error {
			c.GroupID = sales.ID
			return s.UpdateClient(ctx, c, ClientVersion(reloadClient(t, s, c), nil))
		}, false},
		{"the group is gone", func() error { _, err := s.DeleteGroup(ctx, sales.ID); return err }, false},
		{"the owner is gone", func() error { _, err := s.DeleteUser(ctx, carol.ID); return err }, false},
	} {
		c = reloadClient(t, s, c)
		hash := fmt.Sprint("l", i)
		link(hash, c)
		if err := step.do(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if works(hash) != step.want {
			t.Errorf("%s: works=%v", step.name, !step.want)
		}
	}
	if !works("other") {
		t.Error("the link to another client ended too")
	}
}

func reloadClient(t *testing.T, s *Store, c *Client) *Client {
	t.Helper()
	got, err := s.GetClient(context.Background(), c.ID)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// A setup that cannot be recorded changes nothing.
func TestSetupClientUnrecorded(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	c := &Client{Name: "laptop", PublicKey: "old", KeyPending: true, Enabled: true}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: "a", Kind: LinkSetup, ExpiresAt: time.Now().Unix() + 60}, c, nil); err != nil {
		t.Fatal(err)
	}
	storetest.Exec(t, s, "ALTER TABLE audit_log RENAME TO audit_log_off")
	if ok, err := s.SetupClient(ctx, "a", time.Now().Unix(), c, "new", &AuditEntry{Action: "otl.setup"}); ok || err == nil {
		t.Errorf("%v %v", ok, err)
	}
	storetest.Exec(t, s, "ALTER TABLE audit_log_off RENAME TO audit_log")
	if got, err := s.GetClient(ctx, c.ID); err != nil || got.PublicKey != "old" || !got.KeyPending {
		t.Errorf("%+v %v", got, err)
	}
	if _, err := s.GetOneTimeLink(ctx, "a", time.Now().Unix()); err != nil {
		t.Error("the link was used up", err)
	}
	// The administrator's own key ends the wait too.
	if err := s.SetClientKeys(ctx, c, "new", ""); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetClient(ctx, c.ID); err != nil || got.KeyPending {
		t.Errorf("%+v %v", got, err)
	}
}

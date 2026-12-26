package store_test

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

func open(t *testing.T) *Store { return storetest.Open(t) }

func TestUsersAndUniqueness(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := &User{Username: "alice", Role: "user", ClientQuota: -1}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser(ctx, &User{Username: "alice", Role: "user"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate username: %v", err)
	}
	if _, err := s.GetUser(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing user: %v", err)
	}
	got, err := s.GetUserByUsername(ctx, "alice")
	if err != nil || got.ID != u.ID {
		t.Fatal("lookup by username")
	}
}

func TestClientScope(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	for _, g := range []string{"g1", "g2"} {
		if err := s.CreateGroup(ctx, &Group{ID: g, Name: g}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.CreateUser(ctx, &User{ID: "u1", Username: "u1", Role: "user"}); err != nil {
		t.Fatal(err)
	}
	mk := func(name, group, owner string) {
		if err := s.CreateClient(ctx, &Client{Name: name, PublicKey: name, GroupID: group, OwnerID: owner, Addresses: []string{"10.0.0." + name}}); err != nil {
			t.Fatal(err)
		}
	}
	mk("1", "g1", "")
	mk("2", "g2", "")
	mk("3", "", "u1")
	mk("4", "g2", "u1")
	count := func(sc ClientScope) int {
		cs, err := s.ListClients(ctx, sc)
		if err != nil {
			t.Fatal(err)
		}
		return len(cs)
	}
	if n := count(ClientScope{All: true}); n != 4 {
		t.Errorf("all: %d", n)
	}
	if n := count(ClientScope{GroupIDs: []string{"g1"}}); n != 1 {
		t.Errorf("g1: %d", n)
	}
	if n := count(ClientScope{GroupIDs: []string{"g1"}, OwnerID: "u1"}); n != 3 {
		t.Errorf("g1 or u1: %d", n)
	}
	if n := count(ClientScope{OwnerID: "u1"}); n != 2 {
		t.Errorf("u1: %d", n)
	}
	if n := count(ClientScope{}); n != 0 {
		t.Errorf("empty scope must match nothing: %d", n)
	}
}

func TestOneTimeLinkSingleUse(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	c := &Client{Name: "c", PublicKey: "pk"}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	if err := s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: "h", ExpiresAt: now + 60}, c, nil); err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, err := s.ConsumeOneTimeLink(ctx, "h", now, nil); err == nil && ok {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("link consumed %d times", wins.Load())
	}
	if err := s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: "old", ExpiresAt: now - 1}, c, nil); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.ConsumeOneTimeLink(ctx, "old", now, nil); ok {
		t.Fatal("expired link consumed")
	}
}

func TestTOTPReplay(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := &User{Username: "bob", Role: "user"}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.AdvanceTOTPStep(ctx, u.ID, 100); !ok {
		t.Fatal("first use rejected")
	}
	if ok, _ := s.AdvanceTOTPStep(ctx, u.ID, 100); ok {
		t.Fatal("replay accepted")
	}
	if ok, _ := s.AdvanceTOTPStep(ctx, u.ID, 99); ok {
		t.Fatal("older step accepted")
	}
}

func TestDisableExpired(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	now := time.Now().Unix()
	for i, exp := range []int64{0, now - 10, now + 1000} {
		if err := s.CreateClient(ctx, &Client{Name: "c", PublicKey: string(rune('a' + i)), Enabled: true, ExpiresAt: exp}); err != nil {
			t.Fatal(err)
		}
	}
	var got []*Client
	err := s.DisableExpiredClients(ctx, now, expiredEntry, func(c *Client, _ *AuditEntry) { got = append(got, c) })
	if err != nil || len(got) != 1 {
		t.Fatalf("expired: %d %v", len(got), err)
	}
}

func expiredEntry(c *Client) *AuditEntry { return &AuditEntry{Action: "client.expired", Target: c.ID} }

// checkExpired checks that done are the clients that are disabled, and those
// that the audit log says so of.
func checkExpired(t *testing.T, s *Store, done []string) {
	t.Helper()
	all, err := s.ListClients(t.Context(), ClientScope{All: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range all {
		if c.Enabled == slices.Contains(done, c.ID) {
			t.Errorf("%s: enabled %v", c.ID, c.Enabled)
		}
		_, n, err := s.ListAudit(t.Context(), AuditFilter{Actions: []string{"client.expired"}, Query: c.ID}, 1, 0)
		if err != nil || n == 0 != c.Enabled {
			t.Errorf("%s: enabled %v, %d audit entries (%v)", c.ID, c.Enabled, n, err)
		}
	}
}

// One that is being disabled when the server stops is finished, and told.
func TestExpireWhileStopping(t *testing.T) {
	s := open(t)
	now := time.Now().Unix()
	for _, id := range []string{"first", "second"} {
		if err := s.CreateClient(t.Context(), &Client{ID: id, Name: id, PublicKey: id, Enabled: true, ExpiresAt: now - 10}); err != nil {
			t.Fatal(err)
		}
	}
	free := storetest.Uncommitted(t, s, "UPDATE clients SET notes = 'x' WHERE id = 'first'")
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		time.Sleep(200 * time.Millisecond)
		cancel()
		time.Sleep(200 * time.Millisecond)
		free()
	}()
	var done []string
	err := s.DisableExpiredClients(ctx, now, expiredEntry, func(c *Client, _ *AuditEntry) { done = append(done, c.ID) })
	if err == nil || strings.Join(done, " ") != "first" {
		t.Errorf("%v, told %v", err, done)
	}
	checkExpired(t, s, done)
}

// Without its audit entry, nothing is disabled.
func TestExpireWithoutAudit(t *testing.T) {
	s := open(t)
	now := time.Now().Unix()
	if err := s.CreateClient(t.Context(), &Client{ID: "one", Name: "one", PublicKey: "one", Enabled: true, ExpiresAt: now - 10}); err != nil {
		t.Fatal(err)
	}
	storetest.Exec(t, s, "ALTER TABLE audit_log RENAME TO away")
	err := s.DisableExpiredClients(t.Context(), now, expiredEntry, func(c *Client, _ *AuditEntry) { t.Errorf("told %s", c.ID) })
	storetest.Exec(t, s, "ALTER TABLE away RENAME TO audit_log")
	if err == nil {
		t.Error("no error")
	}
	checkExpired(t, s, nil)
	if err := s.DisableExpiredClients(t.Context(), now, expiredEntry, func(*Client, *AuditEntry) {}); err != nil {
		t.Error(err)
	}
	checkExpired(t, s, []string{"one"})
}

// Those that expired do not wait for one that somebody else changes, and when
// there is no more time, what was done is known.
func TestExpireWhatCan(t *testing.T) {
	d := os.Getenv("WGSUI_TEST_DB_DRIVER")
	s := open(t)
	now := time.Now().Unix()
	for _, id := range []string{"id-a", "id-b", "id-c", "id-d"} {
		if err := s.CreateClient(t.Context(), &Client{ID: id, Name: id, PublicKey: id, Enabled: true, ExpiresAt: now - 10}); err != nil {
			t.Fatal(err)
		}
	}
	free := func() {}
	if d == "" || d == "sqlite" {
		storetest.Exec(t, s, "CREATE TRIGGER held BEFORE UPDATE ON clients WHEN NEW.id = 'id-b' BEGIN SELECT RAISE(ABORT, 'held'); END")
	} else {
		free = storetest.Uncommitted(t, s, "UPDATE clients SET notes = 'x' WHERE id = 'id-b'")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var done []string
	err := s.DisableExpiredClients(ctx, now, expiredEntry, func(c *Client, _ *AuditEntry) {
		if done = append(done, c.ID); c.ID == "id-c" {
			cancel()
		}
	})
	free()
	if err == nil || strings.Join(done, " ") != "id-a id-c" {
		t.Errorf("disabled %q (%v)", done, err)
	}
	checkExpired(t, s, done)
}

// A client that is given more time while the expired ones are disabled stays
// enabled.
func TestExtendedWhileExpiring(t *testing.T) {
	if d := os.Getenv("WGSUI_TEST_DB_DRIVER"); d != "" && d != "sqlite" {
		t.Skip("uses a trigger of SQLite")
	}
	ctx := t.Context()
	s := open(t)
	now := time.Now().Unix()
	for _, key := range []string{"a", "b"} {
		if err := s.CreateClient(ctx, &Client{Name: key, PublicKey: key, Enabled: true, ExpiresAt: now - 10}); err != nil {
			t.Fatal(err)
		}
	}
	// As if somebody saved the other client in this moment.
	storetest.Exec(t, s, "CREATE TRIGGER more AFTER UPDATE OF enabled ON clients BEGIN UPDATE clients SET expires_at = expires_at + 1000 WHERE id <> NEW.id; END")
	var got []*Client
	err := s.DisableExpiredClients(ctx, now, expiredEntry, func(c *Client, _ *AuditEntry) { got = append(got, c) })
	if err != nil || len(got) != 1 {
		t.Fatalf("%d disabled, %v", len(got), err)
	}
	all, err := s.ListClients(ctx, ClientScope{All: true})
	if err != nil || len(all) != 2 {
		t.Fatal(len(all), err)
	}
	for _, c := range all {
		if c.Enabled == (c.ID == got[0].ID) {
			t.Errorf("%s: enabled %v", c.Name, c.Enabled)
		}
	}
}

// A code that was used while the clock was ahead does not refuse every later
// one until that time.
func TestTOTPStepOfClockAhead(t *testing.T) {
	s := open(t)
	ctx := t.Context()
	u := &User{Username: "jo", Role: "user"}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		step int64
		ok   bool
	}{{100_000, true}, {99_999, false}, {99_998, false}, {99_990, false}, {90_000, true}, {90_000, false}, {89_999, false}, {90_001, true}} {
		if ok, err := s.AdvanceTOTPStep(ctx, u.ID, c.step); err != nil || ok != c.ok {
			t.Errorf("step %d: %v, %v", c.step, ok, err)
		}
	}
}

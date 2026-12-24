package store_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// A link is created and used up only together with its audit entry.
func TestOneTimeLinkWithAuditEntry(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	c := &Client{Name: "c", PublicKey: "pk"}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	// An entry whose ID is taken cannot be written.
	if err := s.AddAudit(ctx, &AuditEntry{ID: "taken", Action: "x"}); err != nil {
		t.Fatal(err)
	}
	taken := func() *AuditEntry { return &AuditEntry{ID: "taken", Action: "client.link_created"} }

	if err := s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: "a", ExpiresAt: now + 60}, c, taken()); err == nil {
		t.Fatal("link created without its entry")
	}
	if _, err := s.GetOneTimeLink(ctx, "a", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("link left behind: %v", err)
	}
	if err := s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: "b", ExpiresAt: now + 60}, c, &AuditEntry{Action: "client.link_created"}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.ConsumeOneTimeLink(ctx, "b", now, taken()); ok || err == nil {
		t.Fatalf("link used without its entry: %t %v", ok, err)
	}
	if ok, err := s.ConsumeOneTimeLink(ctx, "b", now, &AuditEntry{Action: "otl.used"}); !ok || err != nil {
		t.Fatalf("link not usable after a failed use: %t %v", ok, err)
	}
	// A used link writes no entry.
	if ok, err := s.ConsumeOneTimeLink(ctx, "b", now, taken()); ok || err != nil {
		t.Fatalf("used link: %t %v", ok, err)
	}
	all, _, err := s.ListAudit(ctx, AuditFilter{}, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, e := range all {
		counts[e.Action]++
	}
	if counts["client.link_created"] != 1 || counts["otl.used"] != 1 {
		t.Fatalf("entries %v", counts)
	}
}

// An address too long for the column is cut, not refused.
func TestAuditLongIP(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	if err := s.AddAudit(ctx, &AuditEntry{Action: "login.failed", IP: "fe80::1%" + strings.Repeat("z", 200)}); err != nil {
		t.Fatal(err)
	}
	all, _, err := s.ListAudit(ctx, AuditFilter{}, 10, 0)
	if err != nil || len(all) != 1 || len(all[0].IP) != 64 {
		t.Fatalf("entries %v %v", all, err)
	}
}

// A change of a client's keys or preshared key revokes its one-time links
// with the change, since they would hand out the new key; enabling it
// does not.
func TestKeyChangesRevokeLinks(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	c := &Client{Name: "c", PublicKey: "pk"}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	for i, change := range []func() error{
		func() error { return s.SetClientKeys(ctx, c, "pk2", "") },
		func() error { return s.SetClientPresharedKey(ctx, c, "psk") },
	} {
		h := "k" + string(rune('a'+i))
		if err := s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: h, ExpiresAt: now + 60}, c, nil); err != nil {
			t.Fatal(err)
		}
		if err := change(); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetOneTimeLink(ctx, h, now); !errors.Is(err, ErrNotFound) {
			t.Errorf("change %d left the link: %v", i, err)
		}
	}
	if err := s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: "e", ExpiresAt: now + 60}, c, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SetClientEnabled(ctx, c, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetOneTimeLink(ctx, "e", now); err != nil {
		t.Errorf("enabling the client revoked its link: %v", err)
	}
}

// Revocations and link creations for the same client run side by side
// without errors, also on MySQL, and a revocation removes every link that
// was created before it. At each step, half the workers revoke and half
// create links for the same client.
func TestRevokeWhileCreatingLinks(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	var clients []*Client
	for i := range 4 {
		c := &Client{Name: "c" + string(rune('a'+i)), PublicKey: "pk" + string(rune('a'+i))}
		if err := s.CreateClient(ctx, c); err != nil {
			t.Fatal(err)
		}
		clients = append(clients, c)
	}
	now := time.Now().Unix()
	var wg sync.WaitGroup
	errs := make(chan error, 1000)
	for w := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 25 {
				c := clients[i%len(clients)]
				var err error
				if w%2 == 0 {
					err = s.RevokeOneTimeLinks(ctx, c.ID)
				} else {
					err = s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: fmt.Sprintf("r%d-%d", w, i), ExpiresAt: now + 60}, c, &AuditEntry{Action: "client.link_created"})
				}
				if err != nil {
					errs <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	for _, c := range clients {
		if err := s.RevokeOneTimeLinks(ctx, c.ID); err != nil {
			t.Fatal(err)
		}
		if n, err := s.CountActiveOneTimeLinks(ctx, c.ID, now); err != nil || n != 0 {
			t.Errorf("%s: %d links left after a revocation (%v)", c.Name, n, err)
		}
	}
}

// DeleteOneTimeLink removes one link and leaves the client's others.
func TestDeleteOneTimeLink(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	c := &Client{Name: "c", PublicKey: "pk"}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	for _, h := range []string{"x", "y"} {
		if err := s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: h, ExpiresAt: now + 60}, c, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteOneTimeLink(ctx, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetOneTimeLink(ctx, "x", now); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted link: %v", err)
	}
	if _, err := s.GetOneTimeLink(ctx, "y", now); err != nil {
		t.Errorf("the other link: %v", err)
	}
}

// The purge deletes the links that expired or were used before its time,
// over several batches, and keeps the others.
func TestPurgeOneTimeLinks(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	c := &Client{Name: "c", PublicKey: "pk"}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	before := now - 3600
	add := func(h string, expires int64) {
		t.Helper()
		if err := s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: h, ExpiresAt: expires}, c, nil); err != nil {
			t.Fatal(err)
		}
	}
	use := func(h string, at int64) {
		t.Helper()
		if ok, err := s.ConsumeOneTimeLink(ctx, h, at, nil); err != nil || !ok {
			t.Fatalf("use %s: %t %v", h, ok, err)
		}
	}
	for i := range 1100 {
		add(fmt.Sprintf("old%04d", i), before-10) // expired before the purge time
	}
	for i := range 30 {
		h := fmt.Sprintf("usedold%02d", i)
		add(h, now+3600)
		use(h, now)
		storetest.Exec(t, s, fmt.Sprintf("UPDATE one_time_links SET used_at = %d WHERE token_hash = '%s'", before-10, h))
	}
	for i := range 10 {
		h := fmt.Sprintf("usednew%02d", i)
		add(h, now+3600)
		use(h, now)
	}
	for i := range 5 {
		add(fmt.Sprintf("expirednew%d", i), now-10) // expired after the purge time
	}
	// Made while the clock was 30 days ahead: refused now, but not then.
	add("ahead", now+31*86400)
	storetest.Exec(t, s, fmt.Sprintf("UPDATE one_time_links SET created_at = %d WHERE token_hash = 'ahead'", now+30*86400))
	if _, err := s.GetOneTimeLink(ctx, "ahead", now); !errors.Is(err, ErrNotFound) {
		t.Errorf("a link made while the clock was ahead: %v", err)
	}
	if ok, err := s.ConsumeOneTimeLink(ctx, "ahead", now, nil); ok || err != nil {
		t.Errorf("a link made while the clock was ahead is used: %v", err)
	}
	var active []string
	for i := range MaxActiveLinks {
		h := fmt.Sprintf("active%02d", i)
		active = append(active, h)
		add(h, now+3600)
	}
	if err := s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: "more", ExpiresAt: now + 3600}, c, nil); !errors.Is(err, ErrTooManyLinks) {
		t.Fatalf("one more than MaxActiveLinks: %v", err)
	}
	if err := s.PurgeOneTimeLinks(ctx, before); err != nil {
		t.Fatal(err)
	}
	if n, err := s.CountRows(ctx, "one_time_links"); err != nil || n != 35 {
		t.Errorf("%d links left (%v), want 35", n, err)
	}
	for _, h := range active {
		if _, err := s.GetOneTimeLink(ctx, h, now); err != nil {
			t.Errorf("active link %s: %v", h, err)
		}
	}
	if err := s.PurgeOneTimeLinks(ctx, before); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.CountRows(ctx, "one_time_links"); n != 35 {
		t.Errorf("a second purge left %d links", n)
	}
}

// Text that is not UTF-8 or holds a NUL is written cleaned, not refused:
// PostgreSQL and MySQL refuse it as it is.
func TestAuditCleansText(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	e := &AuditEntry{Actor: "a\x00b", Action: "login.failed", Target: strings.Repeat("x", 249) + "é", Details: "bad\xff\xfe", IP: "192.0.2.1\x00"}
	if err := s.AddAudit(ctx, e); err != nil {
		t.Fatalf("entry refused: %v", err)
	}
	u := newUser(t, s, &User{Username: "u", Role: "user"})
	if err := s.CreateSession(ctx, &Session{IDHash: "h", UserID: u.ID, CreatedAt: 1, LastSeen: 1, ExpiresAt: 2, IP: "192.0.2.1", UserAgent: "agent\xc3"}, SessionFor{}); err != nil {
		t.Fatalf("session refused: %v", err)
	}
	all, _, err := s.ListAudit(ctx, AuditFilter{}, 10, 0)
	if err != nil || len(all) != 1 {
		t.Fatalf("%d entries (%v)", len(all), err)
	}
	got := all[0]
	for _, v := range []string{got.Actor, got.Target, got.Details, got.IP} {
		if !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
			t.Errorf("stored %q", v)
		}
	}
	if got.Actor != "a\uFFFDb" || got.Details != "bad\uFFFD" || got.Target != strings.Repeat("x", 244)+" [cut]" {
		t.Errorf("stored %q / %q / %q", got.Actor, got.Details, got.Target)
	}
}

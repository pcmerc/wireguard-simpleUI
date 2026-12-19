package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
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
	all, _, err := s.ListAudit(ctx, "", 100, 0)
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
	all, _, err := s.ListAudit(ctx, "", 10, 0)
	if err != nil || len(all) != 1 || len(all[0].IP) != 64 {
		t.Fatalf("entries %v %v", all, err)
	}
}

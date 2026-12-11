package store_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
)

func TestAccountTokens(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := &User{Username: "alice", Role: "user"}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	if at, err := s.LatestAccountToken(ctx, u.ID); err != nil || at != 0 {
		t.Fatalf("latest without tokens: %d %v", at, err)
	}
	if err := s.CreateAccountToken(ctx, &AccountToken{TokenHash: "first", UserID: u.ID, Purpose: TokenInvite, ExpiresAt: now + 60}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateAccountToken(ctx, &AccountToken{TokenHash: "second", UserID: u.ID, Purpose: TokenReset, ExpiresAt: now + 60}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetAccountToken(ctx, "first", now); err == nil {
		t.Fatal("older token still valid after a new one was issued")
	}
	tok, err := s.GetAccountToken(ctx, "second", now)
	if err != nil || tok.UserID != u.ID || tok.Purpose != TokenReset {
		t.Fatalf("get: %+v %v", tok, err)
	}
	if at, _ := s.LatestAccountToken(ctx, u.ID); at == 0 {
		t.Fatal("latest token time not recorded")
	}
	if _, err := s.GetAccountToken(ctx, "second", now+61); err == nil {
		t.Fatal("expired token returned")
	}
	if ok, _ := s.ConsumeAccountToken(ctx, "second", now+61); ok {
		t.Fatal("expired token consumed")
	}

	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, err := s.ConsumeAccountToken(ctx, "second", now); err == nil && ok {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("token consumed %d times", wins.Load())
	}
	if _, err := s.GetAccountToken(ctx, "second", now); err == nil {
		t.Fatal("used token returned")
	}

	if err := s.CreateAccountToken(ctx, &AccountToken{TokenHash: "third", UserID: u.ID, Purpose: TokenReset, ExpiresAt: now + 60}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetAccountToken(ctx, "third", now); err == nil {
		t.Fatal("token survived deleting its user")
	}
}

func TestPurgeAccountTokens(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	a, b := &User{Username: "a", Role: "user"}, &User{Username: "b", Role: "user"}
	for _, u := range []*User{a, b} {
		if err := s.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().Unix()
	_ = s.CreateAccountToken(ctx, &AccountToken{TokenHash: "old", UserID: a.ID, Purpose: TokenReset, ExpiresAt: now - 10})
	_ = s.CreateAccountToken(ctx, &AccountToken{TokenHash: "live", UserID: b.ID, Purpose: TokenReset, ExpiresAt: now + 60})
	if err := s.PurgeAccountTokens(ctx, now); err != nil {
		t.Fatal(err)
	}
	if at, _ := s.LatestAccountToken(ctx, a.ID); at != 0 {
		t.Fatal("expired token not purged")
	}
	if _, err := s.GetAccountToken(ctx, "live", now); err != nil {
		t.Fatal("live token purged")
	}
}

func TestMarkNotifiedOnce(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	var firsts atomic.Int32
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, err := s.MarkNotified(ctx, "expiry", "c1:123"); err == nil && ok {
				firsts.Add(1)
			}
		}()
	}
	wg.Wait()
	if firsts.Load() != 1 {
		t.Fatalf("marked %d times", firsts.Load())
	}
	if ok, err := s.MarkNotified(ctx, "expiry", "c1:456"); err != nil || !ok {
		t.Fatalf("different ref: %v %v", ok, err)
	}
	if err := s.PurgeNotifications(ctx, time.Now().Unix()+1); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.MarkNotified(ctx, "expiry", "c1:123"); !ok {
		t.Fatal("purged notification still recorded")
	}
}

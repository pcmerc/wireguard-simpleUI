package store_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
)

func TestAccountTokens(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := &User{Username: "alice", Role: "user", PasswordHash: "hash"}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	if at, err := s.LatestAccountToken(ctx, u.ID); err != nil || at != 0 {
		t.Fatalf("latest without tokens: %d %v", at, err)
	}
	if err := s.CreateAccountToken(ctx, &AccountToken{TokenHash: "first", UserID: u.ID, Purpose: TokenReset, ExpiresAt: now + 60}, LinkFor{}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateAccountToken(ctx, &AccountToken{TokenHash: "second", UserID: u.ID, Purpose: TokenReset, ExpiresAt: now + 60}, LinkFor{}); err != nil {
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

	if err := s.CreateAccountToken(ctx, &AccountToken{TokenHash: "third", UserID: u.ID, Purpose: TokenReset, ExpiresAt: now + 60}, LinkFor{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetAccountToken(ctx, "third", now); err == nil {
		t.Fatal("token survived deleting its user")
	}
}

func TestPurgeAccountTokens(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	a, b := &User{Username: "a", Role: "user", PasswordHash: "hash"}, &User{Username: "b", Role: "user", PasswordHash: "hash"}
	for _, u := range []*User{a, b} {
		if err := s.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().Unix()
	_ = s.CreateAccountToken(ctx, &AccountToken{TokenHash: "old", UserID: a.ID, Purpose: TokenReset, ExpiresAt: now - 10}, LinkFor{})
	_ = s.CreateAccountToken(ctx, &AccountToken{TokenHash: "live", UserID: b.ID, Purpose: TokenReset, ExpiresAt: now + 60}, LinkFor{})
	if err := s.PurgeAccountTokens(ctx, now); err != nil {
		t.Fatal(err)
	}
	if at, _ := s.LatestAccountToken(ctx, a.ID); at != 0 {
		t.Fatal("expired token not purged")
	}
	// One made while the clock was ahead would be valid again then, and does
	// not keep anyone from asking for another.
	ahead := now + 30*86400
	if err := s.CreateAccountToken(ctx, &AccountToken{TokenHash: "ahead", UserID: a.ID, Purpose: TokenReset, CreatedAt: ahead, ExpiresAt: ahead + 60}, LinkFor{}); err != nil {
		t.Fatal(err)
	}
	if at, err := s.LatestAccountToken(ctx, a.ID); at != 0 || err != nil {
		t.Errorf("%d %v", at, err)
	}
	if err := s.CreateAccountToken(ctx, &AccountToken{TokenHash: "again", UserID: a.ID, Purpose: TokenReset, CreatedAt: now, ExpiresAt: now + 60, UsedAt: 0}, LinkFor{Cooldown: 300}); err != nil {
		t.Error(err)
	}
	if err := s.CreateAccountToken(ctx, &AccountToken{TokenHash: "ahead", UserID: a.ID, Purpose: TokenReset, CreatedAt: ahead, ExpiresAt: ahead + 60}, LinkFor{}); err != nil {
		t.Fatal(err)
	}
	if err := s.PurgeAccountTokens(ctx, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetAccountToken(ctx, "ahead", ahead); !errors.Is(err, ErrNotFound) {
		t.Errorf("valid again later: %v", err)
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

// A link is stored only for the account as it was read: an enabled account,
// still at the address the link is mailed to, whose password state fits the
// link, and not within the cooldown asked for.
func TestAccountTokenChecks(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	withPW := newUser(t, s, &User{Username: "bob", Email: "bob@example.test", Role: "user", PasswordHash: "pw"})
	noPW := newUser(t, s, &User{Username: "new", Email: "new@example.test", Role: "user"})
	off := newUser(t, s, &User{Username: "off", Email: "off@example.test", Role: "user", PasswordHash: "pw", Disabled: true})
	n := 0
	create := func(u *User, purpose string, want LinkFor) error {
		n++
		return s.CreateAccountToken(ctx, &AccountToken{TokenHash: fmt.Sprintf("t%d", n), UserID: u.ID, Purpose: purpose, ExpiresAt: 1 << 40}, want)
	}
	for _, c := range []struct {
		what    string
		u       *User
		purpose string
		want    LinkFor
		err     error
	}{
		{"reset", withPW, TokenReset, LinkFor{Email: withPW.Email}, nil},
		{"invitation", noPW, TokenInvite, LinkFor{Email: noPW.Email}, nil},
		{"reset without a password", noPW, TokenReset, LinkFor{Email: noPW.Email}, ErrUserChanged},
		{"invitation with a password", withPW, TokenInvite, LinkFor{Email: withPW.Email}, ErrUserChanged},
		{"another address", withPW, TokenReset, LinkFor{Email: "old@example.test"}, ErrUserChanged},
		{"no address", withPW, TokenReset, LinkFor{}, ErrUserChanged},
		{"disabled", off, TokenReset, LinkFor{Email: off.Email}, ErrUserChanged},
		{"deleted", &User{ID: "missing"}, TokenReset, LinkFor{}, ErrNotFound},
	} {
		if err := create(c.u, c.purpose, c.want); !errors.Is(err, c.err) {
			t.Errorf("%s: %v, want %v", c.what, err, c.err)
		}
	}

	// The cooldown counts from the newest link.
	if err := create(withPW, TokenReset, LinkFor{Email: withPW.Email, Cooldown: 300}); !errors.Is(err, ErrCooldown) {
		t.Fatalf("within the cooldown: %v", err)
	}
	if !tokenLeft(s, "t1") {
		t.Fatal("a refused link revoked the one before")
	}
	later := &AccountToken{TokenHash: "later", UserID: withPW.ID, Purpose: TokenReset, CreatedAt: time.Now().Unix() + 301, ExpiresAt: 1 << 40}
	if err := s.CreateAccountToken(ctx, later, LinkFor{Email: withPW.Email, Cooldown: 300}); err != nil {
		t.Fatalf("after the cooldown: %v", err)
	}
}

// A link created while the account moves to another address, or is
// disabled, never outlives the change: it is either created before it and
// revoked by it, or refused.
func TestAccountTokenRacesAccountChange(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "bob", Email: "a0@example.test", Role: "user", PasswordHash: "pw"})
	for i := range rounds() {
		old, moved := fmt.Sprintf("a%d@example.test", i), fmt.Sprintf("a%d@example.test", i+1)
		hash := fmt.Sprintf("race%d", i)
		errs := at(
			func() error {
				err := s.CreateAccountToken(ctx, &AccountToken{TokenHash: hash, UserID: u.ID, Purpose: TokenReset, ExpiresAt: 1 << 40}, LinkFor{Email: old})
				if errors.Is(err, ErrUserChanged) {
					return nil
				}
				return err
			},
			func() error {
				if i%2 == 0 {
					_, _, err := s.UpdateProfile(ctx, u.ID, ProfileChange{SetEmail: true, OldEmail: old, Email: moved})
					return err
				}
				cur, err := s.GetUser(ctx, u.ID)
				if err != nil {
					return err
				}
				shown := FormFields(cur, nil)
				want := shown
				want.Email = moved
				want.Disabled = i%4 == 1
				_, err = s.UpdateUserForm(ctx, u.ID, shown, want)
				return err
			},
		)
		if errs[0] != nil || errs[1] != nil {
			t.Fatalf("round %d: %v", i, errs)
		}
		if tokenLeft(s, hash) {
			t.Fatalf("round %d: the link to %s outlived the change", i, old)
		}
		if cur := reloadUser(t, s, u.ID); cur.Disabled {
			shown := FormFields(cur, nil)
			want := shown
			want.Disabled = false
			if _, err := s.UpdateUserForm(ctx, u.ID, shown, want); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Requests made at the same moment pass the cooldown once.
func TestAccountTokenCooldownAtomic(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "bob", Email: "bob@example.test", Role: "user", PasswordHash: "pw"})
	fns := make([]func() error, 6)
	for i := range fns {
		fns[i] = func() error {
			return s.CreateAccountToken(ctx, &AccountToken{TokenHash: fmt.Sprintf("c%d", i), UserID: u.ID, Purpose: TokenReset, ExpiresAt: 1 << 40},
				LinkFor{Email: u.Email, Cooldown: 300})
		}
	}
	created := 0
	for _, err := range at(fns...) {
		switch {
		case err == nil:
			created++
		case !errors.Is(err, ErrCooldown):
			t.Fatal(err)
		}
	}
	if created != 1 {
		t.Fatalf("%d links created within the cooldown", created)
	}
}

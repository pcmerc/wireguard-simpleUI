package store_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// A link made while the clock was ahead can be used for nothing once it is
// put right, although it ends only long after.
func TestLinksMadeAhead(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := &User{Username: "bob", Role: "user", PasswordHash: "x"}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	c := &Client{Name: "laptop", PublicKey: "old", Enabled: true, OwnerID: u.ID}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	for _, tt := range []struct {
		by   int64
		good bool
	}{{240, true}, {864000, false}} {
		n := fmt.Sprint(tt.by)
		for _, l := range []*OneTimeLink{{TokenHash: "config" + n, Kind: LinkConfig}, {TokenHash: "setup" + n, Kind: LinkSetup}} {
			l.ExpiresAt = now + tt.by + 3600
			if err := s.CreateOneTimeLink(ctx, l, c, nil); err != nil {
				t.Fatal(err)
			}
			storetest.Exec(t, s, fmt.Sprintf("UPDATE one_time_links SET created_at = %d WHERE token_hash = '%s'", now+tt.by, l.TokenHash))
		}
		check := func(what string, ok bool, err error) {
			t.Helper()
			if errors.Is(err, ErrNotFound) {
				ok, err = false, nil
			}
			if err != nil || ok != tt.good {
				t.Errorf("%s made %d s ahead: %t %v", what, tt.by, ok, err)
			}
		}
		_, err := s.GetOneTimeLink(ctx, "config"+n, now)
		check("a link", err == nil, err)
		ok, err := s.ConsumeOneTimeLink(ctx, "config"+n, now, nil)
		check("use of a link", ok, err)
		_, err = s.GetSetupLink(ctx, "setup"+n, now, now-60)
		check("a setup link", err == nil, err)
		ok, err = s.SetupClient(ctx, "setup"+n, now, c, "new"+n, nil)
		check("use of a setup link", ok, err)

		for _, h := range []string{"use" + n, "set" + n} {
			if err := s.ImportAccountToken(ctx, &AccountToken{TokenHash: h, UserID: u.ID, Purpose: TokenReset, CreatedAt: now + tt.by, ExpiresAt: now + tt.by + 3600}); err != nil {
				t.Fatal(err)
			}
		}
		_, err = s.GetAccountToken(ctx, "use"+n, now)
		check("a link to an account", err == nil, err)
		ok, err = s.ConsumeAccountToken(ctx, "use"+n, now)
		check("use of a link to an account", ok, err)
		ok, err = s.SetPasswordWithToken(ctx, "set"+n, u.ID, "hash", now)
		check("a password by a link", ok, err)
	}
	// Nor does it count for the most that a client can have.
	for i := range MaxActiveLinks {
		if err := s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: fmt.Sprint("more", i), ExpiresAt: now + 3600}, c, nil); err != nil {
			t.Fatal(i, err)
		}
	}
}

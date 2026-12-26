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

// What was read before is checked again when it counts: who has the client, and
// whose session, link or account it is.
func TestCheckedWhenSaved(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	g, u, c := gated(t, s, "bob")
	eve := newUser(t, s, &User{Username: "eve", Role: "user", PasswordHash: "pw"})
	at := time.Now()
	is := func(what string, err, want error) {
		t.Helper()
		if !errors.Is(err, want) || (want == nil && err != nil) {
			t.Errorf("%s: %v, want %v", what, err, want)
		}
	}
	// A client read before it was given away: owner alone, and group alone.
	old := *c
	x := func(q string) { t.Helper(); storetest.Exec(t, s, q) }
	x(`UPDATE clients SET owner_id = '` + eve.ID + `' WHERE id = '` + c.ID + `'`)
	n := 0
	what := func() string { n++; return fmt.Sprint("t", n) }
	link := func(c *Client) error {
		return s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: what(), Kind: LinkConfig, CreatedBy: u.ID, ExpiresAt: at.Unix() + 3600}, c, nil)
	}
	is("link, other owner", link(&old), ErrChanged)
	is("keys, other owner", s.SetClientKeys(ctx, &old, "pub-new", "priv"), ErrChanged)
	_, err := s.UnlockClient(ctx, &old, u.ID, "bob", at)
	is("unlock, other owner", err, ErrChanged)
	x(`UPDATE clients SET owner_id = '` + u.ID + `', group_id = '' WHERE id = '` + c.ID + `'`)
	is("link, other group", link(&old), ErrChanged)
	_, err = s.UnlockClient(ctx, &old, u.ID, "bob", at)
	is("unlock, other group", err, ErrChanged)
	x(`UPDATE clients SET group_id = '` + g.ID + `' WHERE id = '` + c.ID + `'`)

	// Not what it takes to unlock.
	_, err = s.UnlockClient(ctx, &old, eve.ID, "bob", at)
	is("unlock by somebody else with the owner's session", err, ErrUserChanged)
	_, err = s.UnlockClient(ctx, &old, u.ID, "", at)
	is("unlock without a session", err, ErrUserChanged)
	for _, c := range []struct {
		set, back string
		want      error
	}{
		{"enabled = FALSE", "enabled = TRUE", ErrClientOff},
		{"expires_at = 5", "expires_at = 0", ErrClientOff},
		{"sign_in_exempt = TRUE", "sign_in_exempt = FALSE", ErrNoSignIn},
	} {
		x("UPDATE clients SET " + c.set)
		_, err := s.UnlockClient(ctx, &old, u.ID, "bob", at)
		is("unlock, "+c.set, err, c.want)
		x("UPDATE clients SET " + c.back)
	}
	// The account is disabled, its session still there.
	x(`UPDATE app_users SET disabled = TRUE WHERE id = '` + u.ID + `'`)
	_, err = s.UnlockClient(ctx, &old, u.ID, "bob", at)
	is("unlock, disabled", err, ErrUserChanged)
	is("link, owner disabled", link(&old), ErrOwnerDisabled)
	is("session, disabled", s.CreateSession(ctx, newSession("x", u.ID), SessionFor{}), ErrUserChanged)
	x(`INSERT INTO account_tokens (token_hash, user_id, purpose, created_by, created_at, expires_at, used_at) VALUES ('tok', '` + u.ID + `', 'reset', '', 1, 99999999999, 0)`)
	if ok, err := s.SetPasswordWithToken(ctx, "tok", u.ID, "new", at.Unix()); ok || err != nil {
		t.Errorf("password of a disabled account set with a link: %t %v", ok, err)
	}
	x(`UPDATE app_users SET disabled = FALSE WHERE id = '` + u.ID + `'`)
	if ok, err := s.SetPasswordWithToken(ctx, "tok", eve.ID, "new", at.Unix()); ok || err != nil {
		t.Errorf("password of somebody else set with a link: %t %v", ok, err)
	}
	if ok, err := s.SetPasswordWithToken(ctx, "tok", u.ID, "new", at.Unix()); !ok || err != nil {
		t.Errorf("password not set: %t %v", ok, err)
	}
	if _, err := s.GetSession(ctx, "bob"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the session is still there: %v", err)
	}
}

// A setup link gives its configuration again only for its client, as it was
// set up through it, and for a while.
func TestRepeatSetupOnlyForIt(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	_, u, c := gated(t, s, "bob")
	other := &Client{Name: "other", PublicKey: "k-other", Enabled: true, OwnerID: u.ID}
	if err := s.CreateClient(ctx, other); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Unix()
	x := func(q string) { t.Helper(); storetest.Exec(t, s, q) }
	for _, l := range []struct{ hash, kind string }{{"setup", LinkSetup}, {"config", LinkConfig}, {"unused", LinkSetup}} {
		if err := s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: l.hash, Kind: l.kind, CreatedBy: u.ID, ExpiresAt: at + 3600}, c, nil); err != nil {
			t.Fatal(err)
		}
	}
	x(fmt.Sprintf("UPDATE one_time_links SET used_at = %d WHERE token_hash <> 'unused'", at-60))
	again := func(hash, id, key string, since int64) bool {
		t.Helper()
		ok, err := s.RepeatSetup(ctx, hash, at, since, id, key, nil)
		if err != nil {
			t.Error(err)
		}
		return ok
	}
	if !again("setup", c.ID, c.PublicKey, at-600) {
		t.Error("not given again")
	}
	for what, ok := range map[string]bool{
		"another link":          again("none", c.ID, c.PublicKey, at-600),
		"another client":        again("setup", other.ID, other.PublicKey, at-600),
		"another key":           again("setup", c.ID, "k-x", at-600),
		"a configuration link":  again("config", c.ID, c.PublicKey, at-600),
		"an unused link":        again("unused", c.ID, c.PublicKey, at-600),
		"an unused link, since": again("unused", c.ID, c.PublicKey, 0),
		"too late":              again("setup", c.ID, c.PublicKey, at-30),
	} {
		if ok {
			t.Errorf("given for %s", what)
		}
	}
	for what, q := range map[string][2]string{
		"off":         {"enabled = FALSE", "enabled = TRUE"},
		"expired":     {"expires_at = 5", "expires_at = 0"},
		"key pending": {"key_pending = TRUE", "key_pending = FALSE"},
		"server key":  {"private_key = 'x'", "private_key = ''"},
	} {
		x("UPDATE clients SET " + q[0] + " WHERE name = 'bob'")
		if again("setup", c.ID, c.PublicKey, at-600) {
			t.Errorf("given while %s", what)
		}
		x("UPDATE clients SET " + q[1] + " WHERE name = 'bob'")
	}
	if !again("setup", c.ID, c.PublicKey, at-600) {
		t.Error("not given again at the end")
	}
}

// Ending the other sessions of an account ends nobody else's.
func TestOtherSessionsOfOne(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	a := newUser(t, s, &User{Username: "a", Role: "user", PasswordHash: "pw"})
	b := newUser(t, s, &User{Username: "b", Role: "user", PasswordHash: "pw"})
	for _, x := range [][2]string{{"a1", a.ID}, {"a2", a.ID}, {"b1", b.ID}} {
		if err := s.CreateSession(ctx, newSession(x[0], x[1]), SessionFor{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteUserSessions(ctx, a.ID, "a1"); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]bool{"a1": true, "a2": false, "b1": true} {
		if _, err := s.GetSession(ctx, id); (err == nil) != want {
			t.Errorf("%s: %v", id, err)
		}
	}
}

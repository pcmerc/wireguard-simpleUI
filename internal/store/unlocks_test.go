package store_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
)

// gated returns a group whose clients need a sign-in every 12 hours, a user
// with a session, and a client of theirs in it.
func gated(t *testing.T, s *Store, name string) (*Group, *User, *Client) {
	t.Helper()
	ctx := context.Background()
	g := &Group{Name: name}
	if err := s.CreateGroupWithMembers(ctx, g, nil, GroupAccess{SignInHours: 12}); err != nil {
		t.Fatal(err)
	}
	u := newUser(t, s, &User{Username: name, Role: "user", PasswordHash: "pw"})
	if err := s.CreateSession(ctx, newSession(name, u.ID), SessionFor{}); err != nil {
		t.Fatal(err)
	}
	c := &Client{Name: name, PublicKey: "k-" + name, Enabled: true, GroupID: g.ID, OwnerID: u.ID}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	return g, u, c
}

func locked(t *testing.T, s *Store, id string, at time.Time) bool {
	t.Helper()
	ctx := context.Background()
	c, err := s.GetClient(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.ReadAccess(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return a.Locked(c, at)
}

func TestUnlockClient(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	g, u, c := gated(t, s, "bob")
	at := time.Unix(1_800_000_000, 0)
	unlock := func(c *Client, user, session string) error {
		_, err := s.UnlockClient(ctx, c, user, session, at)
		return err
	}
	if !locked(t, s, c.ID, at) {
		t.Fatal("not locked from the start")
	}

	// Refused: nothing is unlocked by any of these.
	other := newUser(t, s, &User{Username: "eve", Role: "admin", PasswordHash: "pw"})
	pending := newSession("pending", u.ID)
	pending.MFAPending = true
	for _, ss := range []*Session{newSession("eve", other.ID), pending} {
		if err := s.CreateSession(ctx, ss, SessionFor{}); err != nil {
			t.Fatal(err)
		}
	}
	with := func(change func(*Client)) *Client {
		x := *c
		change(&x)
		return &x
	}
	for _, x := range []struct {
		what          string
		c             *Client
		user, session string
		err           error
	}{
		{"someone else, an administrator", c, other.ID, "eve", ErrNotFound},
		{"with someone else's session", c, u.ID, "eve", ErrUserChanged},
		{"with a half-finished sign-in", c, u.ID, "pending", ErrUserChanged},
		{"with a session that ended", c, u.ID, "gone", ErrUserChanged},
		{"without a session", c, u.ID, "", ErrUserChanged},
		{"no such client", with(func(c *Client) { c.ID = "gone" }), u.ID, "bob", ErrNotFound},
		{"another key by now", with(func(c *Client) { c.PublicKey = "old" }), u.ID, "bob", ErrChanged},
		{"another group by now", with(func(c *Client) { c.GroupID = "" }), u.ID, "bob", ErrChanged},
	} {
		if err := unlock(x.c, x.user, x.session); !errors.Is(err, x.err) {
			t.Errorf("%s: %v, want %v", x.what, err, x.err)
		}
		if !locked(t, s, c.ID, at) {
			t.Fatalf("%s: unlocked", x.what)
		}
	}

	until, err := s.UnlockClient(ctx, c, u.ID, "bob", at)
	if err != nil || until != at.Unix()+12*3600 {
		t.Fatal(until, err)
	}
	for after, want := range map[time.Duration]bool{0: false, 12*time.Hour - time.Second: false, 12 * time.Hour: true, 100 * time.Hour: true,
		-time.Minute: false, -time.Hour: true /* the clock was wrong when it was unlocked */} {
		if got := locked(t, s, c.ID, at.Add(after)); got != want {
			t.Errorf("after %s: locked %t", after, got)
		}
	}

	// Fewer hours count at once, more from the next sign-in on.
	hours := func(h int64) {
		t.Helper()
		cur, err := s.GroupAccess(ctx, g.ID)
		if err != nil {
			t.Fatal(err)
		}
		want := cur
		want.SignInHours = h
		if _, _, err := s.UpdateGroupAccess(ctx, g.ID, cur, want); err != nil {
			t.Fatal(err)
		}
	}
	hours(2)
	if locked(t, s, c.ID, at.Add(time.Hour)) || !locked(t, s, c.ID, at.Add(2*time.Hour)) {
		t.Error("fewer hours do not count at once")
	}
	hours(24)
	if !locked(t, s, c.ID, at.Add(13*time.Hour)) {
		t.Error("more hours extend an unlock")
	}
	hours(0)
	if locked(t, s, c.ID, at.Add(1000*time.Hour)) {
		t.Error("locked without sign-in hours")
	}
	if err := unlock(c, u.ID, "bob"); !errors.Is(err, ErrNoSignIn) {
		t.Errorf("unlocking a client that needs none: %v", err)
	}
	hours(12)

	// Disabled and expired clients cannot be unlocked.
	if err := s.SetClientEnabled(ctx, c, false); err != nil {
		t.Fatal(err)
	}
	if err := unlock(c, u.ID, "bob"); !errors.Is(err, ErrClientOff) {
		t.Errorf("disabled: %v", err)
	}

	if err := s.LockClient(ctx, c.ID, other.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("locked by someone else: %v", err)
	}
	if err := s.LockClient(ctx, c.ID, u.ID); err != nil || !locked(t, s, c.ID, at) {
		t.Errorf("not locked: %v", err)
	}
	if err := s.LockClient(ctx, c.ID, u.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("locked twice: %v", err)
	}
}

// Whatever ends a user's other sessions locks their clients, and so do a
// new key and another owner. What does neither leaves them unlocked.
func TestUnlockEnds(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	at := time.Now()
	newUser(t, s, &User{Username: "root", Role: "admin", PasswordHash: "pw"})
	for i, c := range []struct {
		what   string
		change func(u *User, c *Client) error
		locked bool
	}{
		{"password", func(u *User, _ *Client) error { return s.SetPassword(ctx, u.ID, "new", false, "keep", "renewed") }, true},
		{"signed out everywhere else", func(u *User, _ *Client) error { return s.DeleteUserSessions(ctx, u.ID, "keep") }, true},
		{"2FA reset", func(u *User, _ *Client) error { return s.Reset2FA(ctx, u.ID, "") }, true},
		{"disabled", func(u *User, _ *Client) error {
			shown := FormFields(u, nil)
			want := shown
			want.Disabled = true
			_, _, _, err := s.UpdateUserForm(ctx, u.ID, shown, want)
			return err
		}, true},
		{"deleted", func(u *User, _ *Client) error { _, err := s.DeleteUser(ctx, u.ID); return err }, true},
		{"new key", func(_ *User, c *Client) error { return s.SetClientKeys(ctx, c, c.PublicKey+"2", "") }, true},
		{"another owner and back", func(_ *User, c *Client) error {
			for _, owner := range []string{"", c.OwnerID} {
				cur, err := s.GetClient(ctx, c.ID)
				if err != nil {
					return err
				}
				v := ClientVersion(cur, nil)
				cur.OwnerID = owner
				if err := s.UpdateClient(ctx, cur, v); err != nil {
					return err
				}
			}
			return nil
		}, true},
		{"one session ended", func(u *User, _ *Client) error { return s.EndSession(ctx, u.ID, fmt.Sprint("ends", 7)) }, false},
		{"new preshared key", func(_ *User, c *Client) error { return s.SetClientPresharedKey(ctx, c, "psk") }, false},
		{"renamed", func(_ *User, c *Client) error {
			cur, err := s.GetClient(ctx, c.ID)
			if err != nil {
				return err
			}
			v := ClientVersion(cur, nil)
			cur.Name = "renamed"
			return s.UpdateClient(ctx, cur, v)
		}, false},
	} {
		_, u, cl := gated(t, s, fmt.Sprint("ends", i))
		if _, err := s.UnlockClient(ctx, cl, u.ID, fmt.Sprint("ends", i), at); err != nil {
			t.Fatal(err)
		}
		if locked(t, s, cl.ID, at) {
			t.Fatal("not unlocked")
		}
		if err := c.change(u, cl); err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		if got := locked(t, s, cl.ID, at); got != c.locked {
			t.Errorf("%s: locked %t", c.what, got)
		}
		if all, err := s.Unlocks(ctx); err != nil || (len(all[cl.ID].UserID) == 0) != c.locked {
			t.Errorf("%s: %v %v", c.what, all[cl.ID], err)
		}
	}
}

// An unlock at the moment the owner's sessions end is either removed by
// that, or refused.
func TestRaceUnlockWhileSessionsEnd(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	newUser(t, s, &User{Username: "root", Role: "admin", PasswordHash: "pw"})
	at := time.Now()
	for i := range raceRounds() {
		name := fmt.Sprint("r", i)
		_, u, c := gated(t, s, name)
		end := func() error { return s.DeleteUserSessions(ctx, u.ID, "") }
		switch i % 4 {
		case 3:
			if err := s.LinkSSOIdentity(ctx, &SSOIdentity{UserID: u.ID, Provider: "oidc", Subject: name}); err != nil {
				t.Fatal(err)
			}
			end = func() error { return s.UnlinkSSOIdentities(ctx, u.ID, "") }
		case 1:
			end = func() error { return s.SetPassword(ctx, u.ID, "new", false, "", "") }
		case 2:
			end = func() error {
				shown := FormFields(u, nil)
				want := shown
				want.Disabled = true
				_, _, _, err := s.UpdateUserForm(ctx, u.ID, shown, want)
				return err
			}
		}
		errs := together(func() error { _, err := s.UnlockClient(ctx, c, u.ID, name, at); return err }, end)
		if errs[1] != nil || (errs[0] != nil && !errors.Is(errs[0], ErrUserChanged)) {
			t.Fatal(errs)
		}
		all, err := s.Unlocks(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := all[c.ID]; ok {
			t.Fatalf("round %d: still unlocked after the sessions ended (unlock: %v)", i, errs[0])
		}
	}
}

// The clients of a group cannot escape its sign-ins by its deletion, and
// hours that two administrators changed are not overwritten.
func TestSignInHours(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	g, _, _ := gated(t, s, "g")
	none := func(h int64) {
		t.Helper()
		cur, err := s.GroupAccess(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		want := cur
		want.SignInHours = h
		if _, after, err := s.UpdateGroupAccess(ctx, "", cur, want); err != nil || after.SignInHours != h {
			t.Fatal(after, err)
		}
	}
	for _, h := range []int64{0, 13} {
		none(h)
		var we *WidenError
		if _, err := s.DeleteGroup(ctx, g.ID); !errors.As(err, &we) || !we.Access {
			t.Fatalf("%d hours without a group: %v", h, err)
		}
	}
	shown := GroupAccess{SignInHours: 12}
	if _, _, err := s.UpdateGroupAccess(ctx, g.ID, shown, GroupAccess{SignInHours: 6}); err != nil {
		t.Fatal(err)
	}
	var ce *ChangedError
	if _, _, err := s.UpdateGroupAccess(ctx, g.ID, shown, GroupAccess{SignInHours: 24}); !errors.As(err, &ce) || ce.Fields[0] != "sign_in_hours" {
		t.Fatalf("both changed the hours: %v", err)
	}
	// Restricting it keeps the hours someone else set.
	if _, after, err := s.UpdateGroupAccess(ctx, g.ID, shown, GroupAccess{Restricted: true, SignInHours: 12}); err != nil || after.SignInHours != 6 || !after.Restricted {
		t.Fatal(after, err)
	}
	none(12)
	if _, _, err := s.UpdateGroupAccess(ctx, g.ID, GroupAccess{Restricted: true}, GroupAccess{}); err != nil {
		t.Fatal(err)
	}
	none(6)
	if _, err := s.DeleteGroup(ctx, g.ID); err != nil {
		t.Fatalf("as many hours without a group: %v", err)
	}
}

// Fewer hours end an unlock for good, however the client got them: with
// more hours again, a client that was locked stays locked.
func TestFewerHoursEndUnlocks(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	at := time.Now()
	later := at.Add(10 * time.Hour)
	hours := func(id string, h int64) {
		t.Helper()
		cur, err := s.GroupAccess(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		want := cur
		want.SignInHours = h
		if _, _, err := s.UpdateGroupAccess(ctx, id, cur, want); err != nil {
			t.Fatal(err)
		}
	}
	move := func(c *Client, group string) {
		t.Helper()
		cur, err := s.GetClient(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		v := ClientVersion(cur, nil)
		cur.GroupID = group
		if err := s.UpdateClient(ctx, cur, v); err != nil {
			t.Fatal(err)
		}
	}
	short, _, _ := gated(t, s, "short")
	hours(short.ID, 8)
	hours("", 8)
	for _, x := range []struct {
		what   string
		change func(g *Group, c *Client)
	}{
		{"the group's hours", func(g *Group, _ *Client) { hours(g.ID, 8); hours(g.ID, 24) }},
		{"another group and back", func(g *Group, c *Client) { move(c, short.ID); move(c, g.ID) }},
		{"no group and back", func(g *Group, c *Client) { move(c, ""); move(c, g.ID) }},
		{"the group deleted", func(g *Group, c *Client) {
			if _, err := s.DeleteGroup(ctx, g.ID); err != nil {
				t.Fatal(err)
			}
			hours("", 24)
		}},
	} {
		g, u, c := gated(t, s, x.what)
		if _, err := s.UnlockClient(ctx, c, u.ID, x.what, at); err != nil {
			t.Fatal(err)
		}
		if locked(t, s, c.ID, later) {
			t.Fatal("locked early")
		}
		x.change(g, c)
		if locked(t, s, c.ID, at.Add(7*time.Hour)) || !locked(t, s, c.ID, later) {
			t.Errorf("%s: not locked after 8 hours", x.what)
		}
	}
}

// An unlock made while the clock was wrong is removed, before the clock
// gets there.
func TestPurgeUnlocks(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	at := time.Now()
	ids := map[string]string{}
	for name, made := range map[string]time.Time{"now": at, "ended": at.Add(-12 * time.Hour), "ahead": at.Add(30 * 24 * time.Hour), "skewed": at.Add(4 * time.Minute)} {
		_, u, c := gated(t, s, name)
		if _, err := s.UnlockClient(ctx, c, u.ID, name, made); err != nil {
			t.Fatal(err)
		}
		ids[name] = c.ID
	}
	if err := s.PurgeUnlocks(ctx, at); err != nil {
		t.Fatal(err)
	}
	all, err := s.Unlocks(ctx)
	if err != nil || len(all) != 2 || all[ids["now"]].At == 0 || all[ids["skewed"]].At == 0 {
		t.Fatal(all, err)
	}
}

// An exempt client needs no sign-in, and a backup brings the exemption and
// the hours back, but no unlock.
func TestUnlocksAreNotRestored(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	at := time.Now()
	_, u, c := gated(t, s, "bob")
	server := &Client{Name: "server", PublicKey: "server", Enabled: true, GroupID: c.GroupID, SignInExempt: true}
	if err := s.CreateClient(ctx, server); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UnlockClient(ctx, c, u.ID, "bob", at); err != nil {
		t.Fatal(err)
	}
	if locked(t, s, server.ID, at) || locked(t, s, c.ID, at) {
		t.Fatal("locked")
	}
	if names, err := s.ClientsWithoutOwner(ctx, c.GroupID); err != nil || len(names) != 0 {
		t.Fatal(names, err)
	}
	d, err := s.Export(ctx, ExportLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Import(ctx, d, nil); err != nil {
		t.Fatal(err)
	}
	if locked(t, s, server.ID, at) {
		t.Error("the exemption is lost")
	}
	if !locked(t, s, c.ID, at) {
		t.Error("unlocked after a restore")
	}
}

package store_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
)

// What proves who somebody is works for that account only, and once.
func TestProofsOfOneAccount(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	a, b := newUser(t, s, &User{Username: "a", Role: "user"}), newUser(t, s, &User{Username: "b", Role: "user"})

	// Recovery codes.
	for _, u := range []*User{a, b} {
		if err := s.SetTOTP(ctx, u.ID, "sealed", false); err != nil {
			t.Fatal(err)
		}
		if codes, err := s.EnableTOTP(ctx, u.ID, "sealed", 1, []string{"one-" + u.Username, "two-" + u.Username}, ""); err != nil || !codes {
			t.Fatal(codes, err)
		}
	}
	use := func(u *User, code string) bool {
		t.Helper()
		ok, err := s.UseRecoveryCode(ctx, u.ID, code)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if use(a, "one-b") || use(a, "none") || !use(a, "one-a") || use(a, "one-a") {
		t.Error("recovery codes")
	}
	if recoveryLeft(t, s, a.ID) != 1 || recoveryLeft(t, s, b.ID) != 2 {
		t.Error("recovery codes left")
	}

	// The codes of an authenticator app.
	for _, c := range []struct {
		u    *User
		step int64
		want bool
	}{{a, 100, true}, {a, 100, false}, {a, 99, false}, {b, 100, true}, {a, 101, true}} {
		if ok, err := s.AdvanceTOTPStep(ctx, c.u.ID, c.step); err != nil || ok != c.want {
			t.Errorf("step %d of %s: %v %v", c.step, c.u.Username, ok, err)
		}
	}

	// Identities: the same subject elsewhere is somebody else.
	for _, i := range []*SSOIdentity{{Provider: "p", Subject: "1", UserID: a.ID}, {Provider: "q", Subject: "2", UserID: a.ID}, {Provider: "q", Subject: "1", UserID: b.ID}} {
		if err := s.LinkSSOIdentity(ctx, i); err != nil {
			t.Fatal(err)
		}
	}
	for k, want := range map[[2]string]string{{"p", "1"}: a.ID, {"q", "1"}: b.ID, {"q", "2"}: a.ID, {"p", "2"}: "", {"r", "1"}: ""} {
		i, err := s.GetSSOIdentity(ctx, k[0], k[1])
		if (want == "") != errors.Is(err, ErrNotFound) || want != "" && i.UserID != want {
			t.Errorf("%v: %+v %v", k, i, err)
		}
	}

	// Links to set a password.
	now := time.Now().Unix()
	newToken(t, s, a.ID, "token-a")
	newToken(t, s, b.ID, "token-b")
	set := func(hash string) bool {
		t.Helper()
		id := a.ID
		ok, err := s.SetPasswordWithToken(ctx, hash, id, "hash", now)
		if err != nil && !errors.Is(err, ErrUserChanged) && !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
		return ok && err == nil
	}
	if set("token-b") || set("none") || !set("token-a") || set("token-a") {
		t.Error("links")
	}
	if !tokenLeft(s, "token-b") {
		t.Error("the link of another account was used")
	}
}

// The end of an account's sessions, and their renewal, leaves those of others.
func TestSessionsOfOneAccount(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	a, b := newUser(t, s, &User{Username: "a", Role: "user"}), newUser(t, s, &User{Username: "b", Role: "user"})
	now := time.Now().Unix()
	for _, u := range []*User{a, b} {
		for _, n := range []string{"1", "2"} {
			if err := s.CreateSession(ctx, &Session{IDHash: u.Username + n, UserID: u.ID, CreatedAt: now, LastSeen: now, ExpiresAt: now + 3600}, SessionFor{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	left := func() (out []string) {
		for _, h := range []string{"a1", "a2", "b1", "b2", "new"} {
			if _, err := s.GetSession(ctx, h); err == nil {
				out = append(out, h)
			}
		}
		return out
	}
	if err := s.EndSession(ctx, a.ID, "b1"); !errors.Is(err, ErrNotFound) || !slices.Equal(left(), []string{"a1", "a2", "b1", "b2"}) {
		t.Errorf("ended for another: %v %v", err, left())
	}
	if err := s.DeleteUserSessions(ctx, a.ID, "a1"); err != nil || !slices.Equal(left(), []string{"a1", "b1", "b2"}) {
		t.Errorf("%v %v", err, left())
	}
}

// A worker that joins changes its own location only.
func TestJoinOneLocation(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	l := mkLocations(t, s, "l", 3)
	now := time.Now().Unix()
	for i, x := range l[:2] {
		if err := s.SetLocationJoin(ctx, x.ID, "hash-"+string(rune('0'+i)), now+60); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.JoinLocation(ctx, "hash-0", now, "pin-0", "key-0", "mock", "1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.JoinLocation(ctx, "hash-1", now, "pin-0", "key-1", "mock", "1"); !errors.Is(err, ErrConflict) {
		t.Errorf("one worker for two: %v", err)
	}
	if err := s.TouchLocation(ctx, l[0].ID, "pin-x", now+1000, "x", "x"); err != nil {
		t.Fatal(err)
	}
	if err := s.TouchLocation(ctx, l[1].ID, "pin-0", now+1000, "x", "x"); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"pin-0", "", ""} {
		got, err := s.GetLocation(ctx, l[i].ID)
		if err != nil || got.TLSPin != want || got.LastSeen > now || got.AppVersion == "x" || (got.JoinHash != "") != (i == 1) {
			t.Errorf("%d: %+v %v", i, got, err)
		}
	}
}

// A link to a configuration is found only while it can be used.
func TestLinkFoundWhileItWorks(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	c := &Client{Name: "c", PublicKey: "pub", Enabled: true, Addresses: []string{"10.8.0.2/32"}}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	add := func(hash, kind string, expires int64) {
		t.Helper()
		if err := s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: hash, ClientID: c.ID, Kind: kind, CreatedAt: now, ExpiresAt: expires}, c, nil); err != nil {
			t.Fatal(err)
		}
	}
	add("good", LinkConfig, now+60)
	add("used", LinkConfig, now+60)
	add("late", LinkConfig, now+5)
	add("setup", LinkSetup, now+60)
	if ok, err := s.ConsumeOneTimeLink(ctx, "used", now, nil); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if ok, err := s.ConsumeOneTimeLink(ctx, "setup", now, nil); err != nil || ok {
		t.Errorf("a setup link gave a configuration: %v", err)
	}
	for hash, want := range map[string]bool{"good": true, "used": false, "late": false, "none": false} {
		if _, err := s.GetOneTimeLink(ctx, hash, now+10); (err == nil) != want {
			t.Errorf("%s: %v", hash, err)
		}
	}
	for hash, want := range map[string]bool{"setup": true, "good": false, "used": false} {
		if _, err := s.GetSetupLink(ctx, hash, now+10, now-600); (err == nil) != want {
			t.Errorf("setup %s: %v", hash, err)
		}
	}
}

// Deleting an account names, and disables, its own clients.
func TestDeleteNamesOwnClients(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	a, b := newUser(t, s, &User{Username: "a", Role: "user"}), newUser(t, s, &User{Username: "b", Role: "user"})
	for i, o := range []string{a.ID, b.ID, ""} {
		n := string(rune('x' + i))
		if err := s.CreateClient(ctx, &Client{Name: n, PublicKey: n, Enabled: true, OwnerID: o, Addresses: []string{"10.8.0." + string(rune('2'+i)) + "/32"}}); err != nil {
			t.Fatal(err)
		}
	}
	names, err := s.DeleteUser(ctx, a.ID)
	if err != nil || !slices.Equal(names, []string{"x"}) {
		t.Errorf("%q %v", names, err)
	}
}

// A device that set itself up can ask for its configuration again, with the
// same link and key, and only for a while.
func TestSetupAgainForAWhile(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	c := &Client{Name: "c", PublicKey: "old", Enabled: true, Addresses: []string{"10.8.0.2/32"}}
	d := &Client{Name: "d", PublicKey: "new-d", Enabled: true, Addresses: []string{"10.8.0.3/32"}}
	for _, c := range []*Client{c, d} {
		if err := s.CreateClient(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Now().Unix()
	for _, h := range []string{"used", "unused"} {
		if err := s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: h, ClientID: c.ID, Kind: LinkSetup, CreatedAt: at, ExpiresAt: at + 3600}, c, nil); err != nil {
			t.Fatal(err)
		}
	}
	if ok, err := s.SetupClient(ctx, "used", at, c, "new", &AuditEntry{Action: "otl.setup"}); err != nil || !ok {
		t.Fatal(ok, err)
	}
	for _, x := range []struct {
		hash, id, key string
		since         int64
		want          bool
	}{{"used", c.ID, "new", at - 600, true}, {"used", c.ID, "new", at + 1, false}, {"used", c.ID, "other", at - 600, false}, {"used", d.ID, "new-d", at - 600, false}, {"unused", c.ID, "new", at - 600, false}, {"none", c.ID, "new", at - 600, false}} {
		if ok, err := s.RepeatSetup(ctx, x.hash, at+2, x.since, x.id, x.key, &AuditEntry{Action: "otl.setup"}); err != nil || ok != x.want {
			t.Errorf("%+v: %v %v", x, ok, err)
		}
	}
	for since, want := range map[int64]bool{at - 600: true, at + 1: false} {
		if _, err := s.GetSetupLink(ctx, "used", at+2, since); (err == nil) != want {
			t.Errorf("found since %d: %v", since-at, err)
		}
	}
}

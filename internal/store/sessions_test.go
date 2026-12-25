package store_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
)

func newSession(id, userID string) *Session {
	return &Session{IDHash: id, UserID: userID, CreatedAt: 1, LastSeen: 1, ExpiresAt: 1 << 40}
}

func sessionLeft(s *Store, id string) bool {
	_, err := s.GetSession(context.Background(), id)
	return err == nil
}

// A session is created only for an enabled account, with the password the
// sign-in checked, and in place of a half-authenticated session that still
// exists.
func TestCreateSessionChecks(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "bob", Role: "user", PasswordHash: "pw"})
	off := newUser(t, s, &User{Username: "off", Role: "user", PasswordHash: "pw", Disabled: true})
	for _, c := range []struct {
		what string
		ss   *Session
		want SessionFor
		err  error
	}{
		{"password checked", newSession("s1", u.ID), SessionFor{PasswordHash: "pw"}, nil},
		{"no check (single sign-on)", newSession("s2", u.ID), SessionFor{}, nil},
		{"password changed meanwhile", newSession("s3", u.ID), SessionFor{PasswordHash: "old"}, ErrUserChanged},
		{"disabled", newSession("s4", off.ID), SessionFor{}, ErrUserChanged},
		{"deleted", newSession("s5", "missing"), SessionFor{}, ErrNotFound},
		{"replaces s1", newSession("s6", u.ID), SessionFor{PasswordHash: "pw", Replaces: "s1"}, nil},
		{"replaces s1 again", newSession("s7", u.ID), SessionFor{PasswordHash: "pw", Replaces: "s1"}, ErrUserChanged},
		{"replaces another account's", newSession("s8", off.ID), SessionFor{Replaces: "s2"}, ErrUserChanged},
	} {
		if err := s.CreateSession(ctx, c.ss, c.want); !errors.Is(err, c.err) {
			t.Errorf("%s: %v, want %v", c.what, err, c.err)
		}
		if left := sessionLeft(s, c.ss.IDHash); left != (c.err == nil) {
			t.Errorf("%s: session stored %t", c.what, left)
		}
	}
	if sessionLeft(s, "s1") || !sessionLeft(s, "s2") {
		t.Fatal("the replaced session is left, or another one went")
	}
}

// A sign-in that checked the password while an administrator reset it, or
// disabled the account, keeps no session: either it is created first and
// the change ends it, or it is refused.
func TestCreateSessionRacesReset(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "bob", Role: "user", PasswordHash: "pw0"})
	for i := range rounds() {
		checked, id := fmt.Sprintf("pw%d", i), fmt.Sprintf("race%d", i)
		errs := at(
			func() error {
				err := s.CreateSession(ctx, newSession(id, u.ID), SessionFor{PasswordHash: checked})
				if errors.Is(err, ErrUserChanged) {
					return nil
				}
				return err
			},
			func() error {
				// The administrator's reset and disable, which end the
				// account's sessions in their own transaction.
				var err error
				if i%2 == 0 {
					err = s.SetPassword(ctx, u.ID, fmt.Sprintf("pw%d", i+1), true, "", "")
				} else {
					cur, gerr := s.GetUser(ctx, u.ID)
					if gerr != nil {
						return gerr
					}
					shown := FormFields(cur, nil)
					want := shown
					want.Disabled = true
					_, _, _, err = s.UpdateUserForm(ctx, u.ID, shown, want)
				}
				return err
			},
		)
		if errs[0] != nil || errs[1] != nil {
			t.Fatalf("round %d: %v", i, errs)
		}
		if sessionLeft(s, id) {
			t.Fatalf("round %d: the session outlived the change", i)
		}
		cur := reloadUser(t, s, u.ID)
		if cur.Disabled {
			shown := FormFields(cur, nil)
			want := shown
			want.Disabled = false
			if _, _, _, err := s.UpdateUserForm(ctx, u.ID, shown, want); err != nil {
				t.Fatal(err)
			}
			if err := s.SetPassword(ctx, u.ID, fmt.Sprintf("pw%d", i+1), false, "", ""); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// A sign-in without the second factor gets a full session only while the
// account's 2FA is off: one that read the account just before 2FA was
// enabled gets none, and the second step still makes one.
func TestFullSessionNeeds2FAOff(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "bob", Role: "user", PasswordHash: "pw"})
	if err := s.CreateSession(ctx, newSession("before", u.ID), SessionFor{PasswordHash: "pw"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPendingTOTP(ctx, u.ID, "s1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnableTOTP(ctx, u.ID, "s1", 5, nil, ""); err != nil {
		t.Fatal(err)
	}
	if sessionLeft(s, "before") {
		t.Fatal("a session signed in without the second factor outlived its enabling")
	}
	for _, want := range []SessionFor{{PasswordHash: "pw"}, {}} {
		if err := s.CreateSession(ctx, newSession("full", u.ID), want); !errors.Is(err, ErrUserChanged) {
			t.Fatalf("a full session without the second step, %+v: %v", want, err)
		}
	}
	pending := newSession("pending", u.ID)
	pending.MFAPending = true
	if err := s.CreateSession(ctx, pending, SessionFor{PasswordHash: "pw"}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSession(ctx, newSession("second", u.ID), SessionFor{PasswordHash: "pw", Replaces: "pending"}); err != nil {
		t.Fatal(err)
	}
	if sessionLeft(s, "full") || sessionLeft(s, "pending") || !sessionLeft(s, "second") {
		t.Fatal("sessions left wrong")
	}
}

// Every change of the password or of 2FA, a new role and a disable end the
// account's sessions in their own transaction, except the one kept: that
// of the account's user making the change.
func TestAccountChangesEndSessions(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	form := func(u *User, change func(*UserFields)) error {
		shown := FormFields(reloadUser(t, s, u.ID), nil)
		want := shown
		change(&want)
		_, _, _, err := s.UpdateUserForm(ctx, u.ID, shown, want)
		return err
	}
	enrol := func(u *User, keep string) error {
		if err := s.SetPendingTOTP(ctx, u.ID, "s-"+u.ID); err != nil {
			return err
		}
		_, err := s.EnableTOTP(ctx, u.ID, "s-"+u.ID, 5, nil, keep)
		return err
	}
	for i, c := range []struct {
		what string
		ends bool // the account's other sessions
		keep bool // the session kept, after a new password with another token
		do   func(u *User, keep string) error
	}{
		{"password change", true, true, func(u *User, keep string) error { return s.ChangePassword(ctx, u.ID, "pw", "new", keep, "new-"+u.ID) }},
		{"password reset", true, false, func(u *User, _ string) error { return s.SetPassword(ctx, u.ID, "new", true, "", "") }},
		{"own password reset", true, true, func(u *User, keep string) error { return s.SetPassword(ctx, u.ID, "new", true, keep, "new-"+u.ID) }},
		{"password set through a link", true, false, func(u *User, _ string) error {
			if err := s.CreateAccountToken(ctx, &AccountToken{TokenHash: "tok-" + u.ID, UserID: u.ID, Purpose: TokenReset, ExpiresAt: 1 << 40},
				LinkFor{Email: u.Email}); err != nil {
				return err
			}
			if set, err := s.SetPasswordWithToken(ctx, "tok-"+u.ID, u.ID, "new", time.Now().Unix()); err != nil || !set {
				return fmt.Errorf("link: %t %v", set, err)
			}
			return nil
		}},
		{"2FA enabled", true, true, enrol},
		{"2FA reset", true, false, func(u *User, _ string) error {
			if err := enrol(u, ""); err != nil {
				return err
			}
			if err := s.CreateSession(ctx, newSession("other-"+u.ID, u.ID), SessionFor{}); err == nil {
				return errors.New("a full session without the second step")
			}
			return s.Reset2FA(ctx, u.ID, "")
		}},
		{"2FA turned off", true, true, func(u *User, keep string) error { return s.Reset2FA(ctx, u.ID, keep) }},
		{"new recovery codes", true, true, func(u *User, keep string) error {
			if err := enrol(u, keep); err != nil {
				return err
			}
			// Signed in again with the second step, as with an old code.
			p := newSession("pending-"+u.ID, u.ID)
			p.MFAPending = true
			if err := s.CreateSession(ctx, p, SessionFor{}); err != nil {
				return err
			}
			if err := s.CreateSession(ctx, newSession("other-"+u.ID, u.ID), SessionFor{Replaces: p.IDHash}); err != nil {
				return err
			}
			return s.ReplaceRecoveryCodes(ctx, u.ID, "s-"+u.ID, []string{"c"}, keep)
		}},
		{"SSO unlinked", true, true, func(u *User, keep string) error {
			if err := s.LinkSSOIdentity(ctx, &SSOIdentity{Provider: "corp", Subject: "sub-" + u.ID, UserID: u.ID}); err != nil {
				return err
			}
			return s.UnlinkSSOIdentities(ctx, u.ID, keep)
		}},
		{"SSO unlinked from an account without any", false, true, func(u *User, keep string) error {
			return s.UnlinkSSOIdentities(ctx, u.ID, keep)
		}},
		{"new role", true, false, func(u *User, _ string) error { return form(u, func(f *UserFields) { f.Role = "viewer" }) }},
		{"disable", true, false, func(u *User, _ string) error { return form(u, func(f *UserFields) { f.Disabled = true }) }},
		{"new display name", false, true, func(u *User, _ string) error { return form(u, func(f *UserFields) { f.DisplayName = "Bob" }) }},
	} {
		u := newUser(t, s, &User{Username: fmt.Sprintf("u%d", i), Email: fmt.Sprintf("u%d@example.com", i), Role: "user", PasswordHash: "pw"})
		keep, other := "kept-"+u.ID, "other-"+u.ID
		for _, id := range []string{keep, other} {
			if err := s.CreateSession(ctx, newSession(id, u.ID), SessionFor{}); err != nil {
				t.Fatal(err)
			}
		}
		if err := c.do(u, keep); err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		if sessionLeft(s, other) == c.ends {
			t.Errorf("%s: another session left %t", c.what, !c.ends)
		}
		if renews := strings.HasPrefix(c.what, "password change") || strings.HasPrefix(c.what, "own password"); renews {
			if sessionLeft(s, keep) {
				t.Errorf("%s: the token before still works", c.what)
			}
			was, is := newSession(keep, u.ID), &Session{}
			if keep = "new-" + u.ID; sessionLeft(s, keep) {
				is, _ = s.GetSession(ctx, keep)
			}
			if was.IDHash = keep; *is != *was {
				t.Errorf("%s: %+v became %+v", c.what, was, is)
			}
		}
		if sessionLeft(s, keep) != c.keep {
			t.Errorf("%s: the kept session left %t", c.what, !c.keep)
		}
	}
}

// New recovery codes are written only while 2FA is on with the secret the
// caller saw.
func TestReplaceRecoveryCodesNeeds2FA(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "bob", Role: "user"})
	if err := s.ReplaceRecoveryCodes(ctx, u.ID, "s1", []string{"c1"}, ""); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("without 2FA: %v", err)
	}
	if err := s.SetPendingTOTP(ctx, u.ID, "s1"); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceRecoveryCodes(ctx, u.ID, "s1", []string{"c1"}, ""); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("during enrolment: %v", err)
	}
	if _, err := s.EnableTOTP(ctx, u.ID, "s1", 5, []string{"c1", "c2"}, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceRecoveryCodes(ctx, u.ID, "other", []string{"c3"}, ""); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("another secret: %v", err)
	}
	if err := s.ReplaceRecoveryCodes(ctx, u.ID, "", []string{"c3"}, ""); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("no secret: %v", err)
	}
	if err := s.ReplaceRecoveryCodes(ctx, u.ID, "s1", []string{"c3", "c4", "c5"}, ""); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.CountRecoveryCodes(ctx, u.ID); n != 3 {
		t.Fatalf("%d codes", n)
	}
	// An administrator resets 2FA while new codes are made.
	if err := s.Reset2FA(ctx, u.ID, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceRecoveryCodes(ctx, u.ID, "s1", []string{"c6"}, ""); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("after a reset: %v", err)
	}
	if n, _ := s.CountRecoveryCodes(ctx, u.ID); n != 0 {
		t.Fatalf("%d codes after a reset", n)
	}
	if err := s.ReplaceRecoveryCodes(ctx, "missing", "s1", nil, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted account: %v", err)
	}
}

// A sign-in through an external identity gets a session only while the
// identity is still linked to the account.
func TestSessionNeedsLinkedIdentity(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "bob", Role: "user"})
	other := newUser(t, s, &User{Username: "eve", Role: "user"})
	if err := s.LinkSSOIdentity(ctx, &SSOIdentity{Provider: "corp", Subject: "bob", UserID: u.ID}); err != nil {
		t.Fatal(err)
	}
	via := SessionFor{SSOProvider: "corp", SSOSubject: "bob"}
	if err := s.CreateSession(ctx, newSession("s1", u.ID), via); err != nil {
		t.Fatalf("linked: %v", err)
	}
	if err := s.CreateSession(ctx, newSession("s2", other.ID), via); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("another account's identity: %v", err)
	}
	if err := s.CreateSession(ctx, newSession("s3", u.ID), SessionFor{SSOProvider: "other", SSOSubject: "bob"}); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("another provider: %v", err)
	}
	if err := s.UnlinkSSOIdentities(ctx, u.ID, ""); err != nil {
		t.Fatal(err)
	}
	if sessionLeft(s, "s1") {
		t.Fatal("the session signed in through the identity outlived the unlink")
	}
	if err := s.CreateSession(ctx, newSession("s4", u.ID), via); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("unlinked: %v", err)
	}
	if sessionLeft(s, "s2") || sessionLeft(s, "s3") || sessionLeft(s, "s4") {
		t.Fatal("a refused session was stored")
	}
}

// Sessions are listed by account, the last used first, without those that
// ended or wait for a second step; only the account's own can be ended.
func TestSessionList(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	ann, ben := &User{Username: "ann", Role: "user"}, &User{Username: "ben", Role: "user"}
	for _, u := range []*User{ann, ben} {
		if err := s.CreateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	for _, ss := range []*Session{
		{IDHash: "old", UserID: ann.ID, CreatedAt: 100, LastSeen: 150, ExpiresAt: 1000},
		{IDHash: "new", UserID: ann.ID, CreatedAt: 120, LastSeen: 190, ExpiresAt: 1000},
		{IDHash: "idle", UserID: ann.ID, CreatedAt: 100, LastSeen: 110, ExpiresAt: 1000},
		{IDHash: "over", UserID: ann.ID, CreatedAt: 100, LastSeen: 195, ExpiresAt: 199},
		{IDHash: "pending", UserID: ann.ID, MFAPending: true, CreatedAt: 180, LastSeen: 180, ExpiresAt: 1000},
		{IDHash: "ben", UserID: ben.ID, CreatedAt: 180, LastSeen: 180, ExpiresAt: 1000},
	} {
		if err := s.CreateSession(ctx, ss, SessionFor{}); err != nil {
			t.Fatal(err)
		}
	}
	list := func(u *User) string {
		l, err := s.ListSessions(ctx, u.ID, 200, 140)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, x := range l {
			out = append(out, x.IDHash)
		}
		return strings.Join(out, " ")
	}
	if got := list(ann); got != "new old" {
		t.Fatalf("sessions %q", got)
	}
	if err := s.EndSession(ctx, ann.ID, "ben"); !errors.Is(err, ErrNotFound) || list(ben) != "ben" {
		t.Errorf("ended another account's session: %v", err)
	}
	if err := s.EndSession(ctx, ann.ID, "old"); err != nil || list(ann) != "new" {
		t.Errorf("end: %v, left %q", err, list(ann))
	}
	if err := s.EndSession(ctx, ann.ID, "old"); !errors.Is(err, ErrNotFound) {
		t.Errorf("ended twice: %v", err)
	}
}

// An administrator's reset leaves no session, also when the user sets a new
// password at the same moment and gets another token for theirs; and neither
// fails because others sign in or out then, or old sessions are deleted.
func TestNewTokenRacesReset(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "bob", Role: "user", PasswordHash: "pw"})
	ann := newUser(t, s, &User{Username: "ann", Role: "user", PasswordHash: "pw"})
	changed := 0
	for i := range rounds() {
		if err := s.SetPassword(ctx, u.ID, "pw", false, "", ""); err != nil {
			t.Fatal(err)
		}
		id := func(what string) string { return fmt.Sprintf("%s%d", what, i) }
		if err := s.CreateSession(ctx, newSession(id("own"), u.ID), SessionFor{PasswordHash: "pw"}); err != nil {
			t.Fatal(err)
		}
		errs := at(
			func() error {
				err := s.ChangePassword(ctx, u.ID, "pw", "new", id("own"), id("renewed"))
				if errors.Is(err, ErrUserChanged) {
					return nil
				}
				changed++
				return err
			},
			func() error { return s.SetPassword(ctx, u.ID, "reset", true, "", "") },
			func() error { return s.PurgeSessions(ctx, time.Now().Unix(), 0) },
			func() error {
				return s.CreateSession(ctx, newSession(id("ann"), ann.ID), SessionFor{PasswordHash: "pw"})
			},
		)
		// The sign-in and the purge can be told to try again.
		if errs[0] != nil || errs[1] != nil {
			t.Fatalf("round %d: %v", i, errs)
		}
		if sessionLeft(s, id("own")) || sessionLeft(s, id("renewed")) || reloadUser(t, s, u.ID).PasswordHash != "reset" {
			t.Fatalf("round %d: a session outlived the reset", i)
		}
	}
	t.Logf("%d changes before the reset", changed)
}

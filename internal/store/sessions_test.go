package store_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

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
				// As the administrator's reset and disable do: the write,
				// then the account's sessions end.
				var err error
				if i%2 == 0 {
					err = s.SetPassword(ctx, u.ID, fmt.Sprintf("pw%d", i+1), true)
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
				if err != nil {
					return err
				}
				return s.DeleteUserSessions(ctx, u.ID, "")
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
			if err := s.SetPassword(ctx, u.ID, fmt.Sprintf("pw%d", i+1), false); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// New recovery codes are written only while 2FA is on with the secret the
// caller saw.
func TestReplaceRecoveryCodesNeeds2FA(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "bob", Role: "user"})
	if err := s.ReplaceRecoveryCodes(ctx, u.ID, "s1", []string{"c1"}); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("without 2FA: %v", err)
	}
	if err := s.SetPendingTOTP(ctx, u.ID, "s1"); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceRecoveryCodes(ctx, u.ID, "s1", []string{"c1"}); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("during enrolment: %v", err)
	}
	if err := s.EnableTOTP(ctx, u.ID, "s1", 5, []string{"c1", "c2"}); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceRecoveryCodes(ctx, u.ID, "other", []string{"c3"}); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("another secret: %v", err)
	}
	if err := s.ReplaceRecoveryCodes(ctx, u.ID, "", []string{"c3"}); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("no secret: %v", err)
	}
	if err := s.ReplaceRecoveryCodes(ctx, u.ID, "s1", []string{"c3", "c4", "c5"}); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.CountRecoveryCodes(ctx, u.ID); n != 3 {
		t.Fatalf("%d codes", n)
	}
	// An administrator resets 2FA while new codes are made.
	if err := s.ResetTOTP(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceRecoveryCodes(ctx, u.ID, "s1", []string{"c6"}); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("after a reset: %v", err)
	}
	if n, _ := s.CountRecoveryCodes(ctx, u.ID); n != 0 {
		t.Fatalf("%d codes after a reset", n)
	}
	if err := s.ReplaceRecoveryCodes(ctx, "missing", "s1", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted account: %v", err)
	}
}

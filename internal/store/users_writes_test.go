package store_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
)

func newUser(t *testing.T, s *Store, u *User) *User {
	t.Helper()
	if u.ClientQuota == 0 {
		u.ClientQuota = -1
	}
	if err := s.CreateUser(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	return u
}

func reloadUser(t *testing.T, s *Store, id string) *User {
	t.Helper()
	u, err := s.GetUser(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// adminChange stands for an administrator's change made while a request of
// the account's own user is in flight.
func adminChange(t *testing.T, s *Store, u *User) {
	t.Helper()
	cur := reloadUser(t, s, u.ID)
	cur.Role, cur.Disabled, cur.PasswordHash, cur.MustChangePassword = "viewer", true, "admin-reset", true
	if err := s.UpdateUser(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
}

func checkAdminChangeKept(t *testing.T, s *Store, id string) {
	t.Helper()
	got := reloadUser(t, s, id)
	if got.Role != "viewer" || !got.Disabled || got.PasswordHash != "admin-reset" || !got.MustChangePassword {
		t.Fatalf("administrator's change undone: role %s disabled %t password %q must change %t", got.Role, got.Disabled, got.PasswordHash, got.MustChangePassword)
	}
}

// A profile save writes the profile fields only: what an administrator
// changed meanwhile stays.
func TestUpdateProfileWritesProfileOnly(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	m := newUser(t, s, &User{Username: "mallory", Email: "m@example.test", EmailVerified: true, Role: "admin", PasswordHash: "old"})
	adminChange(t, s, m)
	if _, _, err := s.UpdateProfile(ctx, m.ID, ProfileChange{DisplayName: "Mallory", Language: "de"}); err != nil {
		t.Fatal(err)
	}
	checkAdminChangeKept(t, s, m.ID)
	got := reloadUser(t, s, m.ID)
	if got.DisplayName != "Mallory" || got.Language != "de" || got.Email != "m@example.test" || !got.EmailVerified {
		t.Fatalf("profile: %+v", got)
	}

	// An address change goes from the address the user saw, and is
	// unconfirmed.
	if _, _, err := s.UpdateProfile(ctx, m.ID, ProfileChange{DisplayName: "M", SetEmail: true, OldEmail: "m@example.test", Email: "m2@example.test"}); err != nil {
		t.Fatal(err)
	}
	if got := reloadUser(t, s, m.ID); got.Email != "m2@example.test" || got.EmailVerified || got.DisplayName != "M" {
		t.Fatalf("address change: %q verified %t", got.Email, got.EmailVerified)
	}
	checkAdminChangeKept(t, s, m.ID)
	// The administrator changed the address since: the user's change is
	// refused and writes nothing.
	if _, _, err := s.UpdateProfile(ctx, m.ID, ProfileChange{DisplayName: "X", SetEmail: true, OldEmail: "m@example.test", Email: "m3@example.test"}); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("change from an old address: %v", err)
	}
	if got := reloadUser(t, s, m.ID); got.Email != "m2@example.test" || got.DisplayName != "M" {
		t.Fatalf("refused change wrote: %q %q", got.Email, got.DisplayName)
	}
	// Another account's address is refused.
	newUser(t, s, &User{Username: "alice", Email: "alice@example.test", Role: "user"})
	if _, _, err := s.UpdateProfile(ctx, m.ID, ProfileChange{SetEmail: true, OldEmail: "m2@example.test", Email: "alice@example.test"}); !errors.Is(err, ErrEmailInUse) {
		t.Fatalf("another account's address: %v", err)
	}
	if _, _, err := s.UpdateProfile(ctx, "missing", ProfileChange{DisplayName: "x"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted account: %v", err)
	}
}

// A password change goes through only from the password that was checked.
func TestChangePasswordComparesOldHash(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	m := newUser(t, s, &User{Username: "mallory", Role: "admin", PasswordHash: "old"})
	adminChange(t, s, m)
	if err := s.ChangePassword(ctx, m.ID, "old", "mine", "", ""); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("change from a reset password: %v", err)
	}
	checkAdminChangeKept(t, s, m.ID)
	if err := s.ChangePassword(ctx, m.ID, "admin-reset", "mine", "", ""); err != nil {
		t.Fatal(err)
	}
	if got := reloadUser(t, s, m.ID); got.PasswordHash != "mine" || got.MustChangePassword || got.Role != "viewer" || !got.Disabled {
		t.Fatalf("after change: %+v", got)
	}
	// Accounts without a password.
	sso := newUser(t, s, &User{Username: "sso", Role: "user"})
	if err := s.ChangePassword(ctx, sso.ID, "", "first", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.ChangePassword(ctx, "missing", "", "x", "", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted account: %v", err)
	}
}

func TestSetPasswordWritesPasswordOnly(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "bob", Role: "operator", PasswordHash: "old", Disabled: true})
	if err := s.SetPassword(ctx, u.ID, "new", true, "", ""); err != nil {
		t.Fatal(err)
	}
	if got := reloadUser(t, s, u.ID); got.PasswordHash != "new" || !got.MustChangePassword || !got.Disabled || got.Role != "operator" {
		t.Fatalf("after set: %+v", got)
	}
	// The same values again are no error (MySQL counts changed rows only).
	if err := s.SetPassword(ctx, u.ID, "new", true, "", ""); err != nil {
		t.Fatalf("same password again: %v", err)
	}
	if err := s.SetPassword(ctx, "missing", "x", false, "", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted account: %v", err)
	}
}

// A role sync changes the role only from the role it read, and only on an
// enabled account.
func TestSetUserRoleComparesRoleAndDisabled(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "eve", Role: "viewer", PasswordHash: "pw"})
	if err := s.SetUserRole(ctx, u.ID, "viewer", "operator"); err != nil {
		t.Fatal(err)
	}
	if got := reloadUser(t, s, u.ID); got.Role != "operator" || got.PasswordHash != "pw" {
		t.Fatalf("after sync: %+v", got)
	}
	if err := s.SetUserRole(ctx, u.ID, "viewer", "admin"); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("sync from a role the account no longer has: %v", err)
	}
	cur := reloadUser(t, s, u.ID)
	cur.Disabled = true
	if err := s.UpdateUser(ctx, cur); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserRole(ctx, u.ID, "operator", "admin"); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("sync on a disabled account: %v", err)
	}
	if got := reloadUser(t, s, u.ID); got.Role != "operator" || !got.Disabled {
		t.Fatalf("refused sync wrote: %+v", got)
	}
	if err := s.SetUserRole(ctx, "missing", "viewer", "admin"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted account: %v", err)
	}
	if _, _, err := s.SyncUserGroups(ctx, u.ID, nil); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("group sync on a disabled account: %v", err)
	}
	if _, _, err := s.SyncUserGroups(ctx, "missing", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("group sync on a deleted account: %v", err)
	}
}

// Linking by email address checks the address, its confirmation and the
// account again when it links.
func TestLinkSSOIdentityByEmailRechecks(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	jo := newUser(t, s, &User{Username: "jo", Email: "jo@example.test", EmailVerified: true, Role: "operator"})
	link := func(sub string) error {
		return s.LinkSSOIdentityByEmail(ctx, &SSOIdentity{Provider: "corp", Subject: sub, UserID: jo.ID, Email: "jo@example.test"}, "jo@example.test")
	}
	for _, c := range []struct {
		what   string
		change func(u *User)
	}{
		{"confirmation withdrawn", func(u *User) { u.EmailVerified = false }},
		{"account disabled", func(u *User) { u.Disabled = true }},
		{"address changed", func(u *User) { u.Email = "other@example.test" }},
	} {
		cur := reloadUser(t, s, jo.ID)
		c.change(cur)
		if err := s.UpdateUser(ctx, cur); err != nil {
			t.Fatal(err)
		}
		if err := link("sub-" + c.what); !errors.Is(err, ErrUserChanged) {
			t.Errorf("%s: %v", c.what, err)
		}
		if ids, _ := s.ListSSOIdentities(ctx, jo.ID); len(ids) != 0 {
			t.Fatalf("%s: linked %v", c.what, ids)
		}
		cur = reloadUser(t, s, jo.ID)
		cur.Email, cur.EmailVerified, cur.Disabled = "jo@example.test", true, false
		if err := s.UpdateUser(ctx, cur); err != nil {
			t.Fatal(err)
		}
	}
	if err := link("sub-1"); err != nil {
		t.Fatal(err)
	}
	if err := s.LinkSSOIdentity(ctx, &SSOIdentity{Provider: "corp", Subject: "sub-x", UserID: "missing"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("link to a missing account: %v", err)
	}
}

// Both spellings of an internationalized domain are one mailbox: the
// address is unique across them, and lookups find either.
func TestEmailUniqueAcrossDomainSpellings(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "jo", Email: "jo@bücher.example", Role: "user"})
	if err := s.CreateUser(ctx, &User{Username: "jo2", Email: "jo@xn--bcher-kva.example", Role: "user"}); !errors.Is(err, ErrEmailInUse) {
		t.Fatalf("other spelling of a used address: %v", err)
	}
	other := newUser(t, s, &User{Username: "al", Email: "al@xn--bcher-kva.example", Role: "user"})
	if _, _, err := s.UpdateProfile(ctx, other.ID, ProfileChange{SetEmail: true, OldEmail: other.Email, Email: "jo@bücher.example"}); !errors.Is(err, ErrEmailInUse) {
		t.Fatalf("profile change to the other spelling: %v", err)
	}
	for _, addr := range []string{"jo@bücher.example", "jo@xn--bcher-kva.example"} {
		if inUse, err := s.EmailInUse(ctx, addr, ""); err != nil || !inUse {
			t.Errorf("EmailInUse(%q) = %t, %v", addr, inUse, err)
		}
		if inUse, err := s.EmailInUse(ctx, addr, u.ID); err != nil || inUse {
			t.Errorf("EmailInUse(%q, own account) = %t, %v", addr, inUse, err)
		}
		if us, err := s.FindUsersByEmail(ctx, addr); err != nil || len(us) != 1 || us[0].ID != u.ID {
			t.Errorf("FindUsersByEmail(%q) = %v, %v", addr, us, err)
		}
	}
	// Other addresses are not matched.
	if us, _ := s.FindUsersByEmail(ctx, "jo@bucher.example"); len(us) != 0 {
		t.Fatalf("ASCII look-alike matched: %v", us)
	}
}

// A link made while the account is deleted either fails or is deleted with
// it: no identity is left that points at a deleted account.
func TestLinkSSOIdentityDuringDelete(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	for i := range rounds() {
		u := newUser(t, s, &User{Username: fmt.Sprintf("u%d", i), Email: fmt.Sprintf("u%d@example.test", i), EmailVerified: true, Role: "user"})
		sub := fmt.Sprintf("sub-%d", i)
		errs := at(
			func() error { _, err := s.DeleteUser(ctx, u.ID); return err },
			func() error {
				return s.LinkSSOIdentityByEmail(ctx, &SSOIdentity{Provider: "corp", Subject: sub, UserID: u.ID, Email: u.Email}, u.Email)
			},
		)
		if errs[0] != nil {
			t.Fatalf("round %d: delete: %v", i, errs[0])
		}
		if errs[1] != nil && !errors.Is(errs[1], ErrNotFound) {
			t.Fatalf("round %d: link: %v", i, errs[1])
		}
		if l, err := s.GetSSOIdentity(ctx, "corp", sub); err == nil {
			t.Fatalf("round %d: identity of a deleted account left: %+v", i, l)
		}
	}
}

// Whatever puts an account into groups puts it into those that exist, and
// says which.
func TestDeletedGroupsHaveNoMembers(t *testing.T) {
	ctx := t.Context()
	s := open(t)
	var ids []string
	for _, n := range []string{"a", "b"} {
		g := &Group{Name: n, ClientQuota: -1}
		if err := s.CreateGroup(ctx, g); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, g.ID)
	}
	if _, err := s.DeleteGroup(ctx, ids[1]); err != nil {
		t.Fatal(err)
	}
	groups, want := []string{ids[1], "", ids[0], ids[0], "x"}, ids[:1]
	is := func(what, id string, said []string, err error) {
		t.Helper()
		if err != nil || !slices.Equal(said, want) {
			t.Errorf("%s: says %v, %v", what, said, err)
		}
		if got, err := s.UserGroupIDs(ctx, id); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: %v, %v", what, got, err)
		}
	}
	u := &User{Username: "u", Role: "user"}
	joined, err := s.CreateMember(ctx, u, groups)
	is("a new account", u.ID, joined, err)
	v := &User{Username: "v", Role: "user"}
	joined, err = s.CreateSSOUser(ctx, v, &SSOIdentity{Provider: "corp", Subject: "v"}, groups)
	is("a new account of single sign-on", v.ID, joined, err)
	if err := s.SetUserGroups(ctx, u.ID, nil); err != nil {
		t.Fatal(err)
	}
	before, after, err := s.SyncUserGroups(ctx, u.ID, groups)
	is("a sign-in", u.ID, after, err)
	if len(before) > 0 {
		t.Errorf("before: %v", before)
	}
	if err := s.SetUserGroups(ctx, u.ID, groups); err != nil {
		t.Fatal(err)
	}
	is("the groups set", u.ID, want, nil)
}

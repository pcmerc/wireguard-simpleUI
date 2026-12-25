package store_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
)

func newGroups(t *testing.T, s *Store, names ...string) []*Group {
	t.Helper()
	var out []*Group
	for _, n := range names {
		g := &Group{Name: n, ClientQuota: -1}
		if err := s.CreateGroup(context.Background(), g); err != nil {
			t.Fatal(err)
		}
		out = append(out, g)
	}
	return out
}

func userGroups(t *testing.T, s *Store, id string) []string {
	t.Helper()
	ids, err := s.UserGroupIDs(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return ids
}

func sorted(ids ...string) []string {
	out := slices.Clone(ids)
	slices.Sort(out)
	return out
}

// A user form saves what the administrator changed and nothing else: what
// someone else changed since the form was opened (another administrator,
// the account's own user, a sign-in's group sync) stays.
func TestUpdateUserFormKeepsOtherChanges(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	g := newGroups(t, s, "one", "two", "three")
	u := newUser(t, s, &User{Username: "bob", Email: "bob@example.test", Role: "operator", PasswordHash: "pw", Language: "fr"})
	if err := s.SetUserGroups(ctx, u.ID, []string{g[0].ID}); err != nil {
		t.Fatal(err)
	}
	shown := FormFields(reloadUser(t, s, u.ID), []string{g[0].ID})

	// Meanwhile another administrator disables the account, its user
	// changes their name, and a sign-in adds it to a group.
	cur := reloadUser(t, s, u.ID)
	cur.Disabled = true
	if err := s.UpdateUser(ctx, cur); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateProfile(ctx, u.ID, ProfileChange{DisplayName: "Bobby", Language: "fr"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserGroups(ctx, u.ID, []string{g[0].ID, g[2].ID}); err != nil {
		t.Fatal(err)
	}

	// The stale form changes the role and checks a group.
	want := shown
	want.Role = "viewer"
	want.Groups = []string{g[0].ID, g[1].ID}
	before, after, groups, err := s.UpdateUserForm(ctx, u.ID, shown, want)
	if err != nil {
		t.Fatal(err)
	}
	got := reloadUser(t, s, u.ID)
	if !got.Disabled || got.DisplayName != "Bobby" || got.Role != "viewer" || got.PasswordHash != "pw" || got.Language != "fr" {
		t.Fatalf("after save: %+v", got)
	}
	if !before.Disabled || before.Role != "operator" || after.Role != "viewer" || !after.Disabled {
		t.Fatalf("before %+v after %+v", before, after)
	}
	if w := sorted(g[0].ID, g[1].ID, g[2].ID); !slices.Equal(groups, w) || !slices.Equal(userGroups(t, s, u.ID), w) {
		t.Fatalf("groups %v, stored %v, want %v", groups, userGroups(t, s, u.ID), w)
	}

	// Unchecking a group leaves it only; a group someone else left
	// meanwhile is no error.
	shown = FormFields(got, userGroups(t, s, u.ID))
	if err := s.SetUserGroups(ctx, u.ID, []string{g[0].ID, g[2].ID}); err != nil {
		t.Fatal(err)
	}
	want = shown
	want.Groups = []string{g[2].ID}
	if _, _, _, err := s.UpdateUserForm(ctx, u.ID, shown, want); err != nil {
		t.Fatal(err)
	}
	if ids := userGroups(t, s, u.ID); !slices.Equal(ids, []string{g[2].ID}) {
		t.Fatalf("after unchecking: %v", ids)
	}

	// A group deleted meanwhile is not joined.
	shown = FormFields(reloadUser(t, s, u.ID), userGroups(t, s, u.ID))
	if _, err := s.DeleteGroup(ctx, g[1].ID); err != nil {
		t.Fatal(err)
	}
	want = shown
	want.Groups = []string{g[1].ID, g[2].ID}
	if _, _, groups, err := s.UpdateUserForm(ctx, u.ID, shown, want); err != nil || !slices.Equal(groups, []string{g[2].ID}) {
		t.Fatalf("deleted group: %v %v", groups, err)
	}
}

// A field the form and someone else both changed, to different values,
// refuses the save, which then writes nothing; to the same value it is no
// conflict.
func TestUpdateUserFormRefusesBothChanged(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	g := newGroups(t, s, "one")
	u := newUser(t, s, &User{Username: "bob", Email: "bob@example.test", Role: "operator"})
	for _, c := range []struct {
		field  string
		named  string
		mine   func(f *UserFields)
		theirs func(u *User)
	}{
		{"username", "username", func(f *UserFields) { f.Username = "rob" }, func(u *User) { u.Username = "robert" }},
		{"email", "email", func(f *UserFields) { f.Email = "rob@example.test" }, func(u *User) { u.Email = "robert@example.test" }},
		{"confirmation", "email", func(f *UserFields) { f.Email = "rob@example.test" }, func(u *User) { u.EmailVerified = true }},
		{"name", "display_name", func(f *UserFields) { f.DisplayName = "Rob" }, func(u *User) { u.DisplayName = "Robert" }},
		{"role", "role", func(f *UserFields) { f.Role = "viewer" }, func(u *User) { u.Role = "user" }},
		{"quota", "client_quota", func(f *UserFields) { f.ClientQuota = 3 }, func(u *User) { u.ClientQuota = 5 }},
	} {
		base := reloadUser(t, s, u.ID)
		shown := FormFields(base, nil)
		other := *base
		c.theirs(&other)
		if err := s.UpdateUser(ctx, &other); err != nil {
			t.Fatal(err)
		}
		stored := FormFields(reloadUser(t, s, u.ID), nil)
		want := shown
		want.Groups = []string{g[0].ID}
		c.mine(&want)
		_, _, _, err := s.UpdateUserForm(ctx, u.ID, shown, want)
		var ce *ChangedError
		if !errors.Is(err, ErrUserChanged) || !errors.As(err, &ce) || !slices.Equal(ce.Fields, []string{c.named}) {
			t.Fatalf("%s changed by both: %v", c.field, err)
		}
		if got := FormFields(reloadUser(t, s, u.ID), userGroups(t, s, u.ID)); !reflect.DeepEqual(got, stored) {
			t.Fatalf("%s: refused save wrote: %+v, want %+v", c.field, got, stored)
		}
		// Back to the start for the next field.
		if err := s.UpdateUser(ctx, base); err != nil {
			t.Fatal(err)
		}
	}

	// Both to the same value: saved.
	base := reloadUser(t, s, u.ID)
	shown := FormFields(base, nil)
	other := *base
	other.ClientQuota, other.Disabled = 7, true
	if err := s.UpdateUser(ctx, &other); err != nil {
		t.Fatal(err)
	}
	want := shown
	want.ClientQuota, want.Disabled, want.DisplayName = 7, true, "Rob"
	if _, _, _, err := s.UpdateUserForm(ctx, u.ID, shown, want); err != nil {
		t.Fatalf("same change by both: %v", err)
	}
	if got := reloadUser(t, s, u.ID); got.ClientQuota != 7 || !got.Disabled || got.DisplayName != "Rob" {
		t.Fatalf("after same change: %+v", got)
	}
}

// The other errors of a user form save.
func TestUpdateUserFormErrors(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "bob", Email: "bob@example.test", Role: "operator"})
	newUser(t, s, &User{Username: "alice", Email: "alice@example.test", Role: "user"})
	shown := FormFields(u, nil)
	for _, c := range []struct {
		what   string
		change func(f *UserFields)
		err    error
	}{
		{"another account's address", func(f *UserFields) { f.Email = "alice@example.test" }, ErrEmailInUse},
		{"another account's username", func(f *UserFields) { f.Username = "alice" }, ErrConflict},
	} {
		want := shown
		want.DisplayName = "Bob"
		c.change(&want)
		if _, _, _, err := s.UpdateUserForm(ctx, u.ID, shown, want); !errors.Is(err, c.err) {
			t.Errorf("%s: %v", c.what, err)
		}
		if got := reloadUser(t, s, u.ID); got.DisplayName != "" {
			t.Errorf("%s: refused save wrote", c.what)
		}
	}
	if _, _, _, err := s.UpdateUserForm(ctx, "missing", shown, shown); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted account: %v", err)
	}
}

func newToken(t *testing.T, s *Store, userID, hash string) {
	t.Helper()
	u, err := s.GetUser(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	purpose := TokenReset
	if u.PasswordHash == "" {
		purpose = TokenInvite
	}
	if err := s.CreateAccountToken(context.Background(), &AccountToken{TokenHash: hash, UserID: userID, Purpose: purpose, ExpiresAt: 1 << 40},
		LinkFor{Email: u.Email}); err != nil {
		t.Fatal(err)
	}
}

// newTokenUnchecked stores a link as one stored before CreateAccountToken
// checked the account.
func newTokenUnchecked(t *testing.T, s *Store, userID, hash string) {
	t.Helper()
	if err := s.ImportAccountToken(context.Background(), &AccountToken{TokenHash: hash, UserID: userID, Purpose: TokenReset, ExpiresAt: 1 << 40}); err != nil {
		t.Fatal(err)
	}
}

func tokenLeft(s *Store, hash string) bool {
	_, err := s.GetAccountToken(context.Background(), hash, time.Now().Unix())
	return err == nil
}

// A new address, or a new password from any source, revokes the account's
// pending links in the same transaction.
func TestAddressAndPasswordChangesRevokeLinks(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "bob", Email: "bob@example.test", Role: "operator", PasswordHash: "pw"})
	for _, c := range []struct {
		what   string
		change func() error
		revoke bool
	}{
		{"name only (form)", func() error {
			shown := FormFields(reloadUser(t, s, u.ID), nil)
			want := shown
			want.DisplayName = "Bob"
			_, _, _, err := s.UpdateUserForm(ctx, u.ID, shown, want)
			return err
		}, false},
		{"address (form)", func() error {
			shown := FormFields(reloadUser(t, s, u.ID), nil)
			want := shown
			want.Email = "bob2@example.test"
			_, _, _, err := s.UpdateUserForm(ctx, u.ID, shown, want)
			return err
		}, true},
		{"name only (profile)", func() error {
			return s.UpdateProfile(ctx, u.ID, ProfileChange{DisplayName: "B"})
		}, false},
		{"address (profile)", func() error {
			cur := reloadUser(t, s, u.ID)
			return s.UpdateProfile(ctx, u.ID, ProfileChange{SetEmail: true, OldEmail: cur.Email, Email: "bob3@example.test"})
		}, true},
		{"password change", func() error {
			return s.ChangePassword(ctx, u.ID, reloadUser(t, s, u.ID).PasswordHash, "changed", "", "")
		}, true},
		{"password reset", func() error { return s.SetPassword(ctx, u.ID, "reset", true, "", "") }, true},
		{"enabled unchanged (form)", func() error {
			shown := FormFields(reloadUser(t, s, u.ID), nil)
			want := shown
			want.Disabled = false
			_, _, _, err := s.UpdateUserForm(ctx, u.ID, shown, want)
			return err
		}, false},
		{"disable (form)", func() error {
			shown := FormFields(reloadUser(t, s, u.ID), nil)
			want := shown
			want.Disabled = true
			_, _, _, err := s.UpdateUserForm(ctx, u.ID, shown, want)
			return err
		}, true},
		{"enable (form)", func() error {
			// A link left from before an upgrade, of a disabled account.
			newTokenUnchecked(t, s, u.ID, "h-enable (form)")
			shown := FormFields(reloadUser(t, s, u.ID), nil)
			want := shown
			want.Disabled = false
			_, _, _, err := s.UpdateUserForm(ctx, u.ID, shown, want)
			return err
		}, true},
	} {
		if !reloadUser(t, s, u.ID).Disabled {
			newToken(t, s, u.ID, "h-"+c.what)
		}
		if err := c.change(); err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		if left := tokenLeft(s, "h-"+c.what); left == c.revoke {
			t.Errorf("%s: link left %t", c.what, left)
		}
	}
}

// A link sets the password only while it is still unused and unrevoked: an
// administrator's reset made while it was in use is not overwritten.
func TestSetPasswordWithToken(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "bob", Role: "operator", PasswordHash: "pw", MustChangePassword: true})
	other := newUser(t, s, &User{Username: "eve", Role: "operator", PasswordHash: "eve"})

	newToken(t, s, u.ID, "h1")
	if err := s.SetPassword(ctx, u.ID, "admin-reset", true, "", ""); err != nil {
		t.Fatal(err)
	}
	if set, err := s.SetPasswordWithToken(ctx, "h1", u.ID, "from-link", time.Now().Unix()); err != nil || set {
		t.Fatalf("revoked link: %t %v", set, err)
	}
	if got := reloadUser(t, s, u.ID); got.PasswordHash != "admin-reset" || !got.MustChangePassword {
		t.Fatalf("revoked link wrote: %+v", got)
	}

	newToken(t, s, u.ID, "h2")
	if set, err := s.SetPasswordWithToken(ctx, "h2", other.ID, "x", time.Now().Unix()); err != nil || set {
		t.Fatalf("another account's link: %t %v", set, err)
	}
	if set, err := s.SetPasswordWithToken(ctx, "h2", u.ID, "x", 1<<41); err != nil || set {
		t.Fatalf("expired link: %t %v", set, err)
	}
	if set, err := s.SetPasswordWithToken(ctx, "h2", u.ID, "from-link", time.Now().Unix()); err != nil || !set {
		t.Fatalf("link: %t %v", set, err)
	}
	if got := reloadUser(t, s, u.ID); got.PasswordHash != "from-link" || got.MustChangePassword {
		t.Fatalf("after link: %+v", got)
	}
	if got := reloadUser(t, s, other.ID); got.PasswordHash != "eve" {
		t.Fatalf("other account: %+v", got)
	}
	if set, err := s.SetPasswordWithToken(ctx, "h2", u.ID, "again", time.Now().Unix()); err != nil || set {
		t.Fatalf("used link: %t %v", set, err)
	}

	// Not for a disabled account, even with a link left from before the
	// disable (UpdateUserForm deletes them; UpdateUser does not).
	newToken(t, s, u.ID, "h3")
	dis := reloadUser(t, s, u.ID)
	dis.Disabled = true
	if err := s.UpdateUser(ctx, dis); err != nil {
		t.Fatal(err)
	}
	if set, err := s.SetPasswordWithToken(ctx, "h3", u.ID, "disabled", 10); err != nil || set {
		t.Fatalf("disabled account: %t %v", set, err)
	}
	if got := reloadUser(t, s, u.ID); got.PasswordHash != "from-link" {
		t.Fatalf("disabled account written: %+v", got)
	}
	dis.Disabled = false
	if err := s.UpdateUser(ctx, dis); err != nil {
		t.Fatal(err)
	}
	if !tokenLeft(s, "h3") {
		t.Fatal("a refused link was used up")
	}

	// At the same time as a reset: either the link is used before the reset
	// (and the reset wins), or it is refused.
	for i := range rounds() {
		hash := fmt.Sprintf("r%d", i)
		newToken(t, s, u.ID, hash)
		errs := at(
			func() error { return s.SetPassword(ctx, u.ID, "admin-reset", true, "", "") },
			func() error {
				_, err := s.SetPasswordWithToken(ctx, hash, u.ID, "from-link", time.Now().Unix())
				return err
			},
		)
		if errs[0] != nil || errs[1] != nil {
			t.Fatalf("round %d: %v", i, errs)
		}
		if got := reloadUser(t, s, u.ID); got.PasswordHash != "admin-reset" || !got.MustChangePassword {
			t.Fatalf("round %d: link overwrote the reset: %+v", i, got)
		}
	}
}

// The last enabled administrator cannot be demoted, disabled or deleted,
// by any path.
func TestLastAdminKept(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	a1 := newUser(t, s, &User{Username: "a1", Role: "admin"})
	a2 := newUser(t, s, &User{Username: "a2", Role: "admin"})
	newUser(t, s, &User{Username: "off", Role: "admin", Disabled: true})
	op := newUser(t, s, &User{Username: "op", Role: "operator"})

	demote := func(id string) error {
		shown := FormFields(reloadUser(t, s, id), nil)
		want := shown
		want.Role = "operator"
		_, _, _, err := s.UpdateUserForm(ctx, id, shown, want)
		return err
	}
	disable := func(id string) error {
		shown := FormFields(reloadUser(t, s, id), nil)
		want := shown
		want.Disabled = true
		_, _, _, err := s.UpdateUserForm(ctx, id, shown, want)
		return err
	}
	if err := demote(a1.ID); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what string
		do   func() error
	}{
		{"form demotion", func() error { return demote(a2.ID) }},
		{"form disable", func() error { return disable(a2.ID) }},
		{"role sync", func() error { return s.SetUserRole(ctx, a2.ID, "admin", "viewer") }},
		{"deletion", func() error { _, err := s.DeleteUser(ctx, a2.ID); return err }},
	} {
		if err := c.do(); !errors.Is(err, ErrLastAdmin) {
			t.Errorf("%s: %v", c.what, err)
		}
		if got := reloadUser(t, s, a2.ID); got.Role != "admin" || got.Disabled {
			t.Errorf("%s: wrote %+v", c.what, got)
		}
	}
	// Other accounts are not held by it.
	if err := s.SetUserRole(ctx, op.ID, "operator", "viewer"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteUser(ctx, op.ID); err != nil {
		t.Fatal(err)
	}

	// Two administrators demoting, disabling or deleting each other at the
	// same time: one of them stays.
	if err := s.SetUserRole(ctx, a1.ID, "operator", "admin"); err != nil {
		t.Fatal(err)
	}
	ways := []func(id string) error{
		demote,
		disable,
		func(id string) error { return s.SetUserRole(ctx, id, "admin", "viewer") },
		func(id string) error { _, err := s.DeleteUser(ctx, id); return err },
	}
	for i := range rounds() {
		x, y := ways[i%len(ways)], ways[(i/len(ways))%len(ways)]
		errs := at(func() error { return x(a1.ID) }, func() error { return y(a2.ID) })
		n, err := s.CountActiveAdmins(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatalf("round %d: %d enabled administrators left (%v)", i, n, errs)
		}
		refused := 0
		for _, err := range errs {
			if errors.Is(err, ErrLastAdmin) {
				refused++
			} else if err != nil {
				t.Fatalf("round %d: %v", i, err)
			}
		}
		if refused != 1 {
			t.Fatalf("round %d: %d refused", i, refused)
		}
		// Two enabled administrators again.
		for _, a := range []*User{a1, a2} {
			cur, err := s.GetUser(ctx, a.ID)
			if errors.Is(err, ErrNotFound) {
				*a = User{Username: a.Username, Role: "admin"}
				newUser(t, s, a)
				continue
			} else if err != nil {
				t.Fatal(err)
			}
			cur.Role, cur.Disabled = "admin", false
			if err := s.UpdateUser(ctx, cur); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// 2FA enrolment writes only over the enrolment it started: an
// administrator's reset, or another enrolment, made meanwhile stays.
func TestTOTPEnrolmentConditional(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "bob", Role: "operator"})
	if err := s.SetPendingTOTP(ctx, u.ID, "s1"); err != nil {
		t.Fatal(err)
	}
	// An administrator resets 2FA while the code is checked.
	if err := s.Reset2FA(ctx, u.ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnableTOTP(ctx, u.ID, "s1", 5, []string{"c1"}, ""); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("enrolment over a reset: %v", err)
	}
	if got := reloadUser(t, s, u.ID); got.TOTPEnabled || got.TOTPSecret != "" {
		t.Fatalf("enrolment undid the reset: %+v", got)
	}
	if _, err := s.EnableTOTP(ctx, u.ID, "", 5, nil, ""); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("enrolment without a secret: %v", err)
	}

	// Another enrolment started meanwhile.
	if err := s.SetPendingTOTP(ctx, u.ID, "s1"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPendingTOTP(ctx, u.ID, "s2"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnableTOTP(ctx, u.ID, "s1", 5, []string{"c1"}, ""); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("enrolment of a replaced secret: %v", err)
	}
	if _, err := s.EnableTOTP(ctx, u.ID, "s2", 7, []string{"c1", "c2"}, ""); err != nil {
		t.Fatal(err)
	}
	got := reloadUser(t, s, u.ID)
	if !got.TOTPEnabled || got.TOTPSecret != "s2" || got.TOTPLastStep != 7 {
		t.Fatalf("after enrolment: %+v", got)
	}
	if n, _ := s.CountRecoveryCodes(ctx, u.ID); n != 2 {
		t.Fatalf("recovery codes: %d", n)
	}
	// Opening the enrolment page again does not undo it, nor does a second
	// confirmation.
	if err := s.SetPendingTOTP(ctx, u.ID, "s3"); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("new enrolment over an enabled one: %v", err)
	}
	if _, err := s.EnableTOTP(ctx, u.ID, "s2", 8, nil, ""); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("second confirmation: %v", err)
	}
	if got := reloadUser(t, s, u.ID); !got.TOTPEnabled || got.TOTPSecret != "s2" {
		t.Fatalf("after refused writes: %+v", got)
	}
	if n, _ := s.CountRecoveryCodes(ctx, u.ID); n != 2 {
		t.Fatalf("recovery codes after refused writes: %d", n)
	}
	if err := s.Reset2FA(ctx, u.ID, ""); err != nil {
		t.Fatal(err)
	}
	if got := reloadUser(t, s, u.ID); got.TOTPEnabled || got.TOTPSecret != "" {
		t.Fatalf("after reset: %+v", got)
	}
	if n, _ := s.CountRecoveryCodes(ctx, u.ID); n != 0 {
		t.Fatalf("recovery codes after reset: %d", n)
	}
	_, enableErr := s.EnableTOTP(ctx, "missing", "s", 1, nil, "")
	for _, err := range []error{s.SetPendingTOTP(ctx, "missing", "s"), enableErr} {
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("deleted account: %v", err)
		}
	}
}

// A group form saves what the administrator changed, and joins or removes
// only the accounts they checked or unchecked: a membership someone else
// removed meanwhile is not restored, and one someone else added stays.
func TestUpdateGroupFormKeepsOtherChanges(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	g := newGroups(t, s, "one", "two")[0]
	a := newUser(t, s, &User{Username: "a", Role: "user"})
	b := newUser(t, s, &User{Username: "b", Role: "user"})
	c := newUser(t, s, &User{Username: "c", Role: "user"})
	d := newUser(t, s, &User{Username: "d", Role: "user"})
	for _, u := range []*User{a, b} {
		if err := s.SetUserGroups(ctx, u.ID, []string{g.ID}); err != nil {
			t.Fatal(err)
		}
	}
	members, _ := s.GroupMemberIDs(ctx, g.ID)
	shown := GroupFormFields(g, members, nil)

	// Meanwhile b leaves the group, c joins it, and its quota changes.
	if err := s.SetUserGroups(ctx, b.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserGroups(ctx, c.ID, []string{g.ID}); err != nil {
		t.Fatal(err)
	}
	cur, _ := s.GetGroup(ctx, g.ID)
	cur.ClientQuota = 4
	if err := s.UpdateGroup(ctx, cur); err != nil {
		t.Fatal(err)
	}

	// The stale form renames the group and checks d.
	want := shown
	want.Name, want.Members = "first", []string{a.ID, b.ID, d.ID}
	res, err := s.UpdateGroupForm(ctx, g.ID, shown, want)
	if err != nil {
		t.Fatal(err)
	}
	after, saved := res.Group, res.Members
	if after.Name != "first" || after.ClientQuota != 4 {
		t.Fatalf("after save: %+v", after)
	}
	if w := sorted(a.ID, c.ID, d.ID); !slices.Equal(saved, w) {
		t.Fatalf("members %v, want %v", saved, w)
	}
	if got, _ := s.GetGroup(ctx, g.ID); got.Name != "first" || got.ClientQuota != 4 {
		t.Fatalf("stored: %+v", got)
	}

	// Unchecking removes only that account; the account's other groups
	// stay.
	other := newGroups(t, s, "three")[0]
	if err := s.SetUserGroups(ctx, a.ID, []string{g.ID, other.ID}); err != nil {
		t.Fatal(err)
	}
	members, _ = s.GroupMemberIDs(ctx, g.ID)
	shown = GroupFormFields(after, members, nil)
	want = shown
	want.Members = []string{c.ID, d.ID}
	if saved, err := s.UpdateGroupForm(ctx, g.ID, shown, want); err != nil || !slices.Equal(saved.Members, sorted(c.ID, d.ID)) {
		t.Fatalf("unchecking: %v %v", saved, err)
	}
	if ids := userGroups(t, s, a.ID); !slices.Equal(ids, []string{other.ID}) {
		t.Fatalf("other groups of a: %v", ids)
	}

	// A field both changed, to different values, refuses the save.
	g2, _ := s.GetGroup(ctx, g.ID)
	members, _ = s.GroupMemberIDs(ctx, g.ID)
	shown = GroupFormFields(g2, members, nil)
	cur = &Group{ID: g2.ID, Name: g2.Name, Description: "theirs", ClientQuota: g2.ClientQuota}
	if err := s.UpdateGroup(ctx, cur); err != nil {
		t.Fatal(err)
	}
	want = shown
	want.Description, want.Members = "mine", []string{a.ID}
	if _, err := s.UpdateGroupForm(ctx, g.ID, shown, want); !errors.Is(err, ErrGroupChanged) {
		t.Fatalf("both changed: %v", err)
	}
	if m, _ := s.GroupMemberIDs(ctx, g.ID); !slices.Equal(m, sorted(c.ID, d.ID)) {
		t.Fatalf("refused save wrote members: %v", m)
	}
	// A deleted account is not joined; a name in use is refused; a deleted
	// group is not found.
	if _, err := s.DeleteUser(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	shown.Description = "theirs"
	want = shown
	want.Members = append(want.Members, a.ID)
	if saved, err := s.UpdateGroupForm(ctx, g.ID, shown, want); err != nil || !slices.Equal(saved.Members, sorted(c.ID, d.ID)) {
		t.Fatalf("deleted account: %v %v", saved, err)
	}
	want = shown
	want.Name = "two"
	if _, err := s.UpdateGroupForm(ctx, g.ID, shown, want); !errors.Is(err, ErrConflict) {
		t.Fatalf("name in use: %v", err)
	}
	if _, err := s.UpdateGroupForm(ctx, "missing", shown, shown); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted group: %v", err)
	}

	// Created with members in one go; a deleted account is skipped.
	ng := &Group{Name: "new", ClientQuota: -1}
	if err := s.CreateGroupWithMembers(ctx, ng, []string{c.ID, a.ID, c.ID, ""}, GroupAccess{}); err != nil {
		t.Fatal(err)
	}
	if m, _ := s.GroupMemberIDs(ctx, ng.ID); !slices.Equal(m, []string{c.ID}) {
		t.Fatalf("created with members: %v", m)
	}
	if err := s.CreateGroupWithMembers(ctx, &Group{Name: "new", ClientQuota: -1}, nil, GroupAccess{}); !errors.Is(err, ErrConflict) {
		t.Fatalf("name in use at create: %v", err)
	}
}

// Every conflicting field is named, and a form refreshed with the named
// fields as they are now saves the other changes, however often someone
// else keeps changing the named fields.
func TestFormConflictsNamedAndRefreshed(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "bob", Email: "bob@example.test", Role: "operator"})
	shown := FormFields(reloadUser(t, s, u.ID), nil)
	other := reloadUser(t, s, u.ID)
	other.DisplayName, other.ClientQuota = "Theirs", 5
	if err := s.UpdateUser(ctx, other); err != nil {
		t.Fatal(err)
	}
	want := shown
	want.DisplayName, want.ClientQuota, want.Disabled = "Mine", 3, true
	_, _, _, err := s.UpdateUserForm(ctx, u.ID, shown, want)
	var ce *ChangedError
	if !errors.As(err, &ce) || !slices.Equal(ce.Fields, []string{"display_name", "client_quota"}) || !errors.Is(err, ErrUserChanged) {
		t.Fatalf("two conflicts: %v", err)
	}
	now := FormFields(reloadUser(t, s, u.ID), nil)
	shown.Refresh(now, ce.Fields)
	want.Refresh(now, ce.Fields)
	// They keep changing the name.
	other.DisplayName = "Theirs again"
	if err := s.UpdateUser(ctx, other); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.UpdateUserForm(ctx, u.ID, shown, want); err != nil {
		t.Fatalf("refreshed form: %v", err)
	}
	if got := reloadUser(t, s, u.ID); !got.Disabled || got.DisplayName != "Theirs again" || got.ClientQuota != 5 {
		t.Fatalf("after the refreshed save: %+v", got)
	}

	g := newGroups(t, s, "staff")[0]
	gShown := GroupFormFields(g, nil, nil)
	cur, _ := s.GetGroup(ctx, g.ID)
	cur.Name, cur.Description = "theirs", "theirs"
	if err := s.UpdateGroup(ctx, cur); err != nil {
		t.Fatal(err)
	}
	gWant := gShown
	gWant.Name, gWant.Description, gWant.ClientQuota, gWant.Members = "mine", "mine", 4, []string{u.ID}
	_, err = s.UpdateGroupForm(ctx, g.ID, gShown, gWant)
	if !errors.As(err, &ce) || !slices.Equal(ce.Fields, []string{"name", "description"}) || !errors.Is(err, ErrGroupChanged) {
		t.Fatalf("group conflicts: %v", err)
	}
	cur, _ = s.GetGroup(ctx, g.ID)
	gNow := GroupFormFields(cur, nil, nil)
	gShown.Refresh(gNow, ce.Fields)
	gWant.Refresh(gNow, ce.Fields)
	if saved, err := s.UpdateGroupForm(ctx, g.ID, gShown, gWant); err != nil || !slices.Equal(saved.Members, []string{u.ID}) {
		t.Fatalf("refreshed group form: %v %v", saved, err)
	}
	if got, _ := s.GetGroup(ctx, g.ID); got.Name != "theirs" || got.ClientQuota != 4 {
		t.Fatalf("group after the refreshed save: %+v", got)
	}
}

// IDs in shown that are not memberships, and IDs in want that do not
// exist, are ignored, whatever their number: the save stays as quick as one
// that sends only real IDs.
func TestFormIgnoresUnknownIDs(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	gs := newGroups(t, s, "a", "b", "c")
	u := newUser(t, s, &User{Username: "bob", Role: "user"})
	v := newUser(t, s, &User{Username: "eve", Role: "user"})
	if err := s.SetUserGroups(ctx, u.ID, []string{gs[0].ID, gs[1].ID}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserGroups(ctx, v.ID, []string{gs[0].ID}); err != nil {
		t.Fatal(err)
	}
	bogus := make([]string, 100_000)
	for i := range bogus {
		bogus[i] = fmt.Sprintf("x%d", i)
	}
	shown := FormFields(reloadUser(t, s, u.ID), userGroups(t, s, u.ID))
	shown.Groups = append(slices.Clone(shown.Groups), bogus...)
	want := FormFields(reloadUser(t, s, u.ID), nil)
	want.Groups = append([]string{gs[1].ID, gs[2].ID}, bogus[:1000]...)
	start := time.Now()
	if _, _, groups, err := s.UpdateUserForm(ctx, u.ID, shown, want); err != nil || !slices.Equal(groups, sorted(gs[1].ID, gs[2].ID)) {
		t.Fatalf("user form: %v %v", groups, err)
	}
	took := time.Since(start)

	gShown := GroupFormFields(gs[0], []string{u.ID, v.ID}, nil)
	gShown.Members = append(gShown.Members, bogus...)
	gWant := GroupFormFields(gs[0], []string{v.ID}, nil)
	gStart := time.Now()
	if saved, err := s.UpdateGroupForm(ctx, gs[0].ID, gShown, gWant); err != nil || !slices.Equal(saved.Members, []string{v.ID}) {
		t.Fatalf("group form: %v %v", saved, err)
	}
	gTook := time.Since(gStart)
	t.Logf("user form %v, group form %v", took, gTook)
	// One statement per unknown ID took seconds (12 s on PostgreSQL).
	if took > 5*time.Second || gTook > 5*time.Second {
		t.Fatalf("saves with unknown IDs took %v and %v", took, gTook)
	}
	if got := userGroups(t, s, v.ID); !slices.Equal(got, []string{gs[0].ID}) {
		t.Fatalf("other account's groups: %v", got)
	}
}

package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
)

// ErrLastAdmin is returned for a change that would leave no enabled
// administrator: a demotion, a disable or the deletion of the last one.
var ErrLastAdmin = errors.New("store: the last enabled administrator")

// ErrGroupChanged is returned when a group form changes a field that
// someone else changed since the form was opened.
var ErrGroupChanged = errors.New("store: the group was changed meanwhile")

// ChangedError is the error of a form save refused because someone else
// changed, to other values, fields the form changed too. Fields names them
// by their JSON names in UserFields or GroupFields. It is ErrUserChanged or
// ErrGroupChanged for errors.Is.
type ChangedError struct {
	Err    error
	Fields []string
}

func (e *ChangedError) Error() string { return e.Err.Error() + ": " + strings.Join(e.Fields, ", ") }
func (e *ChangedError) Unwrap() error { return e.Err }

// conflicts collects the fields of a form save that conflict.
type conflicts []string

func (c *conflicts) check(field string, ok bool) {
	if !ok {
		*c = append(*c, field)
	}
}

func (c conflicts) err(base error) error {
	if len(c) == 0 {
		return nil
	}
	return &ChangedError{Err: base, Fields: c}
}

// The user and group forms send, along with what the administrator
// entered, the fields as the form showed them. A save then writes only
// what the administrator changed, and leaves the rest as stored: a form
// opened before someone else changed the account or group (another
// administrator, the account's own user, a sign-in's role or group sync)
// does not undo that change, and a change nobody else touched cannot be
// held off by someone who keeps changing another field. A field both
// changed, to different values, refuses the save and writes nothing.

// merge returns what to store for a field a form showed as shown and sends
// as want, and that is cur now: want where the form changed it, cur where
// it did not. ok is false where the form and someone else both changed it,
// to different values.
func merge[T comparable](shown, want, cur T) (v T, ok bool) {
	switch {
	case want == shown || want == cur:
		return cur, true
	case cur == shown:
		return want, true
	default:
		return cur, false
	}
}

// idSet returns ids sorted, without duplicates or empty entries.
func idSet(ids []string) []string {
	out := slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return id == "" })
	slices.Sort(out)
	return slices.Compact(out)
}

// lookup returns ids as a set.
func lookup(ids []string) map[string]bool {
	m := make(map[string]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m
}

// setChanges returns the ids in want but not in shown (added) and those in
// shown but not in want (removed), sorted.
func setChanges(shown, want []string) (added, removed []string) {
	shown, want = idSet(shown), idSet(want)
	inShown, inWant := lookup(shown), lookup(want)
	for _, id := range want {
		if !inShown[id] {
			added = append(added, id)
		}
	}
	for _, id := range shown {
		if !inWant[id] {
			removed = append(removed, id)
		}
	}
	return added, removed
}

// UserFields is what the user form shows and edits of an account.
type UserFields struct {
	Username      string       `json:"username"`
	Email         string       `json:"email"`
	EmailVerified bool         `json:"email_verified"`
	DisplayName   string       `json:"display_name"`
	Role          string       `json:"role"`
	Disabled      bool         `json:"disabled"`
	MustChange    bool         `json:"must_change"`
	ClientQuota   int64        `json:"client_quota"`
	Bandwidth     OwnBandwidth `json:"bandwidth"`
	Groups        []string     `json:"groups"`
}

// FormFields returns the user form's fields of u, a member of the groups
// groupIDs.
func FormFields(u *User, groupIDs []string) UserFields {
	return UserFields{Username: u.Username, Email: u.Email, EmailVerified: u.EmailVerified, DisplayName: u.DisplayName,
		Role: u.Role, Disabled: u.Disabled, MustChange: u.MustChangePassword, ClientQuota: u.ClientQuota, Bandwidth: u.Bandwidth,
		Groups: idSet(groupIDs)}
}

// Refresh sets the fields named, by their JSON names (ChangedError), to
// their values in cur; the address and its confirmation are one field,
// "email". The groups are never named.
func (f *UserFields) Refresh(cur UserFields, fields []string) {
	for _, name := range fields {
		switch name {
		case "username":
			f.Username = cur.Username
		case "email":
			f.Email, f.EmailVerified = cur.Email, cur.EmailVerified
		case "display_name":
			f.DisplayName = cur.DisplayName
		case "role":
			f.Role = cur.Role
		case "disabled":
			f.Disabled = cur.Disabled
		case "must_change":
			f.MustChange = cur.MustChange
		case "client_quota":
			f.ClientQuota = cur.ClientQuota
		case "bandwidth":
			f.Bandwidth = cur.Bandwidth
		}
	}
}

// address is an email address with its confirmation: the user form changes
// them as one field.
type address struct {
	email    string
	verified bool
}

// UpdateUserForm saves the user form of the account id: shown is what the
// form showed, want what the administrator sent. Only the fields the
// administrator changed are written, and only the groups they checked or
// unchecked are joined or left; a field someone else changed meanwhile to
// another value refuses the save, with a ChangedError (ErrUserChanged)
// naming every such field, and nothing is written. The password, 2FA and
// language are never written. Groups in shown that the account is not in
// are not left again, and groups in want that do not exist are not
// joined, so the work done does not grow with what the form sends.
//
// It returns the account before and after the save, and its groups after.
// It returns ErrNotFound for a deleted account, ErrConflict for a username
// that exists, ErrEmailInUse for another account's address, and
// ErrLastAdmin when the save would leave no enabled administrator. A new
// address, a disable and an enable revoke the account's pending links, a
// disable also those to its clients, and a new role and a disable end its
// sessions, in the same transaction.
func (s *Store) UpdateUserForm(ctx context.Context, id string, shown, want UserFields) (before, after *User, groups []string, err error) {
	t := now()
	err = s.lockedTx(ctx, func(tx *sql.Tx) error {
		cur, err := s.selectUser(ctx, tx, `WHERE id = ?`+s.forUpdate(), id)
		if err != nil {
			return err
		}
		curGroups, err := s.groupIDs(ctx, tx, id)
		if err != nil {
			return err
		}
		member := lookup(curGroups)
		u := *cur
		var c conflicts
		var ok bool
		u.Username, ok = merge(shown.Username, want.Username, cur.Username)
		c.check("username", ok)
		var a address
		a, ok = merge(address{shown.Email, shown.EmailVerified}, address{want.Email, want.EmailVerified},
			address{cur.Email, cur.EmailVerified})
		c.check("email", ok)
		u.Email, u.EmailVerified = a.email, a.verified && a.email != ""
		u.DisplayName, ok = merge(shown.DisplayName, want.DisplayName, cur.DisplayName)
		c.check("display_name", ok)
		u.Role, ok = merge(shown.Role, want.Role, cur.Role)
		c.check("role", ok)
		u.Disabled, ok = merge(shown.Disabled, want.Disabled, cur.Disabled)
		c.check("disabled", ok)
		u.MustChangePassword, ok = merge(shown.MustChange, want.MustChange, cur.MustChangePassword)
		c.check("must_change", ok)
		u.ClientQuota, ok = merge(shown.ClientQuota, want.ClientQuota, cur.ClientQuota)
		c.check("client_quota", ok)
		u.Bandwidth, ok = merge(shown.Bandwidth, want.Bandwidth, cur.Bandwidth)
		c.check("bandwidth", ok)
		if err := c.err(ErrUserChanged); err != nil {
			return err
		}
		if err := s.keepAnAdmin(ctx, tx, cur, u.Role, u.Disabled); err != nil {
			return err
		}
		if u.Email != cur.Email {
			if err := s.emailFree(ctx, tx, u.Email, id); err != nil {
				return err
			}
		}
		// A link sent to the old address must not keep working, and a
		// disable or an enable revokes the links: one sent before a
		// disable would work again once the account is enabled.
		if u.Email != cur.Email || u.Disabled != cur.Disabled {
			if _, err := s.exec(ctx, tx, `DELETE FROM account_tokens WHERE user_id = ?`, id); err != nil {
				return err
			}
		}
		// Nor must links to the clients that are cut off with the account.
		if u.Disabled && !cur.Disabled {
			if err := s.revokeLinksOf(ctx, tx, `owner_id = ?`, id); err != nil {
				return err
			}
		}
		// They could not be used meanwhile: that counts anew.
		if !u.Disabled && cur.Disabled {
			if _, err := s.exec(ctx, tx, `UPDATE clients SET idle_from = ? WHERE owner_id = ?`, t, id); err != nil {
				return err
			}
		}
		// A new role and a disable end the account's sessions.
		if u.Role != cur.Role || (u.Disabled && !cur.Disabled) {
			if err := s.endSessions(ctx, tx, id, ""); err != nil {
				return err
			}
		}
		u.UpdatedAt = t
		if _, err := s.exec(ctx, tx, `UPDATE app_users SET username = ?, email = ?, email_verified = ?, display_name = ?,
			role = ?, disabled = ?, must_change_password = ?, client_quota = ?, bandwidth = ?, updated_at = ? WHERE id = ?`,
			u.Username, u.Email, u.EmailVerified, u.DisplayName, u.Role, u.Disabled, u.MustChangePassword,
			u.ClientQuota, u.Bandwidth.encode(), u.UpdatedAt, id); err != nil {
			return wrapErr(err)
		}
		added, removed := setChanges(shown.Groups, want.Groups)
		for _, g := range removed {
			if !member[g] {
				continue // left meanwhile, or never a member
			}
			if _, err := s.exec(ctx, tx, `DELETE FROM group_members WHERE user_id = ? AND group_id = ?`, id, g); err != nil {
				return err
			}
		}
		added = slices.DeleteFunc(added, func(g string) bool { return member[g] })
		if len(added) > 0 {
			// A group deleted meanwhile is skipped.
			rows, err := s.query(ctx, tx, `SELECT id FROM app_groups`)
			if err != nil {
				return err
			}
			all, err := scanStrings(rows)
			if err != nil {
				return err
			}
			exists := lookup(all)
			for _, g := range added {
				if !exists[g] {
					continue
				}
				if _, err := s.exec(ctx, tx, `INSERT INTO group_members (user_id, group_id) VALUES (?, ?)`, id, g); err != nil {
					return wrapErr(err)
				}
			}
		}
		if groups, err = s.groupIDs(ctx, tx, id); err != nil {
			return err
		}
		before, after = cur, &u
		return nil
	})
	if err != nil {
		return nil, nil, nil, err
	}
	return before, after, groups, nil
}

// keepAnAdmin returns ErrLastAdmin when changing the account cur to role
// and disabled would leave no enabled administrator. It runs in a lockedTx,
// as every change of a role, a disable and a deletion does, so that two
// administrators demoting each other cannot each count the other.
func (s *Store) keepAnAdmin(ctx context.Context, q querier, cur *User, role string, disabled bool) error {
	if cur.Role != "admin" || cur.Disabled || (role == "admin" && !disabled) {
		return nil
	}
	var n int
	if err := s.queryRow(ctx, q, `SELECT COUNT(*) FROM app_users WHERE role = ? AND disabled = ? AND id <> ?`,
		"admin", false, cur.ID).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrLastAdmin
	}
	return nil
}

// GroupFields is what the group form shows and edits of a group.
type GroupFields struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	ClientQuota int64    `json:"client_quota"`
	Members     []string `json:"members"`
	// Access, when set, is changed too.
	Access *GroupAccess `json:"access,omitempty"`
}

// GroupFormFields returns the group form's fields of g with the members
// members and the access access.
func GroupFormFields(g *Group, members []string, access *GroupAccess) GroupFields {
	return GroupFields{Name: g.Name, Description: g.Description, ClientQuota: g.ClientQuota, Members: idSet(members), Access: access}
}

// Refresh sets the fields named, by their JSON names (ChangedError), to
// their values in cur. The members are never named.
func (f *GroupFields) Refresh(cur GroupFields, fields []string) {
	for _, name := range fields {
		switch name {
		case "name":
			f.Name = cur.Name
		case "description":
			f.Description = cur.Description
		case "client_quota":
			f.ClientQuota = cur.ClientQuota
		case "sign_in_hours", "client_bandwidth", "member_bandwidth":
			if f.Access != nil && cur.Access != nil {
				access := *f.Access
				switch name {
				case "sign_in_hours":
					access.SignInHours = cur.Access.SignInHours
				case "client_bandwidth":
					access.ClientBandwidth = cur.Access.ClientBandwidth
				default:
					access.MemberBandwidth = cur.Access.MemberBandwidth
				}
				f.Access = &access
			}
		}
	}
}

// CreateGroupWithMembers creates g with the accounts members as its
// members and the access access, in one transaction. An account deleted
// meanwhile is skipped.
func (s *Store) CreateGroupWithMembers(ctx context.Context, g *Group, members []string, access GroupAccess) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		if err := s.createGroup(ctx, tx, g); err != nil {
			return err
		}
		if _, _, err := s.updateGroupAccess(ctx, tx, g.ID, GroupAccess{}, access); err != nil {
			return err
		}
		for _, id := range idSet(members) {
			if err := s.addMember(ctx, tx, g.ID, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// addMember makes the account userID a member of the group groupID, unless
// the account no longer exists (call in a lockedTx).
func (s *Store) addMember(ctx context.Context, tx *sql.Tx, groupID, userID string) error {
	var n int
	if err := s.queryRow(ctx, tx, `SELECT COUNT(*) FROM app_users WHERE id = ?`, userID).Scan(&n); err != nil || n == 0 {
		return err
	}
	_, err := s.exec(ctx, tx, `INSERT INTO group_members (user_id, group_id) VALUES (?, ?)`, userID, groupID)
	return wrapErr(err)
}

// UpdateGroupForm saves the group form of the group id, as UpdateUserForm
// does the user form: shown is what the form showed, want what the
// administrator sent. Only the fields the administrator changed are
// written, and only the accounts they checked or unchecked join or leave
// the group; the memberships of other groups are not touched. A field
// someone else changed meanwhile to another value refuses the save, with a
// ChangedError (ErrGroupChanged) naming every such field. Accounts in
// shown that are not members are not removed again. The access is saved
// (UpdateGroupAccess) when both shown and want have it. It returns what
// was saved, ErrNotFound for a deleted group and ErrConflict for a name
// that exists.
func (s *Store) UpdateGroupForm(ctx context.Context, id string, shown, want GroupFields) (*GroupSaved, error) {
	var saved GroupSaved
	err := s.lockedTx(ctx, func(tx *sql.Tx) error {
		cur := &Group{}
		if err := s.queryRow(ctx, tx, `SELECT id, name, description, client_quota, created_at FROM app_groups WHERE id = ?`+s.forUpdate(), id).
			Scan(&cur.ID, &cur.Name, &cur.Description, &cur.ClientQuota, &cur.CreatedAt); err != nil {
			return wrapErr(err)
		}
		curMembers, err := s.memberIDs(ctx, tx, id)
		if err != nil {
			return err
		}
		member := lookup(curMembers)
		g := *cur
		var c conflicts
		var ok bool
		g.Name, ok = merge(shown.Name, want.Name, cur.Name)
		c.check("name", ok)
		g.Description, ok = merge(shown.Description, want.Description, cur.Description)
		c.check("description", ok)
		g.ClientQuota, ok = merge(shown.ClientQuota, want.ClientQuota, cur.ClientQuota)
		c.check("client_quota", ok)
		if err := c.err(ErrGroupChanged); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `UPDATE app_groups SET name = ?, description = ?, client_quota = ? WHERE id = ?`,
			g.Name, g.Description, g.ClientQuota, id); err != nil {
			return wrapErr(err)
		}
		added, removed := setChanges(shown.Members, want.Members)
		for _, u := range removed {
			if !member[u] {
				continue // removed meanwhile, or never a member
			}
			if _, err := s.exec(ctx, tx, `DELETE FROM group_members WHERE user_id = ? AND group_id = ?`, u, id); err != nil {
				return err
			}
		}
		for _, u := range added {
			if !member[u] {
				if err := s.addMember(ctx, tx, id, u); err != nil {
					return err
				}
			}
		}
		saved = GroupSaved{Group: &g, NameWas: cur.Name, MembersWere: curMembers}
		if saved.Members, err = s.memberIDs(ctx, tx, id); err != nil {
			return err
		}
		if shown.Access != nil && want.Access != nil {
			saved.Before, saved.After, err = s.updateGroupAccess(ctx, tx, id, *shown.Access, *want.Access)
			return err
		}
		saved.Before, err = s.groupAccess(ctx, tx, id)
		saved.After = saved.Before
		return err
	})
	if err != nil {
		return nil, err
	}
	return &saved, nil
}

// GroupSaved is a group and its members after a save, its name and members
// before it, and its access before and after it.
type GroupSaved struct {
	*Group
	Members       []string
	NameWas       string
	MembersWere   []string
	Before, After GroupAccess
}

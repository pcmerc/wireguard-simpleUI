package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

const (
	// MaxResources is the most resources there can be.
	MaxResources = 1000
	// MaxGroupRules is the most rules the resources of a group can have
	// together: they are in the firewall of every location.
	MaxGroupRules = 512
)

var (
	// ErrResourceChanged is returned when a resource form changes a field
	// that someone else changed since the form was opened.
	ErrResourceChanged = errors.New("store: the resource was changed meanwhile")
	// ErrNoResource is returned for a change that names a resource that
	// does not exist (any more).
	ErrNoResource = errors.New("store: the resource does not exist")
	// ErrTooManyResources is returned when there are MaxResources already.
	ErrTooManyResources = errors.New("store: too many resources")
	// ErrTooManyRules is returned for a change that would give a group more
	// than MaxGroupRules rules.
	ErrTooManyRules = errors.New("store: the resources of a group have too many rules")
)

// Resource is a named set of destinations, such as a server or a network,
// that the clients of restricted groups can be allowed to reach.
type Resource struct {
	ID          string
	Name        string
	Description string
	Rules       []string // as firewall.Rule.String writes them
	CreatedAt   int64
	UpdatedAt   int64
}

// Access says which groups are restricted to which resources. The group ""
// stands for the clients without a group. The clients of a group that is
// not restricted may reach everything, whatever resources it has.
type Access struct {
	Restricted map[string]bool      // group ID -> restricted
	Resources  map[string][]string  // group ID -> resource IDs
	ByID       map[string]*Resource // every resource
	Groups     map[string]bool      // the ID of every group
	SignIn     map[string]int64     // group ID -> hours a sign-in lasts (not in it: none needed)
	Unlocks    map[string]Unlock    // client ID -> unlock
	Disabled   map[string]bool      // the ID of every disabled account
	Bandwidth  BandwidthPolicy
}

// OwnerOff reports whether the client c is not served because its owner's
// account is disabled.
func (a *Access) OwnerOff(c *Client) bool {
	return c.OwnerID != "" && !c.KeepWithoutOwner && a.Disabled[c.OwnerID]
}

// PolicyGroup returns the group whose access holds for the clients of the
// group id: for a group that does not exist, that of the clients without
// one, which is what they are.
func (a *Access) PolicyGroup(id string) string {
	if a.Groups[id] || a.Restricted[id] || a.SignIn[id] > 0 {
		return id
	}
	return ""
}

const (
	resourceColumns     = `id, name, description, rules, created_at, updated_at`
	resourcesQuery      = `SELECT ` + resourceColumns + ` FROM resources ORDER BY name, id`
	disabledUsersQuery  = `SELECT id FROM app_users WHERE disabled = ? ORDER BY id`
	groupResourcesQuery = `SELECT group_id, resource_id FROM group_resources ORDER BY group_id, resource_id`
)

func scanResource(r scanner) (*Resource, error) {
	x := &Resource{}
	var rules string
	if err := r.Scan(&x.ID, &x.Name, &x.Description, &rules, &x.CreatedAt, &x.UpdatedAt); err != nil {
		return nil, wrapErr(err)
	}
	x.Rules = decodeList(rules)
	return x, nil
}

// ListResources returns every resource ordered by name.
func (s *Store) ListResources(ctx context.Context) ([]*Resource, error) {
	return s.listResources(ctx, s.db)
}

func (s *Store) listResources(ctx context.Context, q querier) ([]*Resource, error) {
	rows, err := s.query(ctx, q, resourcesQuery)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Resource
	for rows.Next() {
		r, err := scanResource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetResource returns a resource by ID and the groups that may reach it.
func (s *Store) GetResource(ctx context.Context, id string) (*Resource, []string, error) {
	return s.getResource(ctx, s.db, id, "")
}

func (s *Store) getResource(ctx context.Context, q querier, id, suffix string) (*Resource, []string, error) {
	r, err := scanResource(s.queryRow(ctx, q, `SELECT `+resourceColumns+` FROM resources WHERE id = ?`+suffix, id))
	if err != nil {
		return nil, nil, err
	}
	rows, err := s.query(ctx, q, `SELECT group_id FROM group_resources WHERE resource_id = ? ORDER BY group_id`, id)
	if err != nil {
		return nil, nil, err
	}
	groups, err := scanStrings(rows)
	return r, groups, err
}

// ReadAccess reads which groups are restricted to which resources, in one
// snapshot.
func (s *Store) ReadAccess(ctx context.Context) (*Access, error) {
	a, err := s.ReadAssignments(ctx, false)
	if err != nil {
		return nil, err
	}
	return a.Access, nil
}

func (s *Store) readAccess(ctx context.Context, tx *sql.Tx) (*Access, error) {
	a := &Access{ByID: map[string]*Resource{}}
	set := func(query string, args ...any) (map[string]bool, error) {
		rows, err := s.query(ctx, tx, query, args...)
		if err != nil {
			return nil, err
		}
		ids, err := scanStrings(rows)
		out := make(map[string]bool, len(ids))
		for _, id := range ids {
			out[id] = true
		}
		return out, err
	}
	var err error
	if a.Groups, err = set(`SELECT id FROM app_groups`); err != nil {
		return nil, err
	}
	if a.Restricted, err = set(`SELECT group_id FROM group_policies WHERE restricted = ?`, true); err != nil {
		return nil, err
	}
	if a.SignIn, err = s.signInByGroup(ctx, tx); err != nil {
		return nil, err
	}
	if a.Unlocks, err = s.unlocks(ctx, tx); err != nil {
		return nil, err
	}
	if a.Disabled, err = set(disabledUsersQuery, true); err != nil {
		return nil, err
	}
	if a.Resources, err = s.pairsIn(ctx, tx, groupResourcesQuery); err != nil {
		return nil, err
	}
	list, err := s.listResources(ctx, tx)
	if err != nil {
		return nil, err
	}
	for _, r := range list {
		a.ByID[r.ID] = r
	}
	a.Bandwidth, err = s.readBandwidth(ctx, tx, time.Now())
	return a, err
}

// DisabledUsers returns the IDs of the accounts that are disabled.
func (s *Store) DisabledUsers(ctx context.Context) (map[string]bool, error) {
	rows, err := s.query(ctx, s.db, disabledUsersQuery, true)
	if err != nil {
		return nil, err
	}
	ids, err := scanStrings(rows)
	return lookup(ids), err
}

func (s *Store) signInByGroup(ctx context.Context, tx *sql.Tx) (map[string]int64, error) {
	rows, err := s.query(ctx, tx, `SELECT group_id, sign_in_hours FROM group_policies WHERE sign_in_hours > 0`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var id string
		var h int64
		if err := rows.Scan(&id, &h); err != nil {
			return nil, err
		}
		out[id] = h
	}
	return out, rows.Err()
}

// ResourceFields is what the resource form shows and edits.
type ResourceFields struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Rules       string `json:"rules"` // one per line
	// Groups that may reach it; "" for clients without a group.
	Groups []string `json:"groups"`
}

// ResourceFormFields returns the resource form's fields of r, which the
// groups groups may reach.
func ResourceFormFields(r *Resource, groups []string) ResourceFields {
	return ResourceFields{Name: r.Name, Description: r.Description, Rules: strings.Join(r.Rules, "\n"), Groups: groups}
}

// Refresh sets the fields named, by their JSON names (ChangedError), to
// their values in cur. The groups are never named.
func (f *ResourceFields) Refresh(cur ResourceFields, fields []string) {
	for _, name := range fields {
		switch name {
		case "name":
			f.Name = cur.Name
		case "description":
			f.Description = cur.Description
		case "rules":
			f.Rules = cur.Rules
		}
	}
}

// SameReach reports whether saving a form that showed f and sent g
// (UpdateResourceForm) leaves the rules and the groups as they are.
func (f ResourceFields) SameReach(g ResourceFields) bool {
	return f.Rules == g.Rules && slices.Equal(groupSet(f.Groups), groupSet(g.Groups))
}

// CreateResource inserts r for the groups groups. It returns ErrConflict
// for a name that exists, ErrNoGroup for an unknown group,
// ErrTooManyResources and ErrTooManyRules.
func (s *Store) CreateResource(ctx context.Context, r *Resource, groups []string) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := s.queryRow(ctx, tx, `SELECT COUNT(*) FROM resources`).Scan(&n); err != nil {
			return err
		}
		if n >= MaxResources {
			return ErrTooManyResources
		}
		if r.ID == "" {
			r.ID = secure.RandomID()
		}
		r.CreatedAt = now()
		r.UpdatedAt = r.CreatedAt
		if _, err := s.exec(ctx, tx, `INSERT INTO resources (`+resourceColumns+`) VALUES (`+placeholders(6)+`)`,
			r.ID, r.Name, r.Description, encodeList(r.Rules), r.CreatedAt, r.UpdatedAt); err != nil {
			return wrapErr(err)
		}
		for _, g := range groupSet(groups) {
			if err := s.allowResource(ctx, tx, g, r.ID); err != nil {
				return err
			}
		}
		return s.checkGroupRules(ctx, tx, groups...)
	})
}

// groupSet returns ids sorted and without duplicates, keeping "".
func groupSet(ids []string) []string {
	out := slices.Clone(ids)
	slices.Sort(out)
	return slices.Compact(out)
}

// allowResource lets the group reach the resource; both must exist.
func (s *Store) allowResource(ctx context.Context, tx *sql.Tx, groupID, resourceID string) error {
	if err := s.checkGroup(ctx, tx, groupID); err != nil {
		return err
	}
	_, err := s.exec(ctx, tx, `INSERT INTO group_resources (group_id, resource_id) VALUES (?, ?)`, groupID, resourceID)
	return wrapErr(err)
}

// checkGroupRules returns ErrTooManyRules when one of the groups has more
// than MaxGroupRules rules.
func (s *Store) checkGroupRules(ctx context.Context, tx *sql.Tx, groups ...string) error {
	for _, g := range groupSet(groups) {
		rows, err := s.query(ctx, tx, `SELECT r.rules FROM resources r JOIN group_resources g ON g.resource_id = r.id WHERE g.group_id = ?`, g)
		if err != nil {
			return err
		}
		lists, err := scanStrings(rows)
		if err != nil {
			return err
		}
		n := 0
		for _, l := range lists {
			n += len(decodeList(l))
		}
		if n > MaxGroupRules {
			return ErrTooManyRules
		}
	}
	return nil
}

// UpdateResourceForm saves the resource form of the resource id, as
// UpdateGroupForm does the group form: shown is what the form showed, want
// what the administrator sent. Only the fields and the groups they changed
// are written; a field someone else changed meanwhile to another value
// refuses the save with a ChangedError (ErrResourceChanged). It returns the
// resource and its groups before and after the save.
func (s *Store) UpdateResourceForm(ctx context.Context, id string, shown, want ResourceFields) (before, after *Resource, oldGroups, groups []string, err error) {
	err = s.lockedTx(ctx, func(tx *sql.Tx) error {
		cur, curGroups, err := s.getResource(ctx, tx, id, s.forUpdate())
		if err != nil {
			return err
		}
		r := *cur
		var c conflicts
		var ok bool
		r.Name, ok = merge(shown.Name, want.Name, cur.Name)
		c.check("name", ok)
		r.Description, ok = merge(shown.Description, want.Description, cur.Description)
		c.check("description", ok)
		rules, ok := merge(shown.Rules, want.Rules, strings.Join(cur.Rules, "\n"))
		c.check("rules", ok)
		if err := c.err(ErrResourceChanged); err != nil {
			return err
		}
		r.Rules = nil
		if rules != "" {
			r.Rules = strings.Split(rules, "\n")
		}
		r.UpdatedAt = now()
		if _, err := s.exec(ctx, tx, `UPDATE resources SET name = ?, description = ?, rules = ?, updated_at = ? WHERE id = ?`,
			r.Name, r.Description, encodeList(r.Rules), r.UpdatedAt, id); err != nil {
			return wrapErr(err)
		}
		has := lookup(curGroups)
		showed, wants := lookup(shown.Groups), lookup(want.Groups)
		for _, g := range groupSet(shown.Groups) {
			if wants[g] || !has[g] {
				continue
			}
			if _, err := s.exec(ctx, tx, `DELETE FROM group_resources WHERE group_id = ? AND resource_id = ?`, g, id); err != nil {
				return err
			}
		}
		for _, g := range groupSet(want.Groups) {
			if showed[g] || has[g] {
				continue
			}
			if err := s.allowResource(ctx, tx, g, id); err != nil {
				return err
			}
		}
		if _, groups, err = s.getResource(ctx, tx, id, ""); err != nil {
			return err
		}
		if err := s.checkGroupRules(ctx, tx, groups...); err != nil {
			return err
		}
		before, after, oldGroups = cur, &r, curGroups
		return nil
	})
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return before, after, oldGroups, groups, nil
}

// DeleteResource removes a resource. The clients of restricted groups can
// no longer reach it, unless another of their resources allows it. It
// returns the resource and the groups that could reach it.
func (s *Store) DeleteResource(ctx context.Context, id string) (was *Resource, groups []string, err error) {
	err = s.lockedTx(ctx, func(tx *sql.Tx) error {
		if was, groups, err = s.getResource(ctx, tx, id, ""); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `DELETE FROM group_resources WHERE resource_id = ?`, id); err != nil {
			return err
		}
		_, err := s.exec(ctx, tx, `DELETE FROM resources WHERE id = ?`, id)
		return err
	})
	return was, groups, err
}

// GroupAccess is what the access part of the group form shows and edits.
type GroupAccess struct {
	Restricted bool     `json:"restricted"`
	Resources  []string `json:"resources"`
	// SignInHours, when not 0, is for how long clients work after their
	// owner signed in and unlocked them.
	SignInHours int64 `json:"sign_in_hours"`
	// ClientBandwidth limits each client of the group, MemberBandwidth each
	// member with all their clients, also those of other groups.
	ClientBandwidth Bandwidth `json:"client_bandwidth"`
	MemberBandwidth Bandwidth `json:"member_bandwidth"`
}

// SameReach reports whether saving a form that showed a and sent b
// (UpdateGroupAccess) leaves what the clients reach, and how often they need
// a sign-in, as it is. The limits of speed and data do not count.
func (a GroupAccess) SameReach(b GroupAccess) bool {
	added, removed := setChanges(a.Resources, b.Resources)
	return a.Restricted == b.Restricted && a.SignInHours == b.SignInHours && len(added)+len(removed) == 0
}

// GroupAccess returns the access of the group id ("" for clients without a
// group).
func (s *Store) GroupAccess(ctx context.Context, id string) (GroupAccess, error) {
	return s.groupAccess(ctx, s.db, id)
}

func (s *Store) groupAccess(ctx context.Context, q querier, id string) (GroupAccess, error) {
	a := GroupAccess{}
	var clients, members string
	err := s.queryRow(ctx, q, `SELECT restricted, sign_in_hours, client_bandwidth, member_bandwidth FROM group_policies WHERE group_id = ?`, id).
		Scan(&a.Restricted, &a.SignInHours, &clients, &members)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return a, err
	}
	a.ClientBandwidth, a.MemberBandwidth = decodeBandwidth(clients), decodeBandwidth(members)
	rows, err := s.query(ctx, q, `SELECT resource_id FROM group_resources WHERE group_id = ? ORDER BY resource_id`, id)
	if err != nil {
		return a, err
	}
	a.Resources, err = scanStrings(rows)
	return a, err
}

// UpdateGroupAccess saves the access of the group id ("" for clients
// without a group), as UpdateGroupForm does. It returns the access before
// and after the save.
func (s *Store) UpdateGroupAccess(ctx context.Context, id string, shown, want GroupAccess) (before, after GroupAccess, err error) {
	err = s.lockedTx(ctx, func(tx *sql.Tx) error {
		if err := s.checkGroup(ctx, tx, id); err != nil {
			return err
		}
		before, after, err = s.updateGroupAccess(ctx, tx, id, shown, want)
		return err
	})
	return before, after, err
}

// updateGroupAccess merges the change from shown to want into the access
// of the group id (call in a lockedTx). A box that two administrators
// changed, they changed to the same value; for hours and limits that both
// changed it returns a ChangedError.
func (s *Store) updateGroupAccess(ctx context.Context, tx *sql.Tx, id string, shown, want GroupAccess) (before, after GroupAccess, err error) {
	if before, err = s.groupAccess(ctx, tx, id); err != nil {
		return before, after, err
	}
	var c conflicts
	hours, ok := merge(shown.SignInHours, want.SignInHours, before.SignInHours)
	c.check("sign_in_hours", ok)
	clients, ok := merge(shown.ClientBandwidth, want.ClientBandwidth, before.ClientBandwidth)
	c.check("client_bandwidth", ok)
	members, ok := merge(shown.MemberBandwidth, want.MemberBandwidth, before.MemberBandwidth)
	c.check("member_bandwidth", ok)
	if err := c.err(ErrGroupChanged); err != nil {
		return before, after, err
	}
	restricted := before.Restricted
	if want.Restricted != shown.Restricted {
		restricted = want.Restricted
	}
	if restricted != before.Restricted || hours != before.SignInHours || clients != before.ClientBandwidth || members != before.MemberBandwidth {
		if _, err := s.exec(ctx, tx, `DELETE FROM group_policies WHERE group_id = ?`, id); err != nil {
			return before, after, err
		}
		if _, err := s.exec(ctx, tx, `INSERT INTO group_policies (group_id, restricted, sign_in_hours, client_bandwidth, member_bandwidth) VALUES (?, ?, ?, ?, ?)`,
			id, restricted, hours, clients.encode(), members.encode()); err != nil {
			return before, after, wrapErr(err)
		}
	}
	if hours != before.SignInHours {
		if err := s.capUnlocks(ctx, tx, hours, `group_id = ?`, id); err != nil {
			return before, after, err
		}
	}
	has := lookup(before.Resources)
	added, removed := setChanges(shown.Resources, want.Resources)
	for _, r := range removed {
		if !has[r] {
			continue
		}
		if _, err := s.exec(ctx, tx, `DELETE FROM group_resources WHERE group_id = ? AND resource_id = ?`, id, r); err != nil {
			return before, after, err
		}
	}
	for _, r := range added {
		if has[r] {
			continue
		}
		var one int
		if err := s.queryRow(ctx, tx, `SELECT 1 FROM resources WHERE id = ?`, r).Scan(&one); errors.Is(err, sql.ErrNoRows) {
			return before, after, ErrNoResource
		} else if err != nil {
			return before, after, err
		}
		if _, err := s.exec(ctx, tx, `INSERT INTO group_resources (group_id, resource_id) VALUES (?, ?)`, id, r); err != nil {
			return before, after, wrapErr(err)
		}
	}
	if err := s.checkGroupRules(ctx, tx, id); err != nil {
		return before, after, err
	}
	after, err = s.groupAccess(ctx, tx, id)
	return before, after, err
}

// widensAccess reports whether the clients of the group id could reach more
// as clients without a group, or would need fewer sign-ins.
func (s *Store) widensAccess(ctx context.Context, tx *sql.Tx, id string) (bool, error) {
	group, err := s.groupAccess(ctx, tx, id)
	if err != nil {
		return false, err
	}
	none, err := s.groupAccess(ctx, tx, "")
	if err != nil {
		return false, err
	}
	if group.SignInHours > 0 && (none.SignInHours == 0 || none.SignInHours > group.SignInHours) {
		return true, nil
	}
	return group.Restricted && (!none.Restricted || slices.ContainsFunc(none.Resources, func(r string) bool { return !slices.Contains(group.Resources, r) })), nil
}

package store

import (
	"context"
	"database/sql"
	"slices"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

// CreateGroup inserts g. Its clients may use the main location, like the
// clients of every group in a standalone setup.
func (s *Store) CreateGroup(ctx context.Context, g *Group) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return s.createGroup(ctx, tx, g) })
}

func (s *Store) createGroup(ctx context.Context, tx *sql.Tx, g *Group) error {
	if g.ID == "" {
		g.ID = secure.RandomID()
	}
	g.CreatedAt = now()
	_, err := s.exec(ctx, tx, `INSERT INTO app_groups (id, name, description, client_quota, created_at) VALUES (?, ?, ?, ?, ?)`,
		g.ID, g.Name, g.Description, g.ClientQuota, g.CreatedAt)
	if err != nil {
		return wrapErr(err)
	}
	_, err = s.exec(ctx, tx, `INSERT INTO group_locations (group_id, location_id) VALUES (?, ?)`, g.ID, MainLocation)
	return wrapErr(err)
}

// UpdateGroup writes name, description and quota. The group form uses
// UpdateGroupForm, which leaves what it did not change as stored.
func (s *Store) UpdateGroup(ctx context.Context, g *Group) error {
	_, err := s.exec(ctx, s.db, `UPDATE app_groups SET name = ?, description = ?, client_quota = ? WHERE id = ?`,
		g.Name, g.Description, g.ClientQuota, g.ID)
	return wrapErr(err)
}

// GetGroup returns a group by ID.
func (s *Store) GetGroup(ctx context.Context, id string) (*Group, error) {
	g := &Group{}
	err := s.queryRow(ctx, s.db, `SELECT id, name, description, client_quota, created_at FROM app_groups WHERE id = ?`, id).
		Scan(&g.ID, &g.Name, &g.Description, &g.ClientQuota, &g.CreatedAt)
	if err != nil {
		return nil, wrapErr(err)
	}
	return g, nil
}

// GetGroupByName returns a group by its unique name.
func (s *Store) GetGroupByName(ctx context.Context, name string) (*Group, error) {
	g := &Group{}
	err := s.queryRow(ctx, s.db, `SELECT id, name, description, client_quota, created_at FROM app_groups WHERE name = ?`, name).
		Scan(&g.ID, &g.Name, &g.Description, &g.ClientQuota, &g.CreatedAt)
	if err != nil {
		return nil, wrapErr(err)
	}
	return g, nil
}

// ListGroups returns all groups with member counts.
func (s *Store) ListGroups(ctx context.Context) ([]*Group, error) {
	rows, err := s.query(ctx, s.db, `SELECT g.id, g.name, g.description, g.client_quota, g.created_at,
		(SELECT COUNT(*) FROM group_members m WHERE m.group_id = g.id)
		FROM app_groups g ORDER BY g.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Group
	for rows.Next() {
		g := &Group{}
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &g.ClientQuota, &g.CreatedAt, &g.MemberCount); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// GroupMemberIDs returns user IDs belonging to a group.
func (s *Store) GroupMemberIDs(ctx context.Context, groupID string) ([]string, error) {
	return s.memberIDs(ctx, s.db, groupID)
}

func (s *Store) memberIDs(ctx context.Context, q querier, groupID string) ([]string, error) {
	rows, err := s.query(ctx, q, `SELECT user_id FROM group_members WHERE group_id = ? ORDER BY user_id`, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// DeleteGroup removes a group; its clients become unassigned (admin only).
// Unassigned clients may use the locations of the group "", so a client
// that could then use a location it may not use now is narrowed to the
// locations it may use now. A client that may use none would fall back to
// all of them; the group is not deleted while there is one: a *WidenError
// names them. So it does while the group restricts its clients to
// resources and, without a group, they could reach more. It returns what
// the clients of the group could reach.
func (s *Store) DeleteGroup(ctx context.Context, id string) (GroupAccess, error) {
	var access GroupAccess
	err := s.lockedTx(ctx, func(tx *sql.Tx) error {
		groups, err := s.pairsIn(ctx, tx, `SELECT group_id, location_id FROM group_locations WHERE group_id IN (?, ?)`, id, "")
		if err != nil {
			return err
		}
		narrowed, err := s.pairsIn(ctx, tx, `SELECT l.client_id, l.location_id FROM client_locations l
			JOIN clients c ON c.id = l.client_id WHERE c.group_id = ? ORDER BY l.client_id, l.location_id`, id)
		if err != nil {
			return err
		}
		rows, err := s.query(ctx, tx, `SELECT id FROM clients WHERE group_id = ? ORDER BY id`, id)
		if err != nil {
			return err
		}
		clients, err := scanStrings(rows)
		if err != nil {
			return err
		}
		var widen []string
		for _, c := range clients {
			now := effectiveLocations(groups[id], narrowed[c])
			after := effectiveLocations(groups[""], narrowed[c])
			if !slices.ContainsFunc(after, func(l string) bool { return !slices.Contains(now, l) }) {
				continue
			}
			if len(now) == 0 {
				widen = append(widen, c)
				continue
			}
			if err := s.setClientLocations(ctx, tx, c, now); err != nil {
				return err
			}
		}
		if len(widen) > 0 {
			return &WidenError{ClientIDs: widen}
		}
		if len(clients) > 0 {
			if more, err := s.widensAccess(ctx, tx, id); err != nil {
				return err
			} else if more {
				return &WidenError{ClientIDs: clients, Access: true}
			}
		}
		if access, err = s.groupAccess(ctx, tx, id); err != nil {
			return err
		}
		for _, table := range []string{"group_resources", "group_policies"} {
			if _, err := s.exec(ctx, tx, `DELETE FROM `+table+` WHERE group_id = ?`, id); err != nil {
				return err
			}
		}
		if _, err := s.exec(ctx, tx, `DELETE FROM group_members WHERE group_id = ?`, id); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `DELETE FROM group_locations WHERE group_id = ?`, id); err != nil {
			return err
		}
		hours, err := s.signInHours(ctx, tx, "")
		if err != nil {
			return err
		}
		if err := s.capUnlocks(ctx, tx, hours, `group_id = ?`, id); err != nil {
			return err
		}
		if err := s.revokeLinksOf(ctx, tx, `group_id = ?`, id); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `UPDATE clients SET group_id = '' WHERE group_id = ?`, id); err != nil {
			return err
		}
		res, err := s.exec(ctx, tx, `DELETE FROM app_groups WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
	return access, err
}

package store

import (
	"context"
	"database/sql"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

// CreateGroup inserts g. Its clients may use the main location, like the
// clients of every group in a standalone setup.
func (s *Store) CreateGroup(ctx context.Context, g *Group) error {
	if g.ID == "" {
		g.ID = secure.RandomID()
	}
	g.CreatedAt = now()
	return s.tx(ctx, func(tx *sql.Tx) error {
		_, err := s.exec(ctx, tx, `INSERT INTO app_groups (id, name, description, client_quota, created_at) VALUES (?, ?, ?, ?, ?)`,
			g.ID, g.Name, g.Description, g.ClientQuota, g.CreatedAt)
		if err != nil {
			return wrapErr(err)
		}
		_, err = s.exec(ctx, tx, `INSERT INTO group_locations (group_id, location_id) VALUES (?, ?)`, g.ID, MainLocation)
		return wrapErr(err)
	})
}

// UpdateGroup writes name, description and quota.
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
	rows, err := s.query(ctx, s.db, `SELECT user_id FROM group_members WHERE group_id = ?`, groupID)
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
func (s *Store) DeleteGroup(ctx context.Context, id string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := s.exec(ctx, tx, `DELETE FROM group_members WHERE group_id = ?`, id); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `DELETE FROM group_locations WHERE group_id = ?`, id); err != nil {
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
}

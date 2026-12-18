package store

import (
	"context"
	"database/sql"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

const locationColumns = `id, name, enabled, settings, public_key, tls_pin, join_hash, join_expires,
	implementation, app_version, joined_at, last_seen, created_at, updated_at`

func scanLocation(r scanner) (*Location, error) {
	l := &Location{}
	err := r.Scan(&l.ID, &l.Name, &l.Enabled, &l.Settings, &l.PublicKey, &l.TLSPin, &l.JoinHash, &l.JoinExpires,
		&l.Implementation, &l.AppVersion, &l.JoinedAt, &l.LastSeen, &l.CreatedAt, &l.UpdatedAt)
	if err != nil {
		return nil, wrapErr(err)
	}
	return l, nil
}

// CreateLocation inserts l. A new location is assigned to no group.
func (s *Store) CreateLocation(ctx context.Context, l *Location) error {
	if l.ID == "" {
		l.ID = secure.RandomID()
	}
	t := now()
	l.CreatedAt, l.UpdatedAt = t, t
	_, err := s.exec(ctx, s.db, `INSERT INTO locations (`+locationColumns+`) VALUES (`+placeholders(14)+`)`,
		l.ID, l.Name, l.Enabled, l.Settings, l.PublicKey, l.TLSPin, l.JoinHash, l.JoinExpires,
		l.Implementation, l.AppVersion, l.JoinedAt, l.LastSeen, l.CreatedAt, l.UpdatedAt)
	return wrapErr(err)
}

// UpdateLocation writes the name, the enabled state and the settings.
func (s *Store) UpdateLocation(ctx context.Context, l *Location) error {
	l.UpdatedAt = now()
	res, err := s.exec(ctx, s.db, `UPDATE locations SET name = ?, enabled = ?, settings = ?, updated_at = ? WHERE id = ?`,
		l.Name, l.Enabled, l.Settings, l.UpdatedAt, l.ID)
	if err != nil {
		return wrapErr(err)
	}
	return s.updated(ctx, res, l.ID)
}

// updated returns ErrNotFound if an update of location id found no row.
// MySQL counts only the rows it changed, so an update that changes nothing
// is told apart from a missing location by looking it up.
func (s *Store) updated(ctx context.Context, res sql.Result, id string) error {
	if n, err := res.RowsAffected(); err == nil && n > 0 {
		return nil
	}
	_, err := s.GetLocation(ctx, id)
	return err
}

// GetLocation returns a location by ID.
func (s *Store) GetLocation(ctx context.Context, id string) (*Location, error) {
	return scanLocation(s.queryRow(ctx, s.db, `SELECT `+locationColumns+` FROM locations WHERE id = ?`, id))
}

// GetLocationByPin returns the location whose worker has the TLS key pin.
func (s *Store) GetLocationByPin(ctx context.Context, pin string) (*Location, error) {
	if pin == "" {
		return nil, ErrNotFound
	}
	return scanLocation(s.queryRow(ctx, s.db, `SELECT `+locationColumns+` FROM locations WHERE tls_pin = ?`, pin))
}

// ListLocations returns every location ordered by name.
func (s *Store) ListLocations(ctx context.Context) ([]*Location, error) {
	rows, err := s.query(ctx, s.db, `SELECT `+locationColumns+` FROM locations ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Location
	for rows.Next() {
		l, err := scanLocation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// DeleteLocation removes a location and its group and client assignments.
func (s *Store) DeleteLocation(ctx context.Context, id string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := s.exec(ctx, tx, `DELETE FROM group_locations WHERE location_id = ?`, id); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `DELETE FROM client_locations WHERE location_id = ?`, id); err != nil {
			return err
		}
		res, err := s.exec(ctx, tx, `DELETE FROM locations WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// SetLocationJoin replaces the pending join token of a location.
func (s *Store) SetLocationJoin(ctx context.Context, id, hash string, expires int64) error {
	res, err := s.exec(ctx, s.db, `UPDATE locations SET join_hash = ?, join_expires = ?, updated_at = ? WHERE id = ?`,
		hash, expires, now(), id)
	if err != nil {
		return err
	}
	return s.updated(ctx, res, id)
}

// JoinLocation uses the join token with the given secret hash: if it is
// pending and unexpired at time at, the location takes the worker's TLS
// pin, WireGuard key, implementation and version, and the token is spent.
// It returns ErrNotFound for an unknown, used or expired token. The update
// is conditional, so a token works once even when used concurrently.
func (s *Store) JoinLocation(ctx context.Context, hash string, at int64, pin, publicKey, implementation, version string) (*Location, error) {
	if hash == "" || pin == "" {
		return nil, ErrNotFound
	}
	var out *Location
	err := s.tx(ctx, func(tx *sql.Tx) error {
		l, err := scanLocation(s.queryRow(ctx, tx, `SELECT `+locationColumns+` FROM locations WHERE join_hash = ?`, hash))
		if err != nil {
			return err
		}
		if l.JoinExpires <= at {
			return ErrNotFound
		}
		res, err := s.exec(ctx, tx, `UPDATE locations SET tls_pin = ?, public_key = ?, implementation = ?, app_version = ?,
			join_hash = '', join_expires = 0, joined_at = ?, last_seen = ?, updated_at = ?
			WHERE id = ? AND join_hash = ?`,
			pin, publicKey, implementation, version, at, at, at, l.ID, hash)
		if err != nil {
			return wrapErr(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotFound
		}
		l.TLSPin, l.PublicKey, l.Implementation, l.AppVersion = pin, publicKey, implementation, version
		l.JoinHash, l.JoinExpires, l.JoinedAt, l.LastSeen, l.UpdatedAt = "", 0, at, at, at
		out = l
		return nil
	})
	return out, err
}

// TouchLocation records that the location's worker was in contact.
func (s *Store) TouchLocation(ctx context.Context, id string, at int64, implementation, version string) error {
	_, err := s.exec(ctx, s.db, `UPDATE locations SET last_seen = ?, implementation = ?, app_version = ? WHERE id = ?`,
		at, implementation, version, id)
	return err
}

// LocationGroups maps each group ID ("" for clients without a group) to the
// IDs of the locations its clients may use (MainLocation included).
func (s *Store) LocationGroups(ctx context.Context) (map[string][]string, error) {
	return s.pairs(ctx, `SELECT group_id, location_id FROM group_locations ORDER BY group_id, location_id`)
}

// ClientLocations maps each client ID to the locations it was narrowed to.
// A client that is not in the map may use all of its group's locations.
func (s *Store) ClientLocations(ctx context.Context) (map[string][]string, error) {
	return s.pairs(ctx, `SELECT client_id, location_id FROM client_locations ORDER BY client_id, location_id`)
}

// ClientLocationIDs returns the locations one client was narrowed to.
func (s *Store) ClientLocationIDs(ctx context.Context, clientID string) ([]string, error) {
	m, err := s.pairs(ctx, `SELECT client_id, location_id FROM client_locations WHERE client_id = ? ORDER BY location_id`, clientID)
	return m[clientID], err
}

func (s *Store) pairs(ctx context.Context, q string, args ...any) (map[string][]string, error) {
	rows, err := s.query(ctx, s.db, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		out[k] = append(out[k], v)
	}
	return out, rows.Err()
}

// SetLocationGroups replaces the groups that may use a location. The group
// "" stands for the clients without a group.
func (s *Store) SetLocationGroups(ctx context.Context, locationID string, groupIDs []string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := s.exec(ctx, tx, `DELETE FROM group_locations WHERE location_id = ?`, locationID); err != nil {
			return err
		}
		for _, g := range groupIDs {
			if _, err := s.exec(ctx, tx, `INSERT INTO group_locations (group_id, location_id) VALUES (?, ?)`, g, locationID); err != nil {
				return wrapErr(err)
			}
		}
		return nil
	})
}

// SetClientLocations narrows a client to the given locations; none means
// all of its group's locations.
func (s *Store) SetClientLocations(ctx context.Context, clientID string, locationIDs []string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := s.exec(ctx, tx, `DELETE FROM client_locations WHERE client_id = ?`, clientID); err != nil {
			return err
		}
		for _, l := range locationIDs {
			if _, err := s.exec(ctx, tx, `INSERT INTO client_locations (client_id, location_id) VALUES (?, ?)`, clientID, l); err != nil {
				return wrapErr(err)
			}
		}
		return nil
	})
}

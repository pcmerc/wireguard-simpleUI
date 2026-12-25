package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

// WidenError is returned for a change that would let clients use locations
// they may not use now or, with Access, reach more than now. ClientIDs
// names them; nothing was changed.
type WidenError struct {
	ClientIDs []string
	Access    bool
}

func (e *WidenError) Error() string {
	if e.Access {
		return fmt.Sprintf("store: the change would let %d clients reach more", len(e.ClientIDs))
	}
	return fmt.Sprintf("store: the change would let %d clients use more locations", len(e.ClientIDs))
}

// ErrNoGroup is returned for a change that names a group that does not
// exist (any more).
var ErrNoGroup = errors.New("store: the group does not exist")

// ErrNoLocation is returned for a change that names a location that does
// not exist (any more).
var ErrNoLocation = errors.New("store: the location does not exist")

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

// CreateLocation inserts l for the clients of the given groups, as
// SetLocationGroups does. On an error it stored nothing.
func (s *Store) CreateLocation(ctx context.Context, l *Location, groupIDs ...string) error {
	if l.ID == "" {
		l.ID = secure.RandomID()
	}
	t := now()
	l.CreatedAt, l.UpdatedAt = t, t
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		if _, err := s.exec(ctx, tx, `INSERT INTO locations (`+locationColumns+`) VALUES (`+placeholders(14)+`)`,
			l.ID, l.Name, l.Enabled, l.Settings, l.PublicKey, l.TLSPin, l.JoinHash, l.JoinExpires,
			l.Implementation, l.AppVersion, l.JoinedAt, l.LastSeen, l.CreatedAt, l.UpdatedAt); err != nil {
			return wrapErr(err)
		}
		return s.setLocationGroups(ctx, tx, l.ID, groupIDs)
	})
}

// LocationVersion identifies what the form of a location shows and saves of
// it: what UpdateLocation writes. The groups are those that may use it.
func LocationVersion(l *Location, groupIDs []string) string {
	g := append([]string{}, groupIDs...)
	slices.Sort(g)
	b, _ := json.Marshal([]any{l.ID, l.Name, l.Enabled, l.Settings, g})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// UpdateLocation writes the name, the enabled state and the settings, and
// replaces the groups that may use the location, as SetLocationGroups does.
// version is LocationVersion of the location as the form showed it; when it is
// another by now, ErrChanged is returned. On an error it stored nothing.
func (s *Store) UpdateLocation(ctx context.Context, l *Location, version string, groupIDs []string) error {
	l.UpdatedAt = now()
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		cur, err := scanLocation(s.queryRow(ctx, tx, `SELECT `+locationColumns+` FROM locations WHERE id = ?`, l.ID))
		if err != nil {
			return err
		}
		if was, err := s.locationGroupIDs(ctx, tx, l.ID); err != nil {
			return err
		} else if LocationVersion(cur, was) != version {
			return ErrChanged
		}
		if _, err := s.exec(ctx, tx, `UPDATE locations SET name = ?, enabled = ?, settings = ?, updated_at = ? WHERE id = ?`,
			l.Name, l.Enabled, l.Settings, l.UpdatedAt, l.ID); err != nil {
			return wrapErr(err)
		}
		return s.setLocationGroups(ctx, tx, l.ID, groupIDs)
	})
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
// A client narrowed to this location alone would fall back to all of its
// group's locations, so the location is not deleted while there is one: a
// *WidenError names them.
func (s *Store) DeleteLocation(ctx context.Context, id string) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		rows, err := s.query(ctx, tx, `SELECT c.client_id FROM client_locations c WHERE c.location_id = ?
			AND NOT EXISTS (SELECT 1 FROM client_locations o WHERE o.client_id = c.client_id AND o.location_id <> ?)
			ORDER BY c.client_id`, id, id)
		if err != nil {
			return err
		}
		only, err := scanStrings(rows)
		if err != nil {
			return err
		}
		if len(only) > 0 {
			return &WidenError{ClientIDs: only}
		}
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
// It returns ErrNotFound for an unknown, used or expired token, and
// ErrConflict for a worker that serves another location. The update is
// conditional, so a token works once even when used concurrently.
func (s *Store) JoinLocation(ctx context.Context, hash string, at int64, pin, publicKey, implementation, version string) (*Location, error) {
	if hash == "" || pin == "" {
		return nil, ErrNotFound
	}
	var out *Location
	// The lock keeps two joins with the same pin from both passing the
	// check below.
	err := s.lockedTx(ctx, func(tx *sql.Tx) error {
		l, err := scanLocation(s.queryRow(ctx, tx, `SELECT `+locationColumns+` FROM locations WHERE join_hash = ?`, hash))
		if err != nil {
			return err
		}
		if l.JoinExpires <= at {
			return ErrNotFound
		}
		// One worker serves one location: its pin finds it.
		var other string
		err = s.queryRow(ctx, tx, `SELECT id FROM locations WHERE tls_pin = ? AND id <> ?`, pin, l.ID).Scan(&other)
		if err == nil {
			return ErrConflict
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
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
func (s *Store) TouchLocation(ctx context.Context, id, pin string, at int64, implementation, version string) error {
	_, err := s.exec(ctx, s.db, `UPDATE locations SET last_seen = ?, implementation = ?, app_version = ? WHERE id = ? AND tls_pin = ?`,
		at, implementation, version, id, pin)
	return err
}

const (
	groupLocationsQuery  = `SELECT group_id, location_id FROM group_locations ORDER BY group_id, location_id`
	clientLocationsQuery = `SELECT client_id, location_id FROM client_locations ORDER BY client_id, location_id`
	clientLocationQuery  = `SELECT client_id, location_id FROM client_locations WHERE client_id = ? ORDER BY location_id`
)

// LocationGroups maps each group ID ("" for clients without a group) to the
// IDs of the locations its clients may use (MainLocation included).
func (s *Store) LocationGroups(ctx context.Context) (map[string][]string, error) {
	return s.pairs(ctx, groupLocationsQuery)
}

// ClientLocations maps each client ID to the locations it was narrowed to.
// A client that is not in the map may use all of its group's locations.
func (s *Store) ClientLocations(ctx context.Context) (map[string][]string, error) {
	return s.pairs(ctx, clientLocationsQuery)
}

// Assignments is one consistent reading of which clients may use which
// locations and reach which resources.
type Assignments struct {
	Clients  []*Client           // every client, when asked for
	Access   *Access             // what the groups restrict their clients to
	Groups   map[string][]string // as LocationGroups returns them
	Narrowed map[string][]string // as ClientLocations returns them
}

// ReadAssignments reads the locations and the access of the groups, the
// narrowing of the clients and, withClients, every client, in one snapshot:
// a change to a client's group and its narrowing that commits together is
// seen together, never half of it.
func (s *Store) ReadAssignments(ctx context.Context, withClients bool) (*Assignments, error) {
	opts := &sql.TxOptions{ReadOnly: true}
	if s.d != dialectSQLite {
		// A snapshot across the tables; SQLite transactions already are.
		opts.Isolation = sql.LevelRepeatableRead
	}
	tx, err := s.db.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // read-only
	a := &Assignments{}
	if withClients {
		if a.Clients, err = s.listClients(ctx, tx, ClientScope{All: true}); err != nil {
			return nil, err
		}
	}
	if a.Groups, err = s.pairsIn(ctx, tx, groupLocationsQuery); err != nil {
		return nil, err
	}
	if a.Narrowed, err = s.pairsIn(ctx, tx, clientLocationsQuery); err != nil {
		return nil, err
	}
	if a.Access, err = s.readAccess(ctx, tx); err != nil {
		return nil, err
	}
	return a, nil
}

// ClientLocationIDs returns the locations one client was narrowed to.
func (s *Store) ClientLocationIDs(ctx context.Context, clientID string) ([]string, error) {
	m, err := s.pairs(ctx, clientLocationQuery, clientID)
	return m[clientID], err
}

// scanStrings reads and closes rows of one text column.
func scanStrings(rows *sql.Rows) ([]string, error) {
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// effectiveLocations returns the locations a client may use: its group's,
// narrowed to its own if it has any.
func effectiveLocations(group, narrowed []string) []string {
	if len(narrowed) == 0 {
		return group
	}
	var out []string
	for _, l := range group {
		if slices.Contains(narrowed, l) {
			out = append(out, l)
		}
	}
	return out
}

func (s *Store) pairs(ctx context.Context, q string, args ...any) (map[string][]string, error) {
	return s.pairsIn(ctx, s.db, q, args...)
}

func (s *Store) pairsIn(ctx context.Context, db querier, q string, args ...any) (map[string][]string, error) {
	rows, err := s.query(ctx, db, q, args...)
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

// locationGroupIDs returns the groups that may use a location.
func (s *Store) locationGroupIDs(ctx context.Context, tx *sql.Tx, id string) ([]string, error) {
	rows, err := s.query(ctx, tx, `SELECT group_id FROM group_locations WHERE location_id = ?`, id)
	if err != nil {
		return nil, err
	}
	return scanStrings(rows)
}

// sameIDs reports whether a and b have the same IDs, in any order.
func sameIDs(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

// SetLocationGroups replaces the groups that may use a location. The group
// "" stands for the clients without a group. It returns ErrNoGroup or
// ErrNoLocation when one of them does not exist.
func (s *Store) SetLocationGroups(ctx context.Context, locationID string, groupIDs []string) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error { return s.setLocationGroups(ctx, tx, locationID, groupIDs) })
}

func (s *Store) setLocationGroups(ctx context.Context, tx *sql.Tx, locationID string, groupIDs []string) error {
	if err := s.checkLocation(ctx, tx, locationID); err != nil {
		return err
	}
	if _, err := s.exec(ctx, tx, `DELETE FROM group_locations WHERE location_id = ?`, locationID); err != nil {
		return err
	}
	for _, g := range groupIDs {
		if err := s.checkGroup(ctx, tx, g); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `INSERT INTO group_locations (group_id, location_id) VALUES (?, ?)`, g, locationID); err != nil {
			return wrapErr(err)
		}
	}
	return nil
}

// SetClientLocations narrows a client to the given locations; none means
// all of its group's. It returns ErrNoLocation for an unknown location.
func (s *Store) SetClientLocations(ctx context.Context, clientID string, locationIDs []string) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		var one int
		if err := s.queryRow(ctx, tx, `SELECT 1 FROM clients WHERE id = ?`, clientID).Scan(&one); err != nil {
			return wrapErr(err)
		}
		return s.setClientLocations(ctx, tx, clientID, locationIDs)
	})
}

func (s *Store) setClientLocations(ctx context.Context, tx *sql.Tx, clientID string, locationIDs []string) error {
	if _, err := s.exec(ctx, tx, `DELETE FROM client_locations WHERE client_id = ?`, clientID); err != nil {
		return err
	}
	for _, l := range locationIDs {
		if err := s.checkLocation(ctx, tx, l); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `INSERT INTO client_locations (client_id, location_id) VALUES (?, ?)`, clientID, l); err != nil {
			return wrapErr(err)
		}
	}
	return nil
}

// checkLocation returns ErrNoLocation when the location id does not exist.
func (s *Store) checkLocation(ctx context.Context, tx *sql.Tx, id string) error {
	if id == MainLocation {
		return nil
	}
	var one int
	err := s.queryRow(ctx, tx, `SELECT 1 FROM locations WHERE id = ?`, id).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoLocation
	}
	return err
}

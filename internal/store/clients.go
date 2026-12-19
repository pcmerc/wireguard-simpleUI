package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

const clientColumns = `id, name, email, notes, enabled, public_key, private_key, preshared_key, addresses,
	allowed_ips, routed_ips, dns, mtu, keepalive, filter_enabled, filter_rules, group_id, owner_id,
	expires_at, created_by, created_at, updated_at`

func encodeList(v []string) string {
	if v == nil {
		v = []string{}
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func decodeList(s string) []string {
	var v []string
	if s == "" {
		return nil
	}
	_ = json.Unmarshal([]byte(s), &v)
	return v
}

func scanClient(r scanner) (*Client, error) {
	c := &Client{}
	var addrs, allowed, routed, dns, rules string
	err := r.Scan(&c.ID, &c.Name, &c.Email, &c.Notes, &c.Enabled, &c.PublicKey, &c.PrivateKey, &c.PresharedKey,
		&addrs, &allowed, &routed, &dns, &c.MTU, &c.Keepalive, &c.FilterEnabled, &rules, &c.GroupID, &c.OwnerID,
		&c.ExpiresAt, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return nil, wrapErr(err)
	}
	c.Addresses = decodeList(addrs)
	c.AllowedIPs = decodeList(allowed)
	c.RoutedIPs = decodeList(routed)
	c.DNS = decodeList(dns)
	c.FilterRules = decodeList(rules)
	return c, nil
}

// CreateClient inserts c, narrowed to locations when there are any (none:
// all of its group's), in one transaction. It returns ErrNoGroup when c's
// group does not exist and ErrNoLocation for an unknown location.
func (s *Store) CreateClient(ctx context.Context, c *Client, locations ...string) error {
	if c.ID == "" {
		c.ID = secure.RandomID()
	}
	t := now()
	c.CreatedAt, c.UpdatedAt = t, t
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		if err := s.checkGroup(ctx, tx, c.GroupID); err != nil {
			return err
		}
		_, err := s.exec(ctx, tx, `INSERT INTO clients (`+clientColumns+`) VALUES (`+placeholders(22)+`)`,
			c.ID, c.Name, c.Email, c.Notes, c.Enabled, c.PublicKey, c.PrivateKey, c.PresharedKey,
			encodeList(c.Addresses), encodeList(c.AllowedIPs), encodeList(c.RoutedIPs), encodeList(c.DNS),
			c.MTU, c.Keepalive, c.FilterEnabled, encodeList(c.FilterRules), c.GroupID, c.OwnerID,
			c.ExpiresAt, c.CreatedBy, c.CreatedAt, c.UpdatedAt)
		if err != nil {
			return wrapErr(err)
		}
		if len(locations) == 0 {
			return nil
		}
		return s.setClientLocations(ctx, tx, c.ID, locations)
	})
}

// ErrChanged is returned when a client changed after it was loaded, so
// writing what was loaded back would undo that change.
var ErrChanged = errors.New("store: the client was changed meanwhile")

// UpdateClient writes the fields of c that the client form edits; prev is
// the client as it was loaded before those fields were changed. Keys are
// left alone (SetClientKeys and SetClientPresharedKey write them). It
// returns ErrChanged when the stored client no longer matches prev,
// ErrNotFound when it does not exist and ErrNoGroup when c's group does not
// exist.
func (s *Store) UpdateClient(ctx context.Context, c, prev *Client) error {
	return s.updateClient(ctx, c, prev, false, nil)
}

// UpdateClientLocations is UpdateClient that also narrows the client to
// locations (none: all of its group's), in the same transaction. It returns
// ErrNoLocation for an unknown location.
func (s *Store) UpdateClientLocations(ctx context.Context, c, prev *Client, locations []string) error {
	return s.updateClient(ctx, c, prev, true, locations)
}

func (s *Store) updateClient(ctx context.Context, c, prev *Client, setLocations bool, locations []string) error {
	if prev == nil || prev.ID != c.ID {
		return errors.New("store: update of a client without the client it was loaded as")
	}
	t := now()
	err := s.lockedTx(ctx, func(tx *sql.Tx) error {
		cur, err := scanClient(s.queryRow(ctx, tx, `SELECT `+clientColumns+` FROM clients WHERE id = ?`, c.ID))
		if err != nil {
			return err
		}
		if !sameForm(cur, prev) {
			return ErrChanged
		}
		if err := s.checkGroup(ctx, tx, c.GroupID); err != nil {
			return err
		}
		_, err = s.exec(ctx, tx, `UPDATE clients SET name = ?, email = ?, notes = ?, enabled = ?, addresses = ?,
			allowed_ips = ?, routed_ips = ?, dns = ?, mtu = ?, keepalive = ?, filter_enabled = ?, filter_rules = ?,
			group_id = ?, owner_id = ?, expires_at = ?, updated_at = ? WHERE id = ?`,
			c.Name, c.Email, c.Notes, c.Enabled, encodeList(c.Addresses), encodeList(c.AllowedIPs),
			encodeList(c.RoutedIPs), encodeList(c.DNS), c.MTU, c.Keepalive, c.FilterEnabled, encodeList(c.FilterRules),
			c.GroupID, c.OwnerID, c.ExpiresAt, t, c.ID)
		if err != nil {
			return wrapErr(err)
		}
		// The keys are whatever is stored now, not what was loaded.
		c.PublicKey, c.PrivateKey, c.PresharedKey = cur.PublicKey, cur.PrivateKey, cur.PresharedKey
		if !setLocations {
			return nil
		}
		return s.setClientLocations(ctx, tx, c.ID, locations)
	})
	if err == nil {
		c.UpdatedAt = t
	}
	return err
}

// sameForm reports whether a and b agree on every field UpdateClient
// writes.
func sameForm(a, b *Client) bool {
	return a.Name == b.Name && a.Email == b.Email && a.Notes == b.Notes && a.Enabled == b.Enabled &&
		encodeList(a.Addresses) == encodeList(b.Addresses) && encodeList(a.AllowedIPs) == encodeList(b.AllowedIPs) &&
		encodeList(a.RoutedIPs) == encodeList(b.RoutedIPs) && encodeList(a.DNS) == encodeList(b.DNS) &&
		a.MTU == b.MTU && a.Keepalive == b.Keepalive && a.FilterEnabled == b.FilterEnabled &&
		encodeList(a.FilterRules) == encodeList(b.FilterRules) && a.GroupID == b.GroupID &&
		a.OwnerID == b.OwnerID && a.ExpiresAt == b.ExpiresAt
}

// SetClientKeys replaces the key pair of a client (private is "" when the
// device holds it) and nothing else. It returns ErrNotFound when the client
// does not exist and ErrConflict when the public key is in use.
func (s *Store) SetClientKeys(ctx context.Context, id, public, private string) error {
	return s.setClientColumns(ctx, id, `public_key = ?, private_key = ?`, public, private)
}

// SetClientPresharedKey replaces the preshared key of a client ("" for
// none) and nothing else. It returns ErrNotFound when the client does not
// exist.
func (s *Store) SetClientPresharedKey(ctx context.Context, id, psk string) error {
	return s.setClientColumns(ctx, id, `preshared_key = ?`, psk)
}

// setClientColumns updates the columns of set (from the code, never from
// input) of one client.
func (s *Store) setClientColumns(ctx context.Context, id, set string, args ...any) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		// MySQL counts only changed rows, so RowsAffected cannot tell
		// whether the client exists.
		var one int
		if err := s.queryRow(ctx, tx, `SELECT 1 FROM clients WHERE id = ?`, id).Scan(&one); err != nil {
			return wrapErr(err)
		}
		_, err := s.exec(ctx, tx, `UPDATE clients SET `+set+`, updated_at = ? WHERE id = ?`, append(args, now(), id)...) //nolint:gosec // set is a constant
		return wrapErr(err)
	})
}

// checkGroup returns ErrNoGroup when the group id ("" for none) does not
// exist.
func (s *Store) checkGroup(ctx context.Context, tx *sql.Tx, id string) error {
	if id == "" {
		return nil
	}
	var one int
	err := s.queryRow(ctx, tx, `SELECT 1 FROM app_groups WHERE id = ?`, id).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoGroup
	}
	return err
}

// GetClient returns a client by ID.
func (s *Store) GetClient(ctx context.Context, id string) (*Client, error) {
	return scanClient(s.queryRow(ctx, s.db, `SELECT `+clientColumns+` FROM clients WHERE id = ?`, id))
}

// ClientScope restricts which clients a query returns.
type ClientScope struct {
	All      bool     // every client (administrators, internal use)
	GroupIDs []string // clients assigned to these groups
	OwnerID  string   // clients owned by this user
}

// ListClients returns the clients visible within scope, ordered by name.
func (s *Store) ListClients(ctx context.Context, scope ClientScope) ([]*Client, error) {
	return s.listClients(ctx, s.db, scope)
}

func (s *Store) listClients(ctx context.Context, db querier, scope ClientScope) ([]*Client, error) {
	q := `SELECT ` + clientColumns + ` FROM clients`
	var (
		conds []string
		args  []any
	)
	if !scope.All {
		if len(scope.GroupIDs) > 0 {
			conds = append(conds, `group_id IN (`+placeholders(len(scope.GroupIDs))+`)`)
			for _, g := range scope.GroupIDs {
				args = append(args, g)
			}
		}
		if scope.OwnerID != "" {
			conds = append(conds, `owner_id = ?`)
			args = append(args, scope.OwnerID)
		}
		if len(conds) == 0 {
			return nil, nil // nothing in scope
		}
		q += ` WHERE ` + strings.Join(conds, " OR ")
	}
	q += ` ORDER BY name, id`
	rows, err := s.query(ctx, db, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Client
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CountClientsOwnedBy returns the number of clients owned by a user.
func (s *Store) CountClientsOwnedBy(ctx context.Context, userID string) (int64, error) {
	var n int64
	err := s.queryRow(ctx, s.db, `SELECT COUNT(*) FROM clients WHERE owner_id = ?`, userID).Scan(&n)
	return n, err
}

// DeleteClient removes a client and its one-time links.
func (s *Store) DeleteClient(ctx context.Context, id string) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		if _, err := s.exec(ctx, tx, `DELETE FROM one_time_links WHERE client_id = ?`, id); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `DELETE FROM client_locations WHERE client_id = ?`, id); err != nil {
			return err
		}
		res, err := s.exec(ctx, tx, `DELETE FROM clients WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// SetClientEnabled toggles a client.
func (s *Store) SetClientEnabled(ctx context.Context, id string, enabled bool) error {
	_, err := s.exec(ctx, s.db, `UPDATE clients SET enabled = ?, updated_at = ? WHERE id = ?`, enabled, now(), id)
	return err
}

// DisableExpiredClients disables enabled clients whose expiry has passed and
// returns them.
func (s *Store) DisableExpiredClients(ctx context.Context, at int64) ([]*Client, error) {
	var out []*Client
	err := s.tx(ctx, func(tx *sql.Tx) error {
		rows, err := s.query(ctx, tx, `SELECT `+clientColumns+` FROM clients WHERE enabled = ? AND expires_at > 0 AND expires_at <= ?`, true, at)
		if err != nil {
			return err
		}
		for rows.Next() {
			c, err := scanClient(rows)
			if err != nil {
				rows.Close()
				return err
			}
			out = append(out, c)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, c := range out {
			if _, err := s.exec(ctx, tx, `UPDATE clients SET enabled = ?, updated_at = ? WHERE id = ?`, false, at, c.ID); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

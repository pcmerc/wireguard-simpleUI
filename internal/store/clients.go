package store

import (
	"context"
	"database/sql"
	"encoding/json"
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

// CreateClient inserts c.
func (s *Store) CreateClient(ctx context.Context, c *Client) error {
	if c.ID == "" {
		c.ID = secure.RandomID()
	}
	t := now()
	c.CreatedAt, c.UpdatedAt = t, t
	_, err := s.exec(ctx, s.db, `INSERT INTO clients (`+clientColumns+`) VALUES (`+placeholders(22)+`)`,
		c.ID, c.Name, c.Email, c.Notes, c.Enabled, c.PublicKey, c.PrivateKey, c.PresharedKey,
		encodeList(c.Addresses), encodeList(c.AllowedIPs), encodeList(c.RoutedIPs), encodeList(c.DNS),
		c.MTU, c.Keepalive, c.FilterEnabled, encodeList(c.FilterRules), c.GroupID, c.OwnerID,
		c.ExpiresAt, c.CreatedBy, c.CreatedAt, c.UpdatedAt)
	return wrapErr(err)
}

// UpdateClient writes all mutable fields of c.
func (s *Store) UpdateClient(ctx context.Context, c *Client) error {
	c.UpdatedAt = now()
	res, err := s.exec(ctx, s.db, `UPDATE clients SET name = ?, email = ?, notes = ?, enabled = ?, public_key = ?,
		private_key = ?, preshared_key = ?, addresses = ?, allowed_ips = ?, routed_ips = ?, dns = ?, mtu = ?,
		keepalive = ?, filter_enabled = ?, filter_rules = ?, group_id = ?, owner_id = ?, expires_at = ?, updated_at = ?
		WHERE id = ?`,
		c.Name, c.Email, c.Notes, c.Enabled, c.PublicKey, c.PrivateKey, c.PresharedKey,
		encodeList(c.Addresses), encodeList(c.AllowedIPs), encodeList(c.RoutedIPs), encodeList(c.DNS), c.MTU,
		c.Keepalive, c.FilterEnabled, encodeList(c.FilterRules), c.GroupID, c.OwnerID, c.ExpiresAt, c.UpdatedAt, c.ID)
	if err != nil {
		return wrapErr(err)
	}
	_ = res
	return nil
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
	rows, err := s.query(ctx, s.db, q, args...)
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
	return s.tx(ctx, func(tx *sql.Tx) error {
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

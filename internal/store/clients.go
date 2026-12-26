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
	"sort"
	"strings"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

const clientColumns = `id, name, email, notes, enabled, public_key, private_key, preshared_key, addresses,
	allowed_ips, routed_ips, dns, mtu, keepalive, filter_enabled, filter_rules, group_id, owner_id,
	expires_at, sign_in_exempt, keep_without_owner, keep_unused, idle_from, idle_noted, key_pending, handed_at, owned_from, created_by, created_at, updated_at, bandwidth`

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
		&c.ExpiresAt, &c.SignInExempt, &c.KeepWithoutOwner, &c.KeepUnused, &c.IdleFrom, &c.IdleNoted, &c.KeyPending, &c.HandedAt, &c.OwnedFrom, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt, &c.Bandwidth)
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

// ErrQuota is returned when a client would give its owner more clients
// than they may own.
var ErrQuota = errors.New("store: the owner has as many clients as allowed")

// CreateClient inserts c, narrowed to locations when there are any (none:
// all of its group's), in one transaction. It returns ErrNoGroup when c's
// group does not exist, ErrNoOwner when its owner does not, and
// ErrNoLocation for an unknown location.
func (s *Store) CreateClient(ctx context.Context, c *Client, locations ...string) error {
	return s.CreateClientWithin(ctx, c, -1, locations...)
}

// CreateClientWithin is CreateClient for an owner who may own at most
// maxOwned clients (negative: no limit): it counts the clients of c's owner
// in the same transaction and returns ErrQuota, writing nothing, when they
// already have maxOwned. Creations at the same moment are counted one after
// the other, on every server sharing the database.
func (s *Store) CreateClientWithin(ctx context.Context, c *Client, maxOwned int64, locations ...string) error {
	return s.PlaceClient(ctx, c, maxOwned, nil, locations...)
}

// Place checks a client that is about to be stored, and chooses its
// addresses, from all clients there are and the settings, which setting
// reads. None of them can change until the client is stored, on any server
// that uses the database. It can be called more than once, and its error is
// returned with nothing written.
type Place func(all []*Client, setting func(name string) (val string, had bool, err error)) error

func (s *Store) place(ctx context.Context, tx *sql.Tx, place Place) error {
	if place == nil {
		return nil
	}
	all, err := s.listClients(ctx, tx, ClientScope{All: true})
	if err != nil {
		return err
	}
	return place(all, func(name string) (string, bool, error) { return s.getSetting(ctx, tx, name) })
}

// PlaceClient is CreateClientWithin for a client that place completes.
func (s *Store) PlaceClient(ctx context.Context, c *Client, maxOwned int64, place Place, locations ...string) error {
	if c.ID == "" {
		c.ID = secure.RandomID()
	}
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		if err := s.place(ctx, tx, place); err != nil {
			return err
		}
		t := now()
		c.CreatedAt, c.UpdatedAt = t, t
		if err := s.checkGroup(ctx, tx, c.GroupID); err != nil {
			return err
		}
		if err := s.checkOwner(ctx, tx, c.OwnerID); err != nil {
			return err
		}
		if maxOwned >= 0 {
			var n int64
			if err := s.queryRow(ctx, tx, `SELECT COUNT(*) FROM clients WHERE owner_id = ?`, c.OwnerID).Scan(&n); err != nil {
				return err
			}
			if n >= maxOwned {
				return ErrQuota
			}
		}
		if err := s.insertClient(ctx, tx, c); err != nil {
			return err
		}
		if len(locations) == 0 {
			return nil
		}
		return s.setClientLocations(ctx, tx, c.ID, locations)
	})
}

// insertClient writes the row of a new client.
func (s *Store) insertClient(ctx context.Context, tx *sql.Tx, c *Client) error {
	_, err := s.exec(ctx, tx, `INSERT INTO clients (`+clientColumns+`) VALUES (`+placeholders(31)+`)`,
		c.ID, c.Name, c.Email, c.Notes, c.Enabled, c.PublicKey, c.PrivateKey, c.PresharedKey,
		encodeList(c.Addresses), encodeList(c.AllowedIPs), encodeList(c.RoutedIPs), encodeList(c.DNS),
		c.MTU, c.Keepalive, c.FilterEnabled, encodeList(c.FilterRules), c.GroupID, c.OwnerID,
		c.ExpiresAt, c.SignInExempt, c.KeepWithoutOwner, c.KeepUnused, c.IdleFrom, c.IdleNoted, c.KeyPending, c.HandedAt, c.OwnedFrom, c.CreatedBy, c.CreatedAt, c.UpdatedAt, c.Bandwidth.encode())
	return wrapErr(err)
}

// ErrChanged is returned when a client changed after it was loaded, so
// writing what was loaded back would undo that change.
var ErrChanged = errors.New("store: the client was changed meanwhile")

// ClientVersion identifies what the client form shows and saves of a client:
// the fields UpdateClient writes and the locations it is narrowed to (none:
// not narrowed). Keys are not part of it: they change on their own.
func ClientVersion(c *Client, narrowed []string) string {
	n := append([]string{}, narrowed...)
	sort.Strings(n)
	b, _ := json.Marshal([]any{c.ID, c.Name, c.Email, c.Notes, c.Enabled,
		encodeList(c.Addresses), encodeList(c.AllowedIPs), encodeList(c.RoutedIPs), encodeList(c.DNS),
		c.MTU, c.Keepalive, c.FilterEnabled, encodeList(c.FilterRules), c.GroupID, c.OwnerID, c.ExpiresAt, c.SignInExempt,
		c.KeepWithoutOwner, c.KeepUnused, c.Bandwidth, n})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// UpdateClient writes the fields of c that the client form edits; version is
// ClientVersion of the client as the form showed it. Keys are left alone
// (SetClientKeys and SetClientPresharedKey write them). It returns
// ErrChanged when the stored client and its narrowing no longer have that
// version, ErrNotFound when it does not exist, and ErrNoGroup and ErrNoOwner
// when c's group or owner does not exist.
func (s *Store) UpdateClient(ctx context.Context, c *Client, version string) error {
	return s.UpdatePlacedClient(ctx, c, version, nil, false, nil)
}

// UpdateClientLocations is UpdateClient that also narrows the client to
// locations (none: all of its group's), in the same transaction. It returns
// ErrNoLocation for an unknown location.
func (s *Store) UpdateClientLocations(ctx context.Context, c *Client, version string, locations []string) error {
	return s.UpdatePlacedClient(ctx, c, version, nil, true, locations)
}

// UpdatePlacedClient is UpdateClientLocations, or UpdateClient without
// setLocations, for a client that place completes. A client that was cut off
// with its owner's account, and has no owner any more, is disabled, as when
// that account is deleted: nobody asked for it to work again.
func (s *Store) UpdatePlacedClient(ctx context.Context, c *Client, version string, place Place, setLocations bool, locations []string) error {
	if version == "" {
		return errors.New("store: update of a client without the version it was loaded at")
	}
	t := now()
	err := s.lockedTx(ctx, func(tx *sql.Tx) error {
		if err := s.place(ctx, tx, place); err != nil {
			return err
		}
		// The row stays locked until the commit, so a writer that does
		// not take the assignment lock (enable, expiry, owner removal)
		// either commits first and is seen here, or waits.
		cur, err := scanClient(s.queryRow(ctx, tx, `SELECT `+clientColumns+` FROM clients WHERE id = ?`+s.forUpdate(), c.ID))
		if err != nil {
			return err
		}
		narrowed, err := s.pairsIn(ctx, tx, clientLocationQuery, c.ID)
		if err != nil {
			return err
		}
		if ClientVersion(cur, narrowed[c.ID]) != version {
			return ErrChanged
		}
		if err := s.checkGroup(ctx, tx, c.GroupID); err != nil {
			return err
		}
		if err := s.checkOwner(ctx, tx, c.OwnerID); err != nil {
			return err
		}
		if c.OwnerID != cur.OwnerID && cur.OwnerID != "" {
			if err := s.leaveOwner(ctx, tx, c, cur); err != nil {
				return err
			}
		}
		idle := cur.IdleFrom
		if c.Enabled && !cur.Enabled || c.OwnerID != cur.OwnerID {
			idle = t
		}
		_, err = s.exec(ctx, tx, `UPDATE clients SET name = ?, email = ?, notes = ?, enabled = ?, addresses = ?,
			allowed_ips = ?, routed_ips = ?, dns = ?, mtu = ?, keepalive = ?, filter_enabled = ?, filter_rules = ?,
			group_id = ?, owner_id = ?, expires_at = ?, sign_in_exempt = ?, keep_without_owner = ?, keep_unused = ?,
			bandwidth = ?, idle_from = ?, updated_at = ? WHERE id = ?`,
			c.Name, c.Email, c.Notes, c.Enabled, encodeList(c.Addresses), encodeList(c.AllowedIPs),
			encodeList(c.RoutedIPs), encodeList(c.DNS), c.MTU, c.Keepalive, c.FilterEnabled, encodeList(c.FilterRules),
			c.GroupID, c.OwnerID, c.ExpiresAt, c.SignInExempt, c.KeepWithoutOwner, c.KeepUnused, c.Bandwidth.encode(), idle, t, c.ID)
		if err != nil {
			return wrapErr(err)
		}
		c.HandedAt, c.OwnedFrom, c.IdleFrom = cur.HandedAt, cur.OwnedFrom, idle
		if c.OwnerID != cur.OwnerID {
			if err := s.lockClient(ctx, tx, c.ID); err != nil {
				return err
			}
			c.HandedAt, c.OwnedFrom = t, t
			if _, err := s.exec(ctx, tx, `UPDATE clients SET handed_at = ?, owned_from = ? WHERE id = ?`, t, t, c.ID); err != nil {
				return err
			}
		}
		if c.OwnerID != cur.OwnerID || c.GroupID != cur.GroupID {
			// Whoever has a link to it got it from its people before.
			if _, err := s.exec(ctx, tx, `DELETE FROM one_time_links WHERE client_id = ?`, c.ID); err != nil {
				return err
			}
		}
		if c.GroupID != cur.GroupID {
			hours, err := s.signInHours(ctx, tx, c.GroupID)
			if err != nil {
				return err
			}
			if err := s.capUnlocks(ctx, tx, hours, `id = ?`, c.ID); err != nil {
				return err
			}
		}
		// The keys are whatever is stored now, not what was loaded.
		c.PublicKey, c.PrivateKey, c.PresharedKey, c.KeyPending = cur.PublicKey, cur.PrivateKey, cur.PresharedKey, cur.KeyPending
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

// leaveOwner changes what c, saved over cur, has from an owner that it does
// not have any more.
func (s *Store) leaveOwner(ctx context.Context, tx *sql.Tx, c, cur *Client) error {
	var role string
	var off bool
	err := s.queryRow(ctx, tx, `SELECT role, disabled FROM app_users WHERE id = ?`, cur.OwnerID).Scan(&role, &off)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	if off && cur.Enabled && !cur.KeepWithoutOwner && c.OwnerID == "" && !c.KeepWithoutOwner {
		c.Enabled = false
	}
	if selfService(role) && c.Email == cur.Email {
		c.Email = "" // see DeleteUser
	}
	return nil
}

// selfService reports whether accounts with role may choose an address for
// their clients, but not to whom the server writes.
func selfService(role string) bool { return role == "user" || role == "viewer" }

// forUpdate returns the clause that locks the rows a SELECT reads until the
// transaction ends. SQLite transactions here take the write lock when they
// begin, so they need none.
func (s *Store) forUpdate() string {
	if s.d == dialectSQLite {
		return ""
	}
	return " FOR UPDATE"
}

// SetClientKeys replaces the key pair of the client c (private is "" when
// the device holds it), which is no longer awaited then, and nothing else, and
// revokes its one-time links in the same transaction: they would hand out the
// new key. c.HandedAt goes with the key: see Client. It returns
// ErrNotFound when the client does not exist, ErrChanged when its group or
// owner, which decide who may change it, are no longer those of c, and
// ErrConflict when the public key is in use.
func (s *Store) SetClientKeys(ctx context.Context, c *Client, public, private string) error {
	return s.setClientColumns(ctx, c, true, func(tx *sql.Tx) error { return s.lockClient(ctx, tx, c.ID) },
		`public_key = ?, private_key = ?, key_pending = ?, handed_at = ?, idle_from = ?`, public, private, false, c.HandedAt, now())
}

// SetupClient uses up the setup link with tokenHash to the client c and
// makes public, whose private half only the device has, the client's key in
// its place: a private key stored for the client is deleted. As in
// SetClientKeys, c.HandedAt goes with the key, the client is locked and its
// other links are revoked. e is
// written in the same transaction: a setup that cannot be recorded changes
// nothing. It returns false when the link was used, revoked or has expired,
// or the client is gone, disabled or expired, and ErrConflict, leaving the
// link as it was, when the key is in use.
func (s *Store) SetupClient(ctx context.Context, tokenHash string, at int64, c *Client, public string, e *AuditEntry) (bool, error) {
	done := false
	err := s.retryTx(ctx, func(tx *sql.Tx) error {
		done = false
		// The client first, as everything else that changes its links.
		var enabled bool
		var expires int64
		err := s.queryRow(ctx, tx, `SELECT enabled, expires_at FROM clients WHERE id = ?`+s.forUpdate(), c.ID).Scan(&enabled, &expires)
		if errors.Is(err, sql.ErrNoRows) || err == nil && (!enabled || expires > 0 && expires <= at) {
			return nil
		}
		if err != nil {
			return err
		}
		res, err := s.exec(ctx, tx, `UPDATE one_time_links SET used_at = ? WHERE token_hash = ? AND client_id = ? AND kind = ? AND used_at = 0 AND expires_at > ? AND created_at <= ?`,
			at, tokenHash, c.ID, LinkSetup, at, notAhead(at))
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil || n != 1 {
			return err
		}
		if _, err := s.exec(ctx, tx, `UPDATE clients SET public_key = ?, private_key = '', key_pending = ?, handed_at = ?, idle_from = ?, updated_at = ? WHERE id = ?`, public, false, c.HandedAt, at, at, c.ID); err != nil {
			return wrapErr(err)
		}
		if err := s.lockClient(ctx, tx, c.ID); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `DELETE FROM one_time_links WHERE client_id = ? AND token_hash <> ?`, c.ID, tokenHash); err != nil {
			return err
		}
		done = true
		return s.addAudit(ctx, tx, e)
	})
	if err != nil {
		return false, err
	}
	return done, nil
}

// RepeatSetup reports whether the client id was set up with public through
// the setup link with tokenHash at since or later, and is as it was then:
// its configuration may be given to the device again. e is written in the
// same transaction.
func (s *Store) RepeatSetup(ctx context.Context, tokenHash string, at, since int64, id, public string, e *AuditEntry) (bool, error) {
	same := false
	err := s.retryTx(ctx, func(tx *sql.Tx) error {
		same = false
		c, err := scanClient(s.queryRow(ctx, tx, `SELECT `+clientColumns+` FROM clients WHERE id = ?`+s.forUpdate(), id))
		if errors.Is(err, ErrNotFound) {
			return nil
		} else if err != nil {
			return err
		}
		if c.PublicKey != public || c.PrivateKey != "" || c.KeyPending || !c.Enabled || c.ExpiresAt > 0 && c.ExpiresAt <= at {
			return nil
		}
		var n int
		if err := s.queryRow(ctx, tx, `SELECT COUNT(*) FROM one_time_links WHERE token_hash = ? AND client_id = ? AND kind = ? AND used_at > 0 AND used_at >= ?`,
			tokenHash, id, LinkSetup, since).Scan(&n); err != nil || n == 0 {
			return err
		}
		same = true
		return s.addAudit(ctx, tx, e)
	})
	return same && err == nil, err
}

// SetClientPresharedKey replaces the preshared key of the client c ("" for
// none) and nothing else, and revokes its one-time links, as SetClientKeys
// does and with its errors.
func (s *Store) SetClientPresharedKey(ctx context.Context, c *Client, psk string) error {
	return s.setClientColumns(ctx, c, true, nil, `preshared_key = ?, idle_from = ?`, psk, now())
}

// SetClientEnabled enables or disables the client c and changes nothing
// else, with the errors of SetClientKeys.
func (s *Store) SetClientEnabled(ctx context.Context, c *Client, enabled bool) error {
	if !enabled {
		return s.setClientColumns(ctx, c, false, nil, `enabled = ?`, false)
	}
	return s.setClientColumns(ctx, c, false, nil, `enabled = ?, idle_from = ?`, true, now())
}

// setClientColumns updates the columns of set (from the code, never from
// input) of the client c, if its group and owner are still those of c: the
// access to c was checked with them. With revokeLinks, the client's
// one-time links are deleted in the same transaction, in which also, when
// not nil, runs.
func (s *Store) setClientColumns(ctx context.Context, c *Client, revokeLinks bool, also func(*sql.Tx) error, set string, args ...any) error {
	return s.retryTx(ctx, func(tx *sql.Tx) error {
		if err := s.checkClientScope(ctx, tx, c); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `UPDATE clients SET `+set+`, updated_at = ? WHERE id = ?`, append(args, now(), c.ID)...); err != nil { //nolint:gosec // set is a constant
			return wrapErr(err)
		}
		if also != nil {
			if err := also(tx); err != nil {
				return err
			}
		}
		if revokeLinks {
			_, err := s.exec(ctx, tx, `DELETE FROM one_time_links WHERE client_id = ?`, c.ID)
			return err
		}
		return nil
	})
}

// checkClientScope returns ErrNotFound when the client c no longer exists,
// and ErrChanged when its group or owner, with which the access to c was
// checked, are no longer those of c. On MySQL and PostgreSQL it locks the
// client's row until tx ends.
func (s *Store) checkClientScope(ctx context.Context, tx *sql.Tx, c *Client) error {
	var group, owner string
	if err := s.queryRow(ctx, tx, `SELECT group_id, owner_id FROM clients WHERE id = ?`+s.forUpdate(), c.ID).Scan(&group, &owner); err != nil {
		return wrapErr(err)
	}
	if group != c.GroupID || owner != c.OwnerID {
		return ErrChanged
	}
	return nil
}

// Handovers returns a mark that is another one once a client was given to
// someone else.
func (s *Store) Handovers(ctx context.Context) (string, error) {
	var n int64
	var sum string // MySQL and PostgreSQL add up to a decimal number
	err := s.queryRow(ctx, s.db, `SELECT COUNT(*), CAST(COALESCE(SUM(handed_at), 0) AS CHAR(40)) FROM clients WHERE handed_at > 0`).Scan(&n, &sum)
	return fmt.Sprintf("%d %s", n, strings.TrimSpace(sum)), err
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

// ErrNoOwner is returned for a client of an account that does not exist.
var ErrNoOwner = errors.New("store: the owner does not exist")

// checkOwner returns ErrNoOwner when the account id ("" for none) does not
// exist: one that is deleted at the same moment must not leave a client that
// works (see DeleteUser).
func (s *Store) checkOwner(ctx context.Context, tx *sql.Tx, id string) error {
	if id == "" {
		return nil
	}
	var one int
	err := s.queryRow(ctx, tx, `SELECT 1 FROM app_users WHERE id = ?`, id).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoOwner
	}
	return err
}

// ReleaseOrphans does what DeleteUser does for clients of accounts that do
// not exist, which versions before 0.14.6 could leave (see checkOwner), and
// returns the names of those it disabled.
func (s *Store) ReleaseOrphans(ctx context.Context) (disabled []string, err error) {
	const orphan = `owner_id <> '' AND owner_id NOT IN (SELECT id FROM app_users)`
	err = s.lockedTx(ctx, func(tx *sql.Tx) error {
		disabled = nil
		var n int
		if err := s.queryRow(ctx, tx, `SELECT COUNT(*) FROM clients WHERE `+orphan).Scan(&n); err != nil || n == 0 {
			return err
		}
		if err := s.revokeLinksOf(ctx, tx, orphan); err != nil {
			return err
		}
		rows, err := s.query(ctx, tx, `SELECT name FROM clients WHERE `+orphan+` AND enabled = ? AND keep_without_owner = ? ORDER BY name, id`, true, false)
		if err != nil {
			return err
		}
		if disabled, err = scanStrings(rows); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `UPDATE clients SET enabled = ?, updated_at = ? WHERE `+orphan+` AND keep_without_owner = ?`, false, now(), false); err != nil {
			return err
		}
		// An address that the owner chose.
		if _, err := s.exec(ctx, tx, `UPDATE clients SET email = '' WHERE `+orphan+` AND created_by = owner_id`); err != nil {
			return err
		}
		_, err = s.exec(ctx, tx, `UPDATE clients SET owner_id = '' WHERE `+orphan)
		return err
	})
	if err != nil {
		return nil, err
	}
	return disabled, nil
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

// OnlyAsOwner reports whether the client c, which is in the scope, is so only
// because of its owner: then nothing from before it was given to them (see
// Client.HandedAt) is shown.
func (sc ClientScope) OnlyAsOwner(c *Client) bool {
	return !sc.All && !slices.Contains(sc.GroupIDs, c.GroupID)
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

// DeleteClient removes the client c and its one-time links, with the errors
// of SetClientKeys.
func (s *Store) DeleteClient(ctx context.Context, c *Client) error {
	id := c.ID
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		if err := s.checkClientScope(ctx, tx, c); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `DELETE FROM one_time_links WHERE client_id = ?`, id); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `DELETE FROM client_locations WHERE client_id = ?`, id); err != nil {
			return err
		}
		if err := s.clearClientHistory(ctx, tx, id); err != nil {
			return err
		}
		if err := s.lockClient(ctx, tx, id); err != nil {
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

// expireWait bounds disabling one client that expired or was not used.
const expireWait = 5 * time.Second

// DisableExpiredClients disables enabled clients whose expiry has passed, each
// together with writing the audit entry that entry returns for it, and calls
// did with that as soon as it is done. Each is on its own, so that many of
// them, or one that somebody else changes just now, do not hold up the others:
// with an error, others may be disabled all the same.
func (s *Store) DisableExpiredClients(ctx context.Context, at int64, entry func(*Client) *AuditEntry, did func(*Client, *AuditEntry)) error {
	rows, err := s.query(ctx, s.db, `SELECT `+clientColumns+` FROM clients WHERE enabled = ? AND expires_at > 0 AND expires_at <= ?`, true, at)
	if err != nil {
		return err
	}
	defer rows.Close()
	var found []*Client
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return err
		}
		found = append(found, c)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	var failed error
	for _, c := range found {
		if err := ctx.Err(); err != nil {
			return err
		}
		e := entry(c)
		if done, err := s.disableExpired(ctx, c.ID, at, e); err != nil {
			failed = err
		} else if done {
			did(c, e)
		}
	}
	return failed
}

// disableExpired disables a client unless it was given more time since it was
// read. The end of ctx does not cut it off, or nobody would know whether it
// did; and what waits for longer is not done later, as it is in a transaction.
func (s *Store) disableExpired(ctx context.Context, id string, at int64, e *AuditEntry) (bool, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), expireWait)
	defer cancel()
	done := false
	err := s.retryTx(ctx, func(tx *sql.Tx) error {
		done = false
		res, err := s.exec(ctx, tx, `UPDATE clients SET enabled = ?, updated_at = ? WHERE id = ? AND enabled = ? AND expires_at > 0 AND expires_at <= ?`, false, at, id, true, at)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		done = true
		return s.addAudit(ctx, tx, e)
	})
	return done && err == nil, err
}

// DisableUnusedClient disables the client c, which was last used at since
// at the latest, together with writing the audit entry e, and returns whether
// it did: not when it was used, changed or exempted since c was read. The end
// of ctx does not cut it off, as with those that expired.
func (s *Store) DisableUnusedClient(ctx context.Context, c *Client, since int64, e *AuditEntry) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), expireWait)
	defer cancel()
	done := false
	err := s.retryTx(ctx, func(tx *sql.Tx) error {
		done = false
		cur, err := scanClient(s.queryRow(ctx, tx, `SELECT `+clientColumns+` FROM clients WHERE id = ?`+s.forUpdate(), c.ID))
		if errors.Is(err, ErrNotFound) {
			return nil
		} else if err != nil {
			return err
		}
		if !cur.Enabled || cur.KeepUnused || cur.IdleFrom != c.IdleFrom || cur.OwnerID != c.OwnerID {
			return nil
		}
		var last int64
		if err := s.queryRow(ctx, tx, `SELECT COALESCE(MAX(last_seen), 0) FROM client_activity WHERE client_id = ?`, c.ID).Scan(&last); err != nil || last > since {
			return err
		}
		if _, err := s.exec(ctx, tx, `UPDATE clients SET enabled = ?, updated_at = ? WHERE id = ?`, false, now(), c.ID); err != nil {
			return err
		}
		done = true
		return s.addAudit(ctx, tx, e)
	})
	return done && err == nil, err
}

// NoteUnused records that the clients ids will be disabled soon for not
// being used, as known since at, or for at = 0 that they will not.
func (s *Store) NoteUnused(ctx context.Context, ids []string, at int64) error {
	if len(ids) == 0 {
		return nil
	}
	return s.retryTx(ctx, func(tx *sql.Tx) error {
		for _, id := range ids {
			if _, err := s.exec(ctx, tx, `UPDATE clients SET idle_noted = ? WHERE id = ?`, at, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// NotUnusedUntil records that the clients ids were not left unused until at,
// as they could not be used.
func (s *Store) NotUnusedUntil(ctx context.Context, ids []string, at int64) error {
	if len(ids) == 0 {
		return nil
	}
	return s.retryTx(ctx, func(tx *sql.Tx) error {
		for _, id := range ids {
			if _, err := s.exec(ctx, tx, `UPDATE clients SET idle_from = ?, idle_noted = 0 WHERE id = ? AND idle_from < ?`, at, id, at); err != nil {
				return err
			}
		}
		return nil
	})
}

// ClientsOff tells whether clients were disabled since it was last read.
type ClientsOff struct {
	Count int   // of those that are disabled
	Last  int64 // when one of them was changed last
}

// Add counts the client c.
func (o *ClientsOff) Add(c *Client) {
	if !c.Enabled {
		o.Count++
		o.Last = max(o.Last, c.UpdatedAt)
	}
}

// ClientsOff returns the ClientsOff of all clients.
func (s *Store) ClientsOff(ctx context.Context) (o ClientsOff, err error) {
	err = s.queryRow(ctx, s.db, `SELECT COUNT(*), COALESCE(MAX(updated_at), 0) FROM clients WHERE enabled = ?`, false).Scan(&o.Count, &o.Last)
	return o, err
}

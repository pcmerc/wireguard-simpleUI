package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

// The history says when and from where clients connected, and how much
// data they moved each day. It holds personal data: addresses of the
// clients' owners. It is kept for a limited time, goes with its client, and
// is not part of a backup.
//
// Each record names the client's owner at the time, so that a client that
// is given to someone else does not show them where its last owner was.

// MaxHistoryDays is the longest time the history can be kept.
const MaxHistoryDays = 365

// Connection is the time a client was connected to a location from one
// address. A client whose address changes, or that has a copy of its key in
// use elsewhere, has several at the same time.
type Connection struct {
	ID         string
	ClientID   string
	OwnerID    string // the client's owner at its start
	LocationID string
	Address    string // "" for the addresses beyond those kept apart
	Network    string // the network Address is in, to find new ones
	StartedAt  int64
	LastSeen   int64
	RxBytes    int64 // received from the client
	TxBytes    int64
	// NewNetwork says that the client had connected before, but from no
	// address in Network. SaveHistory sets it.
	NewNetwork bool

	ClientName string // set by ListConnections
	OwnerName  string
}

// Usage is what a client moved at a location on one day.
type Usage struct {
	ClientID   string // "": of one that was deleted, which counts for its owner only
	OwnerID    string
	LocationID string
	Day        int64 // days since 1970-01-01, in UTC
	RxBytes    int64
	TxBytes    int64
}

// Activity is what was last known of a client at a location: the traffic
// counters of the interface, to tell what was moved since, and when it was
// last connected (0: not since the history began).
type Activity struct {
	ClientID   string
	LocationID string
	RxBytes    int64
	TxBytes    int64
	LastSeen   int64
	OwnerID    string // the client's owner at LastSeen
	// Server is the host whose interface the counters are of, at the main
	// server: several can share the database. Elsewhere they are the
	// worker's, whichever server it reports to, and this is the public key
	// that they are of ("" in rows from before 0.14.8).
	Server string
}

// HistoryBatch is what happened since the last SaveHistory.
type HistoryBatch struct {
	// New are connections that started, Connections those that go on: all
	// have their totals.
	New, Connections []*Connection
	Usage            []Usage // moved since, to be added
	Activity         []Activity
	// Mark tells this batch from the others of Server; see HistoryMark.
	Mark   int64
	Server string
}

// historyBegan is the client and location ID of the row of client_activity
// whose last_seen is when the history began, and whose rx_bytes is the Mark
// of the last batch. It is there and not in the settings because it ends
// with the history, also when a backup is restored.
//
// Each server has a row more, with markRow as its location ID, for the Mark
// of its own last batch.
const historyBegan = ""

func markRow(server string) string {
	sum := sha256.Sum256([]byte(server))
	return "mark" + hex.EncodeToString(sum[:14]) // as long as an ID
}

// HistoryBegan returns since when the history is kept, or 0.
func (s *Store) HistoryBegan(ctx context.Context) (int64, error) {
	var at int64
	err := s.queryRow(ctx, s.db, `SELECT COALESCE(MAX(last_seen), 0) FROM client_activity WHERE client_id = ?`, historyBegan).Scan(&at)
	return at, err
}

// HistorySaved returns the Mark of the last batch that any server saved, or 0.
func (s *Store) HistorySaved(ctx context.Context) (int64, error) {
	return s.historyMark(ctx, s.db, historyBegan)
}

// HistoryMark returns the Mark of the last batch that server saved, or 0.
// When the connection to the database breaks, SaveHistory can fail although
// the batch was saved: this tells, also when another server saved one since.
// The database can still be about to commit it, as when a proxy in between gave
// up: so this waits for the row that every batch changes first.
func (s *Store) HistoryMark(ctx context.Context, server string) (mark int64, err error) {
	err = s.retryTx(ctx, func(tx *sql.Tx) error {
		var last int64
		err := s.queryRow(ctx, tx, `SELECT rx_bytes FROM client_activity WHERE client_id = ? AND location_id = ?`+s.forUpdate(), historyBegan, historyBegan).Scan(&last)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		mark, err = s.historyMark(ctx, tx, markRow(server))
		return err
	})
	return mark, err
}

func (s *Store) historyMark(ctx context.Context, q querier, row string) (int64, error) {
	var mark int64
	err := s.queryRow(ctx, q, `SELECT COALESCE(MAX(rx_bytes), 0) FROM client_activity WHERE client_id = ? AND location_id = ?`, historyBegan, row).Scan(&mark)
	return mark, err
}

// BeginHistory records that the history is kept from at on, unless it is
// already.
func (s *Store) BeginHistory(ctx context.Context, at int64) error {
	return s.retryTx(ctx, func(tx *sql.Tx) error {
		return s.putRow(ctx, tx, `client_activity WHERE client_id = ? AND location_id = ?`, []any{historyBegan, historyBegan},
			``, nil, // keep it as it is
			`INSERT INTO client_activity (client_id, location_id, rx_bytes, tx_bytes, last_seen, owner_id) VALUES (?, ?, 0, 0, ?, '')`, []any{historyBegan, historyBegan, at})
	})
}

// putRow updates the row that where (a table and its condition) selects, or
// inserts it when there is none. The affected rows of an UPDATE do not tell:
// MySQL counts only those that changed.
func (s *Store) putRow(ctx context.Context, tx *sql.Tx, where string, key []any, update string, set []any, insert string, vals []any) error {
	var n int
	if err := s.queryRow(ctx, tx, `SELECT COUNT(*) FROM `+where, key...).Scan(&n); err != nil {
		return err
	}
	var err error
	if n == 0 {
		_, err = s.exec(ctx, tx, insert, vals...)
	} else if update != "" {
		_, err = s.exec(ctx, tx, update, append(set, key...)...)
	}
	return err
}

// SaveHistory writes b in one transaction and sets NewNetwork of the new
// connections. Clients deleted meanwhile may leave records behind, which
// PurgeHistory removes and no query returns.
func (s *Store) SaveHistory(ctx context.Context, b *HistoryBatch) error {
	return s.retryTx(ctx, func(tx *sql.Tx) error {
		if _, err := s.exec(ctx, tx, `UPDATE client_activity SET rx_bytes = ? WHERE client_id = ? AND location_id = ?`, b.Mark, historyBegan, historyBegan); err != nil {
			return err
		}
		if err := s.putRow(ctx, tx, `client_activity WHERE client_id = ? AND location_id = ?`, []any{historyBegan, markRow(b.Server)},
			`UPDATE client_activity SET rx_bytes = ? WHERE client_id = ? AND location_id = ?`, []any{b.Mark},
			`INSERT INTO client_activity (client_id, location_id, rx_bytes, tx_bytes, last_seen, owner_id) VALUES (?, ?, ?, 0, 0, '')`, []any{historyBegan, markRow(b.Server), b.Mark}); err != nil {
			return err
		}
		for _, c := range b.New {
			if c.ID == "" {
				c.ID = secure.RandomID()
			}
			c.NewNetwork = false
			if c.Network != "" {
				same, err := s.connectedFrom(ctx, tx, c, `network = ?`, c.Network)
				if err != nil {
					return err
				}
				if !same {
					if c.NewNetwork, err = s.connectedFrom(ctx, tx, c, `network > ''`); err != nil {
						return err
					}
				}
			}
			if _, err := s.exec(ctx, tx, `INSERT INTO client_connections (id, client_id, owner_id, location_id, address, network, started_at, last_seen, rx_bytes, tx_bytes, new_network) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				c.ID, c.ClientID, c.OwnerID, c.LocationID, c.Address, c.Network, c.StartedAt, c.LastSeen, c.RxBytes, c.TxBytes, c.NewNetwork); err != nil {
				return err
			}
		}
		for _, c := range b.Connections {
			if _, err := s.exec(ctx, tx, `UPDATE client_connections SET last_seen = ?, rx_bytes = ?, tx_bytes = ? WHERE id = ?`,
				c.LastSeen, c.RxBytes, c.TxBytes, c.ID); err != nil {
				return err
			}
		}
		for _, u := range b.Usage {
			if u.ClientID == "" {
				continue
			}
			key := []any{u.ClientID, u.OwnerID, u.LocationID, u.Day}
			in, out := addCounted(u.RxBytes, 0), addCounted(u.TxBytes, 0)
			if err := s.putRow(ctx, tx, `client_usage WHERE client_id = ? AND owner_id = ? AND location_id = ? AND day = ?`, key,
				`UPDATE client_usage SET rx_bytes = CASE WHEN rx_bytes > ? THEN ? ELSE rx_bytes + ? END, tx_bytes = CASE WHEN tx_bytes > ? THEN ? ELSE tx_bytes + ? END WHERE client_id = ? AND owner_id = ? AND location_id = ? AND day = ?`,
				[]any{maxCounted - in, int64(maxCounted), in, maxCounted - out, int64(maxCounted), out},
				`INSERT INTO client_usage (client_id, owner_id, location_id, day, rx_bytes, tx_bytes) VALUES (?, ?, ?, ?, ?, ?)`, append(key[:4:4], in, out)); err != nil {
				return err
			}
		}
		if err := s.countBandwidth(ctx, tx, b.Usage); err != nil {
			return err
		}
		for _, a := range b.Activity {
			if a.ClientID == historyBegan {
				continue
			}
			key := []any{a.ClientID, a.LocationID}
			// The owner first: MySQL compares with what it has set so far.
			if err := s.putRow(ctx, tx, `client_activity WHERE client_id = ? AND location_id = ?`, key,
				`UPDATE client_activity SET rx_bytes = ?, tx_bytes = ?, server = ?, owner_id = CASE WHEN last_seen < ? THEN ? ELSE owner_id END, last_seen = CASE WHEN last_seen < ? THEN ? ELSE last_seen END WHERE client_id = ? AND location_id = ?`,
				[]any{a.RxBytes, a.TxBytes, a.Server, a.LastSeen, a.OwnerID, a.LastSeen, a.LastSeen},
				`INSERT INTO client_activity (client_id, location_id, rx_bytes, tx_bytes, last_seen, owner_id, server) VALUES (?, ?, ?, ?, ?, ?, ?)`, append(key[:2:2], a.RxBytes, a.TxBytes, a.LastSeen, a.OwnerID, a.Server)); err != nil {
				return err
			}
		}
		return nil
	})
}

// connectedFrom reports whether the client of c, with its owner, connected
// before from a network that cond selects. It reads one entry of an index: a
// client can have thousands of connections.
func (s *Store) connectedFrom(ctx context.Context, tx *sql.Tx, c *Connection, cond string, args ...any) (bool, error) {
	var one int
	err := s.queryRow(ctx, tx, `SELECT 1 FROM client_connections WHERE client_id = ? AND owner_id = ? AND `+cond+` LIMIT 1`,
		append([]any{c.ClientID, c.OwnerID}, args...)...).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// PurgeHistory deletes the history before the time before and that of
// clients that no longer exist.
func (s *Store) PurgeHistory(ctx context.Context, before int64) error {
	const gone = ` client_id NOT IN (SELECT id FROM clients)`
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM client_connections WHERE last_seen < ? OR` + gone, []any{before}},
		{`DELETE FROM client_usage WHERE day < ? OR` + gone, []any{before / 86400}},
		{`DELETE FROM client_activity WHERE client_id <> ? AND` + gone, []any{historyBegan}},
		{`DELETE FROM watched_days WHERE day < ?`, []any{now()/86400 - MaxUnusedDays - 1}},
		{`DELETE FROM bandwidth_usage WHERE month_start < ?`, []any{PeriodStart(PeriodMonth, now()/86400) - 31}},
	} {
		if err := s.retryTx(ctx, func(tx *sql.Tx) error { _, err := s.exec(ctx, tx, q.sql, q.args...); return err }); err != nil {
			return err
		}
	}
	return nil
}

// historyTables hold the history of the clients.
var historyTables = []string{"client_connections", "client_usage", "client_activity"}

// MaxUnusedDays is the most days without a connection that clients can be
// disabled after.
const MaxUnusedDays = 365

// WatchedDay records that the history of the locations was kept on day.
func (s *Store) WatchedDay(ctx context.Context, locations []string, day int64) error {
	return s.retryTx(ctx, func(tx *sql.Tx) error {
		for _, l := range locations {
			if err := s.putRow(ctx, tx, `watched_days WHERE location_id = ? AND day = ?`, []any{l, day},
				``, nil, `INSERT INTO watched_days (location_id, day) VALUES (?, ?)`, []any{l, day}); err != nil {
				return err
			}
		}
		return nil
	})
}

// WatchedDays returns the days on which the history of each location was
// kept.
func (s *Store) WatchedDays(ctx context.Context) (map[string]map[int64]bool, error) {
	rows, err := s.query(ctx, s.db, `SELECT location_id, day FROM watched_days`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]map[int64]bool{}
	for rows.Next() {
		var l string
		var day int64
		if err := rows.Scan(&l, &day); err != nil {
			return nil, err
		}
		if out[l] == nil {
			out[l] = map[int64]bool{}
		}
		out[l][day] = true
	}
	return out, rows.Err()
}

// ClearHistory deletes the whole history.
func (s *Store) ClearHistory(ctx context.Context) error {
	return s.retryTx(ctx, func(tx *sql.Tx) error {
		for _, t := range append(historyTables[:len(historyTables):len(historyTables)], "watched_days", "bandwidth_usage") {
			if _, err := s.exec(ctx, tx, `DELETE FROM `+t); err != nil { //nolint:gosec // fixed names
				return err
			}
		}
		return nil
	})
}

// clearClientHistory deletes the history of a client that is deleted.
func (s *Store) clearClientHistory(ctx context.Context, tx *sql.Tx, id string) error {
	for _, t := range historyTables {
		if _, err := s.exec(ctx, tx, `DELETE FROM `+t+` WHERE client_id = ?`, id); err != nil { //nolint:gosec // fixed names
			return err
		}
	}
	return s.forgetBandwidth(ctx, tx, ClientSubject(id))
}

// ClientActivity returns what was last known of every client.
func (s *Store) ClientActivity(ctx context.Context) ([]Activity, error) {
	rows, err := s.query(ctx, s.db, `SELECT client_id, location_id, rx_bytes, tx_bytes, last_seen, owner_id, server FROM client_activity WHERE client_id <> ?`, historyBegan)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Activity
	for rows.Next() {
		var a Activity
		if err := rows.Scan(&a.ClientID, &a.LocationID, &a.RxBytes, &a.TxBytes, &a.LastSeen, &a.OwnerID, &a.Server); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// StartedConnections returns how many connections with an address, by client
// and location, started at since or later.
func (s *Store) StartedConnections(ctx context.Context, since int64) (map[[2]string]int, error) {
	rows, err := s.query(ctx, s.db, `SELECT client_id, location_id, COUNT(*) FROM client_connections WHERE started_at >= ? GROUP BY client_id, location_id`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[[2]string]int{}
	for rows.Next() {
		var (
			at [2]string
			n  int
		)
		if err := rows.Scan(&at[0], &at[1], &n); err != nil {
			return nil, err
		}
		out[at] = n
	}
	return out, rows.Err()
}

// LastSeen returns when each client in scope was last connected, as far as
// the history knows. Of a client that is in it only as its owner's, that is
// since the owner had it: from the activity, which is kept, and from the
// connections, which also know it when someone else had it in between.
func (s *Store) LastSeen(ctx context.Context, scope ClientScope) (map[string]int64, error) {
	out := map[string]int64{}
	add := func(q string, args ...any) error {
		rows, err := s.query(ctx, s.db, q, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				id string
				at int64
			)
			if err := rows.Scan(&id, &at); err != nil {
				return err
			}
			out[id] = max(out[id], at)
		}
		return rows.Err()
	}
	if scope.All {
		return out, add(`SELECT client_id, MAX(last_seen) FROM client_activity WHERE client_id <> ? GROUP BY client_id`, historyBegan)
	}
	if n := len(scope.GroupIDs); n > 0 {
		var args []any
		for _, g := range scope.GroupIDs {
			args = append(args, g)
		}
		if err := add(`SELECT h.client_id, MAX(h.last_seen) FROM client_activity h JOIN clients c ON c.id = h.client_id WHERE c.group_id IN (`+placeholders(n)+`) GROUP BY h.client_id`, args...); err != nil {
			return nil, err
		}
	}
	if scope.OwnerID != "" {
		for _, table := range []string{"client_activity", "client_connections"} {
			if err := add(`SELECT h.client_id, MAX(h.last_seen) FROM `+table+` h JOIN clients c ON c.id = h.client_id WHERE c.owner_id = ? AND h.owner_id = ? GROUP BY h.client_id`, scope.OwnerID, scope.OwnerID); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// HistoryFilter selects records of the history.
type HistoryFilter struct {
	// Scope is whose clients: of a client that is in it only as its
	// owner's, the records from before the owner had it are left out.
	Scope    ClientScope
	ClientID string // "" for all
	Query    string // the client's name or the address contains it
	// From and To bound the time, in unix seconds: connections that were
	// going on at some time in From <= t < To, where 0 is no bound.
	From, To int64
	NewOnly  bool // connections from a new network
}

// where returns the condition on the records h of the clients c, or false
// when nothing is in scope.
func (f HistoryFilter) where() (string, []any, bool) {
	conds, args := []string{`1 = 1`}, []any(nil)
	if !f.Scope.All {
		var or []string
		if n := len(f.Scope.GroupIDs); n > 0 {
			or = append(or, `c.group_id IN (`+placeholders(n)+`)`)
			for _, g := range f.Scope.GroupIDs {
				args = append(args, g)
			}
		}
		if f.Scope.OwnerID != "" {
			or = append(or, `(c.owner_id = ? AND h.owner_id = ?)`)
			args = append(args, f.Scope.OwnerID, f.Scope.OwnerID)
		}
		if len(or) == 0 {
			return "", nil, false
		}
		conds = append(conds, "("+strings.Join(or, " OR ")+")")
	}
	if f.ClientID != "" {
		conds = append(conds, `h.client_id = ?`)
		args = append(args, f.ClientID)
	}
	return strings.Join(conds, " AND "), args, true
}

const historyFrom = ` h JOIN clients c ON c.id = h.client_id LEFT JOIN app_users u ON u.id = h.owner_id WHERE `

// ListConnections returns the connections f selects, those seen last first,
// and how many there are in all.
func (s *Store) ListConnections(ctx context.Context, f HistoryFilter, limit, offset int) ([]*Connection, int, error) {
	where, args, ok := f.where()
	if !ok {
		return nil, 0, nil
	}
	if q := strings.ToLower(strings.TrimSpace(f.Query)); q != "" {
		where += ` AND (LOWER(c.name) LIKE ? ESCAPE '!' OR h.address LIKE ? ESCAPE '!')`
		pat := "%" + escapeLike(q) + "%"
		args = append(args, pat, pat)
	}
	if f.From != 0 {
		where, args = where+` AND h.last_seen >= ?`, append(args, f.From)
	}
	if f.To != 0 {
		where, args = where+` AND h.started_at < ?`, append(args, f.To)
	}
	if f.NewOnly {
		where, args = where+` AND h.new_network = ?`, append(args, true)
	}
	var total int
	if err := s.queryRow(ctx, s.db, `SELECT COUNT(*) FROM client_connections`+historyFrom+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.query(ctx, s.db, `SELECT h.id, h.client_id, h.owner_id, h.location_id, h.address, h.network, h.started_at, h.last_seen, h.rx_bytes, h.tx_bytes, h.new_network, c.name, COALESCE(u.username, '')
		FROM client_connections`+historyFrom+where+` ORDER BY h.last_seen DESC, h.started_at DESC, h.id LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []*Connection
	for rows.Next() {
		c := &Connection{}
		if err := rows.Scan(&c.ID, &c.ClientID, &c.OwnerID, &c.LocationID, &c.Address, &c.Network, &c.StartedAt, &c.LastSeen, &c.RxBytes, &c.TxBytes, &c.NewNetwork, &c.ClientName, &c.OwnerName); err != nil {
			return nil, 0, err
		}
		out = append(out, c)
	}
	return out, total, rows.Err()
}

// OpenConnections returns the connections last seen at since or later.
func (s *Store) OpenConnections(ctx context.Context, since int64) ([]*Connection, error) {
	out, _, err := s.ListConnections(ctx, HistoryFilter{Scope: ClientScope{All: true}, From: since}, 1<<20, 0)
	return out, err
}

// UsageBy says what ListUsage adds up.
type UsageBy int

// The sums of ListUsage.
const (
	UsageByClient UsageBy = iota
	UsageByDay
)

// ListUsage returns what the clients that f selects moved on the days from
// to to (both included), added up for each client or each day. Its query
// and times do not count.
func (s *Store) ListUsage(ctx context.Context, f HistoryFilter, by UsageBy, from, to int64) ([]Usage, error) {
	where, args, ok := f.where()
	if !ok {
		return nil, nil
	}
	col := "h.client_id"
	if by == UsageByDay {
		col = "h.day"
	}
	// Not in whole numbers: their sum can be too large for the database, or
	// for an int64.
	rows, err := s.query(ctx, s.db, `SELECT `+col+`, SUM(h.rx_bytes * 1.0), SUM(h.tx_bytes * 1.0) FROM client_usage`+historyFrom+where+` AND h.day >= ? AND h.day <= ? GROUP BY `+col+` ORDER BY `+col, append(args, from, to)...) //nolint:gosec // fixed columns
	if err != nil {
		return nil, fmt.Errorf("store: usage: %w", err)
	}
	defer rows.Close()
	var out []Usage
	for rows.Next() {
		var u Usage
		key := any(&u.ClientID)
		if by == UsageByDay {
			key = &u.Day
		}
		var rx, tx float64
		if err := rows.Scan(key, &rx, &tx); err != nil {
			return nil, err
		}
		u.RxBytes, u.TxBytes = int64(min(rx, maxCounted)), int64(min(tx, maxCounted))
		out = append(out, u)
	}
	return out, rows.Err()
}

// ClientUse is how much a client moved.
type ClientUse struct {
	ID, Name string
	Bytes    int64
}

// UsedBy returns the clients that moved the most of u, the data of the user
// owner, while they were the user's, at most limit of them. Those that were
// deleted since are not among them. With own, only those that still are the
// user's. It returns none when they moved more in the period than u has.
func (s *Store) UsedBy(ctx context.Context, owner string, u BandwidthUse, own bool, limit int) ([]ClientUse, error) {
	still := ``
	if own {
		still = ` AND c.owner_id = h.owner_id`
	}
	rows, err := s.query(ctx, s.db, `SELECT c.id, c.name, SUM(h.rx_bytes * 1.0 + h.tx_bytes) AS moved FROM client_usage h JOIN clients c ON c.id = h.client_id
		WHERE h.owner_id = ? AND h.day >= ?`+still+` GROUP BY c.id, c.name ORDER BY moved DESC, c.name LIMIT ?`, owner, u.Start, limit)
	if err != nil {
		return nil, fmt.Errorf("store: usage of an owner: %w", err)
	}
	defer rows.Close()
	var out []ClientUse
	var sum int64
	for rows.Next() {
		var c ClientUse
		var n float64
		if err := rows.Scan(&c.ID, &c.Name, &n); err != nil {
			return nil, err
		}
		c.Bytes = int64(min(n, maxCounted))
		sum = addCounted(sum, c.Bytes)
		out = append(out, c)
	}
	if sum > u.Moved {
		out = nil // counted anew since, or by another backup: not of u alone
	}
	return out, rows.Err()
}

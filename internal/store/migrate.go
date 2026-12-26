package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"
)

// migrations are applied in order. Each entry is a list of statements written
// in portable SQL: VARCHAR(n), TEXT, BIGINT and BOOLEAN only, every column
// NOT NULL, and no reserved words (MySQL reserves "groups", "key", ...).
var migrations = [][]string{
	// 1: initial schema
	{
		`CREATE TABLE app_users (
			id VARCHAR(64) NOT NULL PRIMARY KEY,
			username VARCHAR(128) NOT NULL UNIQUE,
			email VARCHAR(255) NOT NULL,
			display_name VARCHAR(255) NOT NULL,
			password_hash TEXT NOT NULL,
			role VARCHAR(32) NOT NULL,
			disabled BOOLEAN NOT NULL,
			must_change_password BOOLEAN NOT NULL,
			totp_secret TEXT NOT NULL,
			totp_enabled BOOLEAN NOT NULL,
			totp_last_step BIGINT NOT NULL,
			language VARCHAR(16) NOT NULL,
			client_quota BIGINT NOT NULL,
			failed_logins BIGINT NOT NULL,
			locked_until BIGINT NOT NULL,
			last_login_at BIGINT NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL
		)`,
		`CREATE TABLE app_groups (
			id VARCHAR(64) NOT NULL PRIMARY KEY,
			name VARCHAR(128) NOT NULL UNIQUE,
			description TEXT NOT NULL,
			client_quota BIGINT NOT NULL,
			created_at BIGINT NOT NULL
		)`,
		`CREATE TABLE group_members (
			user_id VARCHAR(64) NOT NULL,
			group_id VARCHAR(64) NOT NULL,
			PRIMARY KEY (user_id, group_id)
		)`,
		`CREATE INDEX idx_group_members_group ON group_members (group_id)`,
		`CREATE TABLE sso_identities (
			provider VARCHAR(64) NOT NULL,
			subject VARCHAR(255) NOT NULL,
			user_id VARCHAR(64) NOT NULL,
			email VARCHAR(255) NOT NULL,
			created_at BIGINT NOT NULL,
			PRIMARY KEY (provider, subject)
		)`,
		`CREATE INDEX idx_sso_user ON sso_identities (user_id)`,
		`CREATE TABLE recovery_codes (
			user_id VARCHAR(64) NOT NULL,
			code_hash VARCHAR(128) NOT NULL,
			used_at BIGINT NOT NULL,
			PRIMARY KEY (user_id, code_hash)
		)`,
		`CREATE TABLE sessions (
			id_hash VARCHAR(128) NOT NULL PRIMARY KEY,
			user_id VARCHAR(64) NOT NULL,
			mfa_pending BOOLEAN NOT NULL,
			created_at BIGINT NOT NULL,
			last_seen BIGINT NOT NULL,
			expires_at BIGINT NOT NULL,
			ip VARCHAR(64) NOT NULL,
			user_agent VARCHAR(512) NOT NULL
		)`,
		`CREATE INDEX idx_sessions_user ON sessions (user_id)`,
		`CREATE TABLE clients (
			id VARCHAR(64) NOT NULL PRIMARY KEY,
			name VARCHAR(255) NOT NULL,
			email VARCHAR(255) NOT NULL,
			notes TEXT NOT NULL,
			enabled BOOLEAN NOT NULL,
			public_key VARCHAR(64) NOT NULL UNIQUE,
			private_key TEXT NOT NULL,
			preshared_key TEXT NOT NULL,
			addresses TEXT NOT NULL,
			allowed_ips TEXT NOT NULL,
			routed_ips TEXT NOT NULL,
			dns TEXT NOT NULL,
			mtu BIGINT NOT NULL,
			keepalive BIGINT NOT NULL,
			filter_enabled BOOLEAN NOT NULL,
			filter_rules TEXT NOT NULL,
			group_id VARCHAR(64) NOT NULL,
			owner_id VARCHAR(64) NOT NULL,
			expires_at BIGINT NOT NULL,
			created_by VARCHAR(64) NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL
		)`,
		`CREATE INDEX idx_clients_group ON clients (group_id)`,
		`CREATE INDEX idx_clients_owner ON clients (owner_id)`,
		`CREATE TABLE one_time_links (
			token_hash VARCHAR(128) NOT NULL PRIMARY KEY,
			client_id VARCHAR(64) NOT NULL,
			created_by VARCHAR(64) NOT NULL,
			created_at BIGINT NOT NULL,
			expires_at BIGINT NOT NULL,
			used_at BIGINT NOT NULL
		)`,
		`CREATE INDEX idx_otl_client ON one_time_links (client_id)`,
		`CREATE TABLE audit_log (
			id VARCHAR(64) NOT NULL PRIMARY KEY,
			at BIGINT NOT NULL,
			actor_id VARCHAR(64) NOT NULL,
			actor VARCHAR(255) NOT NULL,
			action VARCHAR(64) NOT NULL,
			target VARCHAR(255) NOT NULL,
			details TEXT NOT NULL,
			ip VARCHAR(64) NOT NULL
		)`,
		`CREATE INDEX idx_audit_at ON audit_log (at)`,
		`CREATE TABLE app_settings (
			name VARCHAR(128) NOT NULL PRIMARY KEY,
			val TEXT NOT NULL
		)`,
	},
	// 2: email invitations, password resets and notification bookkeeping
	{
		`CREATE TABLE account_tokens (
			token_hash VARCHAR(128) NOT NULL PRIMARY KEY,
			user_id VARCHAR(64) NOT NULL,
			purpose VARCHAR(16) NOT NULL,
			created_by VARCHAR(64) NOT NULL,
			created_at BIGINT NOT NULL,
			expires_at BIGINT NOT NULL,
			used_at BIGINT NOT NULL
		)`,
		`CREATE INDEX idx_account_tokens_user ON account_tokens (user_id)`,
		`CREATE TABLE notifications_sent (
			kind VARCHAR(32) NOT NULL,
			ref VARCHAR(160) NOT NULL,
			sent_at BIGINT NOT NULL,
			PRIMARY KEY (kind, ref)
		)`,
	},
	// 3: email verification. Accounts nobody has signed in to yet still
	// carry the address an administrator entered, so it counts as verified;
	// any other address may have been entered by the user.
	{
		`ALTER TABLE app_users ADD COLUMN email_verified BOOLEAN NOT NULL DEFAULT FALSE`,
		`UPDATE app_users SET email_verified = TRUE WHERE last_login_at = 0 AND email <> ''`,
		`CREATE INDEX idx_users_email ON app_users (email)`,
	},
	// 4: locations of a distributed setup. The main server is the location
	// "main"; every existing group, and the clients without a group
	// (group_id ''), may use it.
	{
		`CREATE TABLE locations (
			id VARCHAR(64) NOT NULL PRIMARY KEY,
			name VARCHAR(128) NOT NULL UNIQUE,
			enabled BOOLEAN NOT NULL,
			settings TEXT NOT NULL,
			public_key VARCHAR(64) NOT NULL,
			tls_pin VARCHAR(64) NOT NULL,
			join_hash VARCHAR(64) NOT NULL,
			join_expires BIGINT NOT NULL,
			implementation VARCHAR(32) NOT NULL,
			app_version VARCHAR(64) NOT NULL,
			joined_at BIGINT NOT NULL,
			last_seen BIGINT NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL
		)`,
		`CREATE INDEX idx_locations_pin ON locations (tls_pin)`,
		`CREATE INDEX idx_locations_join ON locations (join_hash)`,
		`CREATE TABLE group_locations (
			group_id VARCHAR(64) NOT NULL,
			location_id VARCHAR(64) NOT NULL,
			PRIMARY KEY (group_id, location_id)
		)`,
		`CREATE INDEX idx_group_locations_location ON group_locations (location_id)`,
		`CREATE TABLE client_locations (
			client_id VARCHAR(64) NOT NULL,
			location_id VARCHAR(64) NOT NULL,
			PRIMARY KEY (client_id, location_id)
		)`,
		`CREATE INDEX idx_client_locations_location ON client_locations (location_id)`,
		`INSERT INTO group_locations (group_id, location_id) SELECT g.id, 'main' FROM app_groups g
			WHERE NOT EXISTS (SELECT 1 FROM group_locations l WHERE l.group_id = g.id AND l.location_id = 'main')`,
		`INSERT INTO group_locations (group_id, location_id) SELECT '', 'main' FROM
			(SELECT COUNT(*) AS n FROM group_locations WHERE group_id = '' AND location_id = 'main') x WHERE x.n = 0`,
	},
	// 5: passkeys (WebAuthn credentials). credential_hash is the hex
	// SHA-256 of the raw credential ID, which can be longer than a unique
	// index allows on every database; credential_id and public_key hold
	// the raw bytes in unpadded base64url.
	{
		`CREATE TABLE passkeys (
			id VARCHAR(64) NOT NULL PRIMARY KEY,
			user_id VARCHAR(64) NOT NULL,
			credential_hash VARCHAR(64) NOT NULL UNIQUE,
			credential_id TEXT NOT NULL,
			public_key TEXT NOT NULL,
			name VARCHAR(128) NOT NULL,
			sign_count BIGINT NOT NULL,
			aaguid VARCHAR(64) NOT NULL,
			transports VARCHAR(255) NOT NULL,
			attestation_format VARCHAR(64) NOT NULL,
			backup_eligible BOOLEAN NOT NULL,
			backup_state BOOLEAN NOT NULL,
			created_at BIGINT NOT NULL,
			last_used_at BIGINT NOT NULL
		)`,
		`CREATE INDEX idx_passkeys_user ON passkeys (user_id)`,
	},
	// 6: the relying party ID (host name) a passkey was made for, the only
	// one it works under; '' until SetPasskeySite names those of 0.8.0.
	{
		`ALTER TABLE passkeys ADD COLUMN rp_id VARCHAR(255) NOT NULL DEFAULT ''`,
	},
	// 7: resources and what the clients of a group may reach. A group
	// without a row in group_policies is not restricted; group_id '' is the
	// clients without a group.
	{
		`CREATE TABLE resources (
			id VARCHAR(64) NOT NULL PRIMARY KEY,
			name VARCHAR(128) NOT NULL UNIQUE,
			description TEXT NOT NULL,
			rules TEXT NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL
		)`,
		`CREATE TABLE group_resources (
			group_id VARCHAR(64) NOT NULL,
			resource_id VARCHAR(64) NOT NULL,
			PRIMARY KEY (group_id, resource_id)
		)`,
		`CREATE INDEX idx_group_resources_resource ON group_resources (resource_id)`,
		`CREATE TABLE group_policies (
			group_id VARCHAR(64) NOT NULL PRIMARY KEY,
			restricted BOOLEAN NOT NULL
		)`,
	},
	// 8: clients that are served only for some hours after their owner
	// signed in (see unlocks.go).
	{
		`ALTER TABLE group_policies ADD COLUMN sign_in_hours BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE clients ADD COLUMN sign_in_exempt BOOLEAN NOT NULL DEFAULT FALSE`,
		`CREATE TABLE client_unlocks (
			client_id VARCHAR(64) NOT NULL PRIMARY KEY,
			user_id VARCHAR(64) NOT NULL,
			unlocked_at BIGINT NOT NULL,
			unlocked_until BIGINT NOT NULL
		)`,
		`CREATE INDEX idx_client_unlocks_user ON client_unlocks (user_id)`,
	},
	// 9: when and from where clients connected and what they moved (see
	// history.go).
	{
		`CREATE TABLE client_connections (
			id VARCHAR(64) NOT NULL PRIMARY KEY,
			client_id VARCHAR(64) NOT NULL,
			owner_id VARCHAR(64) NOT NULL,
			location_id VARCHAR(64) NOT NULL,
			address VARCHAR(64) NOT NULL,
			network VARCHAR(64) NOT NULL,
			started_at BIGINT NOT NULL,
			last_seen BIGINT NOT NULL,
			rx_bytes BIGINT NOT NULL,
			tx_bytes BIGINT NOT NULL,
			new_network BOOLEAN NOT NULL
		)`,
		`CREATE INDEX idx_client_connections_client ON client_connections (client_id, last_seen)`,
		`CREATE INDEX idx_client_connections_seen ON client_connections (last_seen)`,
		`CREATE TABLE client_usage (
			client_id VARCHAR(64) NOT NULL,
			owner_id VARCHAR(64) NOT NULL,
			location_id VARCHAR(64) NOT NULL,
			day BIGINT NOT NULL,
			rx_bytes BIGINT NOT NULL,
			tx_bytes BIGINT NOT NULL,
			PRIMARY KEY (client_id, owner_id, location_id, day)
		)`,
		`CREATE INDEX idx_client_usage_day ON client_usage (day)`,
		`CREATE TABLE client_activity (
			client_id VARCHAR(64) NOT NULL,
			location_id VARCHAR(64) NOT NULL,
			rx_bytes BIGINT NOT NULL,
			tx_bytes BIGINT NOT NULL,
			last_seen BIGINT NOT NULL,
			owner_id VARCHAR(64) NOT NULL,
			PRIMARY KEY (client_id, location_id)
		)`,
	},
	// 10: alerts, the channels they are sent to and the messages to them.
	{
		`CREATE TABLE alert_channels (
			id VARCHAR(64) NOT NULL PRIMARY KEY,
			name VARCHAR(255) NOT NULL,
			format VARCHAR(16) NOT NULL,
			target TEXT NOT NULL,
			host VARCHAR(255) NOT NULL,
			secret TEXT NOT NULL,
			language VARCHAR(16) NOT NULL,
			kinds TEXT NOT NULL,
			enabled BOOLEAN NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			sent_at BIGINT NOT NULL,
			failed_at BIGINT NOT NULL,
			error TEXT NOT NULL
		)`,
		`CREATE TABLE alerts (
			id VARCHAR(64) NOT NULL PRIMARY KEY,
			kind VARCHAR(64) NOT NULL,
			subject VARCHAR(64) NOT NULL,
			name TEXT NOT NULL,
			detail TEXT NOT NULL,
			raised_at BIGINT NOT NULL,
			resolved_at BIGINT NOT NULL
		)`,
		`CREATE INDEX idx_alerts_resolved ON alerts (resolved_at)`,
		`CREATE TABLE alert_messages (
			id VARCHAR(64) NOT NULL PRIMARY KEY,
			channel_id VARCHAR(64) NOT NULL,
			alert_id VARCHAR(64) NOT NULL,
			resolved BOOLEAN NOT NULL,
			created_at BIGINT NOT NULL,
			attempts BIGINT NOT NULL,
			next_at BIGINT NOT NULL,
			done_at BIGINT NOT NULL
		)`,
		`CREATE INDEX idx_alert_messages_channel ON alert_messages (channel_id, done_at)`,
		`CREATE INDEX idx_alert_messages_alert ON alert_messages (alert_id)`,
	},
	// 11: keys that devices make for themselves through a one-time link
	// (see SetupClient).
	{
		`ALTER TABLE clients ADD COLUMN key_pending BOOLEAN NOT NULL DEFAULT FALSE`,
		`ALTER TABLE one_time_links ADD COLUMN kind VARCHAR(16) NOT NULL DEFAULT ''`,
	},
	// 12: which server sees the problem of an alert, since when a client is
	// its owner's, and an index to tell new networks in the history by.
	{
		`ALTER TABLE alerts ADD COLUMN server VARCHAR(64) NOT NULL DEFAULT ''`,
		`ALTER TABLE alerts ADD COLUMN host VARCHAR(255) NOT NULL DEFAULT ''`,
		`ALTER TABLE clients ADD COLUMN handed_at BIGINT NOT NULL DEFAULT 0`,
		`UPDATE clients SET handed_at = COALESCE((SELECT MAX(h.last_seen) FROM client_connections h WHERE h.client_id = clients.id AND h.owner_id <> clients.owner_id), 0)`,
		`CREATE INDEX idx_client_connections_network ON client_connections (client_id, owner_id, network)`,
	},
	// 13: clients that go on without their owner, and what tells which are
	// not used: since when that counts, since when each will be disabled soon
	// for it, and on which days (since 1970-01-01,
	// in UTC) the history of a location was kept.
	{
		`ALTER TABLE clients ADD COLUMN keep_without_owner BOOLEAN NOT NULL DEFAULT FALSE`,
		`ALTER TABLE clients ADD COLUMN keep_unused BOOLEAN NOT NULL DEFAULT FALSE`,
		`ALTER TABLE clients ADD COLUMN idle_from BIGINT NOT NULL DEFAULT 0`,
		`ALTER TABLE clients ADD COLUMN idle_noted BIGINT NOT NULL DEFAULT 0`,
		`CREATE TABLE watched_days (
			location_id VARCHAR(64) NOT NULL,
			day BIGINT NOT NULL,
			PRIMARY KEY (location_id, day)
		)`,
		// Whoever used a location that day was recorded there.
		`INSERT INTO watched_days (location_id, day) SELECT DISTINCT u.location_id, u.day FROM client_usage u
			WHERE NOT EXISTS (SELECT 1 FROM watched_days w WHERE w.location_id = u.location_id AND w.day = u.day)`,
	},
	// 14: limits of data and speed (Bandwidth as JSON, "" for none or for
	// those of the groups), what clients and users moved in the present
	// day, week and month, and which server the counters of clients at the
	// main server are of.
	{
		`ALTER TABLE clients ADD COLUMN bandwidth VARCHAR(255) NOT NULL DEFAULT ''`,
		`ALTER TABLE app_users ADD COLUMN bandwidth VARCHAR(255) NOT NULL DEFAULT ''`,
		`ALTER TABLE group_policies ADD COLUMN client_bandwidth VARCHAR(255) NOT NULL DEFAULT ''`,
		`ALTER TABLE group_policies ADD COLUMN member_bandwidth VARCHAR(255) NOT NULL DEFAULT ''`,
		`ALTER TABLE client_activity ADD COLUMN server VARCHAR(255) NOT NULL DEFAULT ''`,
		`CREATE TABLE bandwidth_usage (
			subject VARCHAR(80) NOT NULL PRIMARY KEY,
			day_start BIGINT NOT NULL,
			day_bytes BIGINT NOT NULL,
			week_start BIGINT NOT NULL,
			week_bytes BIGINT NOT NULL,
			month_start BIGINT NOT NULL,
			month_bytes BIGINT NOT NULL,
			noted BIGINT NOT NULL,
			noted_from BIGINT NOT NULL
		)`,
	},
	// 15: since when a client is its owner's, whatever key it has. Since
	// then backups hold bandwidth_usage.
	{
		`ALTER TABLE clients ADD COLUMN owned_from BIGINT NOT NULL DEFAULT 0`,
		`UPDATE clients SET owned_from = handed_at`,
		// SQLite made a number with a fraction of a count that was out of
		// range, which a backup cannot hold. See maxCounted.
		`UPDATE bandwidth_usage SET day_bytes = 4611686018427387904 WHERE day_bytes > 4611686018427387904`,
		`UPDATE bandwidth_usage SET week_bytes = 4611686018427387904 WHERE week_bytes > 4611686018427387904`,
		`UPDATE bandwidth_usage SET month_bytes = 4611686018427387904 WHERE month_bytes > 4611686018427387904`,
	},
}

// migrateWait is how long a server waits for another one that changes the
// schema of the same database.
const migrateWait = 5 * time.Minute

// lockMigrations keeps other servers from changing the schema meanwhile:
// several that start at the same moment on an empty database, or with a new
// version, would get in each other's way. A database that has no such locks
// is used without.
func (s *Store) lockMigrations(ctx context.Context) (unlock func(), err error) {
	none := func() {}
	if s.d == dialectSQLite {
		return none, nil // several programs with one file are not supported
	}
	c, err := s.db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	// The lock ends with the transaction on PostgreSQL, where a session can
	// belong to somebody else after it (behind a pooler), and with the session
	// on MySQL, where a change of the schema ends the transaction.
	try := `SELECT GET_LOCK(CONCAT('wgsui-', LEFT(SHA2(DATABASE(), 256), 40)), 0)`
	end := `DO RELEASE_LOCK(CONCAT('wgsui-', LEFT(SHA2(DATABASE(), 256), 40)))`
	if s.d == dialectPostgres {
		try, end = `SELECT CASE WHEN pg_try_advisory_xact_lock(hashtext('wireguard-simpleui'), hashtext(COALESCE(current_schema(), ''))) THEN 1 ELSE 0 END`, `ROLLBACK`
		if _, err := c.ExecContext(ctx, `BEGIN`); err != nil {
			c.Close()
			return nil, err
		}
		// It only waits, for as long as the changes take.
		_, _ = c.ExecContext(ctx, `SET LOCAL idle_in_transaction_session_timeout = 0`)
	}
	unlock = func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_, err := c.ExecContext(ctx, end)
		if err != nil { // not back to the others with the lock
			_ = c.Raw(func(any) error { return driver.ErrBadConn })
		}
		c.Close()
	}
	waits := false
	for start := time.Now(); ; {
		var got sql.NullInt64
		if err := c.QueryRowContext(ctx, try).Scan(&got); ctx.Err() != nil {
			unlock()
			return nil, ctx.Err()
		} else if err != nil && c.PingContext(ctx) != nil {
			unlock()
			return nil, err // the connection is gone, not the lock unknown
		} else if err != nil || !got.Valid {
			unlock()
			slog.Warn("the database has no lock for changes of its schema: start only one server until it is upgraded", "err", err)
			return none, nil
		} else if got.Int64 == 1 {
			return unlock, nil
		}
		if time.Since(start) > migrateWait {
			unlock()
			return nil, errors.New("another server has been changing the schema of the database for minutes, or was cut off meanwhile: end its session in the database if it no longer runs")
		}
		if !waits && time.Since(start) > 5*time.Second {
			waits = true
			slog.Warn("waiting for another server that is changing the schema of the database", "at_most", migrateWait)
		}
		select {
		case <-ctx.Done():
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// checkOwnSchema refuses a database of another program that keeps the version
// of its schema in a table of the same name.
func (s *Store) checkOwnSchema(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT * FROM schema_migrations WHERE 1 = 0`)
	if err != nil {
		return fmt.Errorf("store: read schema version: %w", err)
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return fmt.Errorf("store: read schema version: %w", err)
	}
	if !slices.Equal(cols, []string{"version"}) {
		return errors.New("store: the database belongs to another program: its table schema_migrations is not one of this program; use a database of its own")
	}
	return nil
}

func (s *Store) migrate(ctx context.Context) error {
	// With nothing to change, no other server is waited for.
	if err := s.checkOwnSchema(ctx); err == nil {
		if v, err := s.version(ctx); err == nil && v == SchemaVersion() {
			return nil
		}
	}
	unlock, err := s.lockMigrations(ctx)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	defer unlock()
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version BIGINT NOT NULL PRIMARY KEY)`); err != nil {
		return fmt.Errorf("store: create schema_migrations: %w", err)
	}
	if err := s.checkOwnSchema(ctx); err != nil {
		return err
	}
	current, err := s.version(ctx)
	if err != nil {
		return fmt.Errorf("store: read schema version: %w", err)
	}
	if current > int64(len(migrations)) {
		return fmt.Errorf("store: database schema version %d is newer than this binary supports (%d)", current, len(migrations))
	}
	// MySQL commits each change of the schema at once: what is left of an
	// upgrade that was interrupted, or of the first start, is there already.
	left := false
	if s.d == dialectMySQL {
		left = current > 0
		if !left {
			var err error
			if left, err = s.begun(ctx); err != nil {
				return fmt.Errorf("store: %w", err)
			}
		}
	}
	for v := current + 1; v <= int64(len(migrations)); v++ {
		stmts := migrations[v-1]
		err := s.tx(ctx, func(tx *sql.Tx) error {
			for _, stmt := range stmts {
				if left {
					if done, err := s.hasMade(ctx, tx, stmt); err != nil {
						return fmt.Errorf("migration %d: %w\n%s", v, err, stmt)
					} else if done {
						continue
					}
				}
				if _, err := tx.ExecContext(ctx, s.adapt(stmt)); err != nil {
					return fmt.Errorf("migration %d: %w\n%s", v, err, stmt)
				}
			}
			_, err := s.exec(ctx, tx, `INSERT INTO schema_migrations (version) VALUES (?)`, v)
			return err
		})
		if err != nil {
			return fmt.Errorf("store: %w", err)
		}
	}
	if current == 0 && s.d == dialectSQLite {
		// A new file has nothing to overwrite.
		if _, err := s.db.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, overwritten)); err != nil {
			return fmt.Errorf("store: %w", err)
		}
	}
	return nil
}

// version returns the version of the schema that the database has.
func (s *Store) version(ctx context.Context) (v int64, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&v)
	return v, err
}

// begun reports whether the first migration began in this MySQL database and
// did not end: there is nothing but tables of it, with its columns, and
// nothing is in them. With anything else the database is not taken for one of
// this program.
func (s *Store) begun(ctx context.Context) (bool, error) {
	own := map[string][]string{"schema_migrations": {"version"}}
	for name, cols := range columnsOf(migrations[:1]) {
		for _, c := range cols {
			own[name] = append(own[name], c.Name)
		}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = DATABASE() ORDER BY table_name, ordinal_position`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	there := map[string][]string{}
	for rows.Next() {
		var name, col string
		if err := rows.Scan(&name, &col); err != nil {
			return false, err
		}
		there[name] = append(there[name], col)
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	for name, cols := range there {
		if !slices.Equal(cols, own[name]) {
			return false, nil
		}
	}
	for name := range there {
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+name).Scan(&n); err != nil || n > 0 {
			return false, err
		}
	}
	return true, nil
}

// indexRe matches the statements that make an index; createRe and alterRe
// those that make a table and a column.
var indexRe = regexp.MustCompile(`^\s*CREATE (?:UNIQUE )?INDEX (\w+) ON (\w+) `)

// hasMade reports whether what the statement of a migration makes, a table, a
// column or an index, is in the MySQL database already. The others change the
// data. They come after the changes of the schema that they need, and add
// nothing when they are done again.
func (s *Store) hasMade(ctx context.Context, tx *sql.Tx, stmt string) (bool, error) {
	var q string
	var args []any
	if m := createRe.FindStringSubmatch(stmt); m != nil {
		q, args = `tables WHERE table_name = ?`, []any{m[1]}
	} else if m := alterRe.FindStringSubmatch(stmt); m != nil {
		q, args = `columns WHERE table_name = ? AND column_name = ?`, []any{m[1], m[2]}
	} else if m := indexRe.FindStringSubmatch(stmt); m != nil {
		q, args = `statistics WHERE index_name = ? AND table_name = ?`, []any{m[1], m[2]}
	} else {
		return false, nil
	}
	var n int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.`+q+` AND table_schema = DATABASE()`, args...).Scan(&n)
	return n > 0, err
}

// adapt applies the few per-dialect tweaks the DDL needs.
func (s *Store) adapt(stmt string) string {
	if s.d == dialectMySQL && strings.HasPrefix(strings.TrimSpace(stmt), "CREATE TABLE") {
		return stmt + " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
	}
	return stmt
}

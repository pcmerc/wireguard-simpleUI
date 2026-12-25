package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// Upgrading from schema 2 marks only addresses of accounts nobody has signed
// in to yet as verified: any other address may have been entered by the
// user and must not link SSO identities.
func TestMigrateEmailVerified(t *testing.T) {
	ctx := context.Background()
	all := migrations
	migrations = all[:2]
	s, err := Open(ctx, "sqlite", "", t.TempDir())
	migrations = all
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, u := range []struct {
		id, email string
		lastLogin int64
	}{{"a1", "new@example.test", 0}, {"a2", "used@example.test", 1700000000}, {"a3", "", 0}} {
		_, err := s.db.ExecContext(ctx, `INSERT INTO app_users (id, username, email, display_name, password_hash, role,
			disabled, must_change_password, totp_secret, totp_enabled, totp_last_step, language, client_quota,
			failed_logins, locked_until, last_login_at, created_at, updated_at)
			VALUES (?, ?, ?, '', '', 'user', FALSE, FALSE, '', FALSE, 0, '', -1, 0, 0, ?, 0, 0)`, u.id, u.id, u.email, u.lastLogin)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := s.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]bool{"a1": true, "a2": false, "a3": false} {
		u, err := s.GetUser(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if u.EmailVerified != want {
			t.Errorf("%s: email_verified = %t, want %t", id, u.EmailVerified, want)
		}
	}
}

// Upgrading from schema 3 lets every existing group, and the clients
// without a group, use the main location, so nothing changes for them.
func TestMigrateLocations(t *testing.T) {
	ctx := context.Background()
	all := migrations
	migrations = all[:3]
	s, err := Open(ctx, "sqlite", "", t.TempDir())
	migrations = all
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, id := range []string{"g1", "g2"} {
		if _, err := s.db.ExecContext(ctx, `INSERT INTO app_groups (id, name, description, client_quota, created_at) VALUES (?, ?, '', -1, 0)`, id, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := s.LocationGroups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range []string{"", "g1", "g2"} {
		if len(got[g]) != 1 || got[g][0] != MainLocation {
			t.Errorf("group %q: locations %v, want [main]", g, got[g])
		}
	}
	if len(got) != 3 {
		t.Errorf("assignments %v", got)
	}
}

// Clients that changed hands before that was recorded are told by the
// history: what is known of them from then is not their new owner's.
func TestMigrateHandovers(t *testing.T) {
	ctx := context.Background()
	all := migrations
	migrations = all[:11]
	s, err := Open(ctx, "sqlite", "", t.TempDir())
	migrations = all
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, q := range []string{
		`INSERT INTO clients (id, name, email, notes, enabled, public_key, private_key, preshared_key, addresses, allowed_ips, routed_ips, dns, mtu, keepalive, filter_enabled, filter_rules, group_id, owner_id, expires_at, created_by, created_at, updated_at)
			SELECT id, id, '', '', TRUE, id, '', '', '[]', '[]', '[]', '[]', 0, -1, FALSE, '[]', '', owner, 0, '', 1, 1 FROM (SELECT 'given' AS id, 'bob' AS owner UNION SELECT 'kept', 'alice' UNION SELECT 'unseen', 'bob')`,
		`INSERT INTO client_connections SELECT client || seen, client, owner, 'main', '192.0.2.7', '192.0.2.0/24', 1, seen, 0, 0, FALSE FROM
			(SELECT 'given' AS client, 'alice' AS owner, 100 AS seen UNION SELECT 'given', '', 50 UNION SELECT 'given', 'bob', 200 UNION SELECT 'kept', 'alice', 300)`,
	} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]int64{"given": 100, "kept": 0, "unseen": 0} {
		if c, err := s.GetClient(ctx, id); err != nil || c.HandedAt != want || c.OwnedFrom != want {
			t.Errorf("%s: %+v %v", id, c, err)
		}
	}
	// The same in a backup that is older.
	d := &Dump{Tables: map[string][]map[string]any{"clients": {{"handed_at": int64(100)}, {"handed_at": int64(0)}}}}
	if err := dumpUpgrades[15](d); err != nil {
		t.Fatal(err)
	}
	if c := d.Tables["clients"]; c[0]["owned_from"] != int64(100) || c[1]["owned_from"] != int64(0) {
		t.Error(c)
	}
}

// Upgrading from schema 12 knows the days on which a location was used, and
// disables, exempts and forgets nothing.
func TestMigrateWatchedDays(t *testing.T) {
	ctx := context.Background()
	all := migrations
	migrations = all[:12]
	s, err := Open(ctx, "sqlite", "", t.TempDir())
	migrations = all
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, q := range []string{
		`INSERT INTO client_usage (client_id, owner_id, location_id, day, rx_bytes, tx_bytes) VALUES ('a', '', 'main', 20000, 1, 1), ('b', '', 'main', 20000, 1, 1), ('a', '', 'fra', 20001, 1, 1)`,
	} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	days, err := s.WatchedDays(ctx)
	if err != nil || len(days) != 2 || len(days["main"]) != 1 || !days["main"][20000] || !days["fra"][20001] {
		t.Error(days, err)
	}
}

// An upgrade that was interrupted anywhere goes on at the next start: MySQL
// commits each change of the schema at once.
func TestMigrateInterrupted(t *testing.T) {
	ctx := context.Background()
	s := openRaw(t)
	all := migrations
	defer func() { migrations = all }()
	for v := 1; v <= len(all); v++ {
		for k := range len(all[v-1]) + 1 {
			// Killed after k statements.
			migrations = append(slices.Clone(all[:v-1]), append(slices.Clone(all[v-1][:k]), "killed"))
			if err := s.migrate(ctx); err == nil || !strings.Contains(err.Error(), "\nkilled") {
				t.Fatalf("migration %d, %d statements: %v", v, k, err)
			}
		}
		migrations = all[:v]
		if err := s.migrate(ctx); err != nil {
			t.Fatalf("migration %d: %v", v, err)
		}
		copiedLater(t, s, v)
	}
	for q, want := range map[string]int{
		`SELECT COUNT(*) FROM schema_migrations`: len(all),
		`SELECT COUNT(*) FROM group_locations`:   3,
		`SELECT COUNT(*) FROM watched_days`:      2,
		`SELECT COUNT(*) FROM bandwidth_usage`:   0,
	} {
		var n int
		if err := s.db.QueryRowContext(ctx, q).Scan(&n); err != nil || n != want {
			t.Errorf("%s: %d, %v", q, n, err)
		}
	}
	if err := s.CreateClient(ctx, &Client{Name: "c", PublicKey: "k", Enabled: true}); err != nil {
		t.Error(err)
	}
	// Tables of something else are not taken for its own.
	if s.d == dialectMySQL {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM schema_migrations`); err != nil {
			t.Fatal(err)
		}
		if err := s.migrate(ctx); err == nil {
			t.Error("a database with other tables is used")
		}
	}
}

// copiedLater adds the data that a later migration than v copies.
func copiedLater(t *testing.T, s *Store, v int) {
	t.Helper()
	data := map[int]string{
		1:  `INSERT INTO app_groups (id, name, description, client_quota, created_at) VALUES ('g', 'staff', '', -1, 1), ('h', 'others', '', -1, 1)`,
		12: `INSERT INTO client_usage (client_id, owner_id, location_id, day, rx_bytes, tx_bytes) VALUES ('c', '', 'main', 7, 1, 1), ('d', '', 'main', 7, 1, 1), ('c', '', 'main', 8, 1, 1)`,
	}[v]
	if data == "" {
		return
	}
	if _, err := s.db.ExecContext(context.Background(), data); err != nil {
		t.Fatal(err)
	}
}

// The same once, after a change of the data: in the run that made the tables,
// MySQL keeps it, as their change ended the transaction.
func TestMigrateInterruptedOnce(t *testing.T) {
	ctx := context.Background()
	all := migrations
	defer func() { migrations = all }()
	for v := 1; v <= len(all); v++ {
		for k, stmt := range all[v-1] {
			if createRe.MatchString(stmt) || alterRe.MatchString(stmt) || indexRe.MatchString(stmt) {
				continue
			}
			s := openRaw(t)
			for i := 1; i < v; i++ {
				migrations = all[:i]
				if err := s.migrate(ctx); err != nil {
					t.Fatal(err)
				}
				copiedLater(t, s, i)
			}
			migrations = append(slices.Clone(all[:v-1]), append(slices.Clone(all[v-1][:k+1]), "killed"))
			if err := s.migrate(ctx); err == nil || !strings.Contains(err.Error(), "\nkilled") {
				t.Fatalf("migration %d, %d statements: %v", v, k+1, err)
			}
			migrations = all[:v]
			if err := s.migrate(ctx); err != nil {
				t.Errorf("migration %d after %d statements: %v", v, k+1, err)
			}
		}
	}
}

// What is left of a first start that was interrupted is gone on with only when
// there is nothing else.
func TestFirstStartAfterSomethingElse(t *testing.T) {
	ctx := context.Background()
	for name, there := range map[string][]string{
		"with rows":     {`CREATE TABLE app_groups (id VARCHAR(64) NOT NULL PRIMARY KEY)`, `INSERT INTO app_groups (id) VALUES ('x')`},
		"other columns": {`CREATE TABLE sessions (id VARCHAR(64) NOT NULL PRIMARY KEY, user_id BIGINT NOT NULL)`},
		"other tables":  {migrations[0][0], `CREATE TABLE of_another (id VARCHAR(64) NOT NULL PRIMARY KEY)`},
	} {
		s := openRaw(t)
		defer func() { _, _ = s.db.ExecContext(ctx, `DROP TABLE IF EXISTS of_another`) }()
		for _, q := range there {
			if _, err := s.db.ExecContext(ctx, q); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.migrate(ctx); err == nil {
			t.Errorf("%s: the database is used", name)
		}
	}
}

// openRaw opens an empty database of the tests, without a schema.
func openRaw(t *testing.T) *Store {
	t.Helper()
	ctx := context.Background()
	s, err := open(ctx, os.Getenv("WGSUI_TEST_DB_DRIVER"), os.Getenv("WGSUI_TEST_DB_DSN"), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if s.d != dialectSQLite {
		for _, table := range append(slices.Clone(wipeTables), "schema_migrations") {
			if _, err := s.db.ExecContext(ctx, "DROP TABLE IF EXISTS "+table); err != nil {
				t.Fatal(err)
			}
		}
	}
	return s
}

// Upgrading from schema 14 brings a count that SQLite made a number with a
// fraction of, as it was too large, into the range of its column: it could be
// neither read nor saved in a backup.
func TestMigrateLargeCounts(t *testing.T) {
	ctx := context.Background()
	all := migrations
	migrations = all[:14]
	s, err := Open(ctx, "sqlite", "", t.TempDir())
	migrations = all
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, q := range []string{
		`INSERT INTO bandwidth_usage (subject, day_start, day_bytes, week_start, week_bytes, month_start, month_bytes, noted, noted_from) VALUES ('c:x', 1, 9223372036854775807, 1, 9223372036854775807, 1, 5, 0, 0)`,
		`UPDATE bandwidth_usage SET day_bytes = day_bytes + 9000000000000000000`,
	} {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	d, err := s.Export(ctx, ExportLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if r := d.Tables["bandwidth_usage"][0]; r["day_bytes"] != int64(maxCounted) || r["week_bytes"] != int64(maxCounted) || r["month_bytes"] != int64(5) {
		t.Errorf("%v", r)
	}
}

// With a schema that is current, a start does not wait for a server that holds
// the lock, such as one whose host was cut off.
func TestCurrentSchemaNeedsNoLock(t *testing.T) {
	ctx := context.Background()
	s := openRaw(t)
	if s.d == dialectSQLite {
		t.Skip("has no such lock")
	}
	if err := s.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	unlock, err := s.lockMigrations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	short, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := s.migrate(short); err != nil {
		t.Error(err)
	}
	// It is held.
	if _, err := s.lockMigrations(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Error(err)
	}
}

// A server that loses its connection while it waits for the lock does not go
// on without it.
func TestLockLostWhileWaiting(t *testing.T) {
	ctx := t.Context()
	s := openRaw(t)
	if s.d == dialectSQLite {
		t.Skip("has no such lock")
	}
	unlock, err := s.lockMigrations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	raw, err := sql.Open(map[dialect]string{dialectMySQL: "mysql", dialectPostgres: "pgx"}[s.d], os.Getenv("WGSUI_TEST_DB_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	raw.SetMaxOpenConns(1)
	which, end := `SELECT CONNECTION_ID()`, `KILL %d`
	if s.d == dialectPostgres {
		which, end = `SELECT pg_backend_pid()`, `SELECT pg_terminate_backend(%d)`
	}
	var id int64
	if err := raw.QueryRowContext(ctx, which).Scan(&id); err != nil {
		t.Fatal(err)
	}
	got := make(chan error, 1)
	go func() {
		_, err := (&Store{db: raw, d: s.d}).lockMigrations(ctx)
		got <- err
	}()
	time.Sleep(300 * time.Millisecond) // it waits by now
	if _, err := s.db.ExecContext(ctx, fmt.Sprintf(end, id)); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-got:
		if err == nil {
			t.Error("it went on without the lock")
		}
	case <-time.After(30 * time.Second):
		t.Error("it still waits")
	}
}

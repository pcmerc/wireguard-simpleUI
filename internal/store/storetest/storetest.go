// Package storetest opens a fresh store for tests. By default it uses SQLite
// in a temporary directory. Set WGSUI_TEST_DB_DRIVER (mysql or postgres) and
// WGSUI_TEST_DB_DSN to run the same tests against a server database; every
// call then drops and recreates all tables, so use a dedicated database and
// run packages sequentially (go test -p 1).
package storetest

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// Tables lists every table created by the migrations, children first.
var Tables = []string{
	"alert_messages", "alerts", "alert_channels",
	"client_connections", "client_usage", "client_activity", "watched_days", "bandwidth_usage", "client_unlocks", "group_policies", "group_resources", "resources",
	"client_locations", "group_locations", "locations",
	"account_tokens", "notifications_sent", "one_time_links", "audit_log", "sessions", "passkeys", "recovery_codes", "sso_identities",
	"group_members", "clients", "app_groups", "app_users", "app_settings", "schema_migrations",
}

// raw holds the driver and DSN of each store opened by Open, for Exec.
var raw sync.Map // *store.Store -> [2]string

// Open returns an empty, migrated store that is closed when the test ends.
func Open(t testing.TB) *store.Store {
	t.Helper()
	ctx := context.Background()
	driver, dsn := os.Getenv("WGSUI_TEST_DB_DRIVER"), os.Getenv("WGSUI_TEST_DB_DSN")
	if driver == "" || driver == "sqlite" {
		dir := t.TempDir()
		s, err := store.Open(ctx, "sqlite", "", dir)
		if err != nil {
			t.Fatal(err)
		}
		raw.Store(s, [2]string{"sqlite", "file:" + (&url.URL{Path: filepath.Join(dir, "wireguard-simpleui.db")}).EscapedPath() + "?_pragma=busy_timeout(10000)"})
		t.Cleanup(func() { raw.Delete(s); s.Close() })
		return s
	}
	sqlDriver := driver
	if driver == "postgres" {
		sqlDriver = "pgx"
	}
	db, err := sql.Open(sqlDriver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	// RefuseDeletes's table on MySQL, if a run ended before removing it,
	// first: it refers to one of the others.
	for _, tbl := range append([]string{refuseTable}, Tables...) {
		if _, err := db.ExecContext(ctx, "DROP TABLE IF EXISTS "+tbl); err != nil {
			t.Fatalf("drop %s: %v", tbl, err)
		}
	}
	db.Close()
	s, err := store.Open(ctx, driver, dsn, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	raw.Store(s, [2]string{sqlDriver, dsn})
	t.Cleanup(func() { raw.Delete(s); s.Close() })
	return s
}

// Exec runs query on the database of s, a store opened by Open, over a
// connection of its own: tests use it to break the database under a
// running store.
func Exec(t testing.TB, s *store.Store, query string) {
	t.Helper()
	v, ok := raw.Load(s)
	if !ok {
		t.Fatal("storetest.Exec: the store was not opened by storetest.Open")
	}
	d := v.([2]string)
	db, err := sql.Open(d[0], d[1])
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(context.Background(), query); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// StallAudit makes writes to the audit log of s, a store opened by Open,
// wait until the returned function runs (or the test ends): a connection
// of its own holds a lock on the table.
func StallAudit(t testing.TB, s *store.Store) (release func()) {
	t.Helper()
	v, ok := raw.Load(s)
	if !ok {
		t.Fatal("storetest.StallAudit: the store was not opened by storetest.Open")
	}
	d := v.([2]string)
	db, err := sql.Open(d[0], d[1])
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var lock []string
	unlock := "ROLLBACK"
	switch d[0] {
	case "pgx":
		lock = []string{"BEGIN", "LOCK TABLE audit_log IN EXCLUSIVE MODE"}
	case "mysql":
		lock, unlock = []string{"LOCK TABLES audit_log WRITE"}, "UNLOCK TABLES"
	default:
		lock = []string{"BEGIN IMMEDIATE"}
	}
	for _, q := range lock {
		if _, err := conn.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	var once sync.Once
	release = func() {
		once.Do(func() {
			_, _ = conn.ExecContext(ctx, unlock)
			conn.Close()
			db.Close()
		})
	}
	t.Cleanup(release)
	return release
}

// Uncommitted runs queries in a transaction on the database of s, a store
// opened by Open, over a connection of its own, as somebody else who changes
// it, and returns the function that commits it.
func Uncommitted(t testing.TB, s *store.Store, queries ...string) (commit func()) {
	t.Helper()
	v, ok := raw.Load(s)
	if !ok {
		t.Fatal("storetest.Uncommitted: the store was not opened by storetest.Open")
	}
	d := v.([2]string)
	db, err := sql.Open(d[0], d[1])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	tx, err := db.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback() })
	for _, q := range queries {
		if _, err := tx.ExecContext(context.Background(), q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	return func() {
		if err := tx.Commit(); err != nil {
			t.Error(err)
		}
	}
}

// refuseTable holds, on MySQL, the keys of the rows RefuseDeletes keeps.
const refuseTable = "wgsui_test_nodel"

// RefuseDeletes makes deletes of the rows table holds now in the database
// of s, a store opened by Open, fail until the returned function runs (or
// the test ends), as a database that refuses the statement would. On
// PostgreSQL and SQLite a trigger refuses every delete of the table. On
// MySQL, where a trigger needs a privilege tests do not have once binary
// logging is on, a table of the current rows' keys refers to them, so
// that deleting one of them fails; rows added later can be deleted.
func RefuseDeletes(t testing.TB, s *store.Store, table string) (undo func()) {
	t.Helper()
	v, ok := raw.Load(s)
	if !ok {
		t.Fatal("storetest.RefuseDeletes: the store was not opened by storetest.Open")
	}
	var create, drop []string
	switch d := v.([2]string); d[0] {
	case "pgx":
		create = []string{
			`CREATE OR REPLACE FUNCTION wgsui_test_nodel() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'delete refused'; END $$ LANGUAGE plpgsql`,
			`CREATE TRIGGER wgsui_test_nodel BEFORE DELETE ON ` + table + ` FOR EACH ROW EXECUTE FUNCTION wgsui_test_nodel()`,
		}
		drop = []string{`DROP TRIGGER wgsui_test_nodel ON ` + table}
	case "mysql":
		keys := strings.Join(primaryKey(t, d, table), ", ")
		create = []string{
			`CREATE TABLE ` + refuseTable + ` ENGINE=InnoDB AS SELECT ` + keys + ` FROM ` + table,
			`ALTER TABLE ` + refuseTable + ` ADD FOREIGN KEY (` + keys + `) REFERENCES ` + table + ` (` + keys + `)`,
		}
		drop = []string{`DROP TABLE ` + refuseTable}
	default:
		create = []string{`CREATE TRIGGER wgsui_test_nodel BEFORE DELETE ON ` + table + ` BEGIN SELECT RAISE(ABORT, 'delete refused'); END`}
		drop = []string{`DROP TRIGGER wgsui_test_nodel`}
	}
	for _, q := range create {
		Exec(t, s, q)
	}
	var once sync.Once
	undo = func() {
		once.Do(func() {
			for _, q := range drop {
				Exec(t, s, q)
			}
		})
	}
	t.Cleanup(undo)
	return undo
}

// primaryKey returns the primary key columns of a MySQL table, in order.
func primaryKey(t testing.TB, d [2]string, table string) []string {
	t.Helper()
	db, err := sql.Open(d[0], d[1])
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.QueryContext(context.Background(), `SELECT column_name FROM information_schema.key_column_usage
		WHERE table_schema = DATABASE() AND table_name = ? AND constraint_name = 'PRIMARY' ORDER BY ordinal_position`, table)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var cols []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		cols = append(cols, c)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(cols) == 0 {
		t.Fatalf("storetest.RefuseDeletes: %s has no primary key", table)
	}
	return cols
}

// Columns returns the names of the columns of a table of s, a store opened by
// Open on SQLite.
func Columns(t testing.TB, s *store.Store, table string) (names []string) {
	t.Helper()
	d, _ := raw.Load(s)
	db, err := sql.Open("sqlite", d.([2]string)[1])
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.QueryContext(context.Background(), `SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		names = append(names, c)
	}
	if err := rows.Err(); err != nil || len(names) == 0 {
		t.Fatalf("storetest.Columns: %d columns of %s: %v", len(names), table, err)
	}
	return names
}

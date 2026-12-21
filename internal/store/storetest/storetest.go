// Package storetest opens a fresh store for tests. By default it uses SQLite
// in a temporary directory. Set WGSUI_TEST_DB_DRIVER (mysql or postgres) and
// WGSUI_TEST_DB_DSN to run the same tests against a server database; every
// call then drops and recreates all tables, so use a dedicated database and
// run packages sequentially (go test -p 1).
package storetest

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// Tables lists every table created by the migrations, children first.
var Tables = []string{
	"client_locations", "group_locations", "locations",
	"account_tokens", "notifications_sent", "one_time_links", "audit_log", "sessions", "recovery_codes", "sso_identities",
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
		raw.Store(s, [2]string{"sqlite", "file:" + filepath.Join(dir, "wireguard-simpleui.db") + "?_pragma=busy_timeout(10000)"})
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
	for _, tbl := range Tables {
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

// RefuseDeletes makes every delete of a row of table in the database of s,
// a store opened by Open, fail until the returned function runs (or the
// test ends), as a database that refuses the statement would.
func RefuseDeletes(t testing.TB, s *store.Store, table string) (undo func()) {
	t.Helper()
	v, ok := raw.Load(s)
	if !ok {
		t.Fatal("storetest.RefuseDeletes: the store was not opened by storetest.Open")
	}
	var create, drop []string
	switch v.([2]string)[0] {
	case "pgx":
		create = []string{
			`CREATE OR REPLACE FUNCTION wgsui_test_nodel() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'delete refused'; END $$ LANGUAGE plpgsql`,
			`CREATE TRIGGER wgsui_test_nodel BEFORE DELETE ON ` + table + ` FOR EACH ROW EXECUTE FUNCTION wgsui_test_nodel()`,
		}
		drop = []string{`DROP TRIGGER wgsui_test_nodel ON ` + table}
	case "mysql":
		create = []string{`CREATE TRIGGER wgsui_test_nodel BEFORE DELETE ON ` + table + ` FOR EACH ROW SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'delete refused'`}
		drop = []string{`DROP TRIGGER wgsui_test_nodel`}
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

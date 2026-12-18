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
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// Tables lists every table created by the migrations, children first.
var Tables = []string{
	"client_locations", "group_locations", "locations",
	"account_tokens", "notifications_sent", "one_time_links", "audit_log", "sessions", "recovery_codes", "sso_identities",
	"group_members", "clients", "app_groups", "app_users", "app_settings", "schema_migrations",
}

// Open returns an empty, migrated store that is closed when the test ends.
func Open(t testing.TB) *store.Store {
	t.Helper()
	ctx := context.Background()
	driver, dsn := os.Getenv("WGSUI_TEST_DB_DRIVER"), os.Getenv("WGSUI_TEST_DB_DSN")
	if driver == "" || driver == "sqlite" {
		s, err := store.Open(ctx, "sqlite", "", t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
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
	t.Cleanup(func() { s.Close() })
	return s
}

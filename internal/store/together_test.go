package store_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// serverDB returns the database server to test with, and a connection to it.
func serverDB(t *testing.T) (driver, dsn string, db *sql.DB) {
	t.Helper()
	driver, dsn = os.Getenv("WGSUI_TEST_DB_DRIVER"), os.Getenv("WGSUI_TEST_DB_DSN")
	name := map[string]string{"mysql": "mysql", "postgres": "pgx"}[driver]
	if name == "" {
		t.Skip("needs PostgreSQL or MySQL")
	}
	db, err := sql.Open(name, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return driver, dsn, db
}

func dropAll(t *testing.T, db *sql.DB) {
	t.Helper()
	for _, tbl := range storetest.Tables {
		if _, err := db.ExecContext(t.Context(), "DROP TABLE IF EXISTS "+tbl); err != nil {
			t.Fatal(err)
		}
	}
}

// Servers that start at the same moment on an empty database all come up,
// also after one that ended without giving the lock back.
func TestOpenTogether(t *testing.T) {
	driver, dsn, db := serverDB(t)
	for range 3 {
		dropAll(t, db)
		var wg sync.WaitGroup
		errs := make([]error, 6)
		for i := range errs {
			wg.Go(func() {
				s, err := store.Open(t.Context(), driver, dsn, "")
				if err != nil {
					errs[i] = err
					return
				}
				defer s.Close()
				if n, err := s.CountUsers(t.Context()); err != nil || n != 0 {
					errs[i] = errors.Join(err, errors.New("no tables"))
				}
			})
		}
		wg.Wait()
		if err := errors.Join(errs...); err != nil {
			t.Fatal(err)
		}
	}
}

// One that waits ends when it is told to.
func TestOpenWaits(t *testing.T) {
	driver, dsn, db := serverDB(t)
	dropAll(t, db) // with nothing to upgrade, nobody waits
	c, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	lock := `SELECT GET_LOCK(CONCAT('wgsui-', LEFT(SHA2(DATABASE(), 256), 40)), 5)`
	if driver == "postgres" {
		lock = `SELECT pg_advisory_lock(hashtext('wireguard-simpleui'), hashtext(current_schema()))`
	}
	if _, err := c.ExecContext(t.Context(), lock); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if s, err := store.Open(ctx, driver, dsn, ""); err == nil {
		s.Close()
		t.Fatal("did not wait")
	}
	done := make(chan error)
	go func() {
		s, err := store.Open(t.Context(), driver, dsn, "")
		if err == nil {
			s.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatal("did not wait:", err)
	case <-time.After(time.Second):
	}
	_ = c.Raw(func(any) error { return errors.New("x") })
	if driver == "postgres" {
		_, err = c.ExecContext(t.Context(), `SELECT pg_advisory_unlock_all()`)
	} else {
		_, err = c.ExecContext(t.Context(), `SELECT RELEASE_LOCK(CONCAT('wgsui-', LEFT(SHA2(DATABASE(), 256), 40)))`)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A database of another program is refused before anything in it changes.
func TestOpenOtherProgram(t *testing.T) {
	dir, driver, dsn := t.TempDir(), os.Getenv("WGSUI_TEST_DB_DRIVER"), os.Getenv("WGSUI_TEST_DB_DSN")
	name := map[string]string{"mysql": "mysql", "postgres": "pgx"}[driver]
	if name == "" {
		driver, name, dsn = "sqlite", "sqlite", "file:"+dir+"/other.db"
	}
	db, err := sql.Open(name, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	dropAll(t, db)
	defer dropAll(t, db)
	for _, q := range []string{
		"CREATE TABLE schema_migrations (version BIGINT NOT NULL PRIMARY KEY, dirty BOOLEAN NOT NULL)",
		"INSERT INTO schema_migrations VALUES (12, FALSE)",
		"CREATE TABLE clients (id BIGINT NOT NULL PRIMARY KEY, name VARCHAR(50) NOT NULL)",
	} {
		if _, err := db.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	if s, err := store.Open(t.Context(), driver, dsn, dir); err == nil || !strings.Contains(err.Error(), "another program") {
		if err == nil {
			s.Close()
		}
		t.Error(err)
	}
	rows, err := db.QueryContext(t.Context(), "SELECT * FROM clients")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if cols, err := rows.Columns(); err != nil || len(cols) != 2 {
		t.Errorf("%v, %v", cols, err)
	}
}

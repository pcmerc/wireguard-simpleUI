package store_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// A database without tables is none yet; one that cannot be read is not
// taken for that.
func TestOpenAsIsNoDatabase(t *testing.T) {
	ctx := context.Background()
	s := storetest.Open(t)
	driver, dsn, dir := os.Getenv("WGSUI_TEST_DB_DRIVER"), os.Getenv("WGSUI_TEST_DB_DSN"), t.TempDir()
	if driver == "" || driver == "sqlite" {
		driver = "sqlite"
		if err := os.WriteFile(filepath.Join(dir, "wireguard-simpleui.db"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	} else {
		storetest.Exec(t, s, `DROP TABLE schema_migrations`)
	}
	if _, _, err := OpenAsIs(ctx, driver, dsn, dir); !errors.Is(err, ErrNoDatabase) {
		t.Errorf("no tables: %v", err)
	}

	if driver == "sqlite" {
		damaged := make([]byte, 8192)
		for i := range damaged {
			damaged[i] = byte(i)
		}
		if err := os.WriteFile(filepath.Join(dir, "wireguard-simpleui.db"), damaged, 0o600); err != nil {
			t.Fatal(err)
		}
	} else {
		storetest.Exec(t, s, `CREATE TABLE schema_migrations (other INT)`)
	}
	if _, _, err := OpenAsIs(ctx, driver, dsn, dir); err == nil || errors.Is(err, ErrNoDatabase) {
		t.Errorf("not readable: %v", err)
	}
}

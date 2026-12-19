package store_test

import (
	"context"
	"os"
	"strings"
	"testing"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
)

// On MySQL a value too long for its column is refused, not cut, and a DSN
// that turns strict mode off is refused when the store opens.
func TestMySQLSessionsAreStrict(t *testing.T) {
	if os.Getenv("WGSUI_TEST_DB_DRIVER") != "mysql" {
		t.Skip("MySQL only")
	}
	ctx := context.Background()
	s := open(t)
	if err := s.SetSetting(ctx, "long", strings.Repeat("x", 70000)); err == nil {
		got, _, _ := s.GetSetting(ctx, "long")
		t.Fatalf("70000 bytes stored as %d", len(got))
	}
	dsn := os.Getenv("WGSUI_TEST_DB_DSN")
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	if s2, err := Open(ctx, "mysql", dsn+sep+"sql_mode=%27NO_ENGINE_SUBSTITUTION%27", t.TempDir()); err == nil {
		s2.Close()
		t.Fatal("non-strict session accepted")
	} else if !strings.Contains(err.Error(), "not strict") {
		t.Fatalf("error: %v", err)
	}
	s3, err := Open(ctx, "mysql", dsn+sep+"sql_mode=%27STRICT_TRANS_TABLES%27", t.TempDir())
	if err != nil {
		t.Fatalf("own strict sql_mode: %v", err)
	}
	s3.Close()
}

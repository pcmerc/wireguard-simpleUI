package store

import (
	"context"
	"strings"
	"testing"
)

// The error about a PostgreSQL DSN that cannot be read does not have a part of
// its password, but says what to do, or what is wrong.
func TestErrorHidesDSN(t *testing.T) {
	for dsn, want := range map[string]string{
		"host=127.0.0.1 port=1 user=u password=first SECOND dbname=x":             "single quotes",
		"host=127.0.0.1 port=1 user=u password=first SECOND":                      "single quotes",
		"host=127.0.0.1 port=1 user=u password='first SECOND":                     "DSN cannot be read",
		"host=127.0.0.1 port=99999999 user=u password='first SECOND' dbname=x":    "port",
		"host=127.0.0.1 user=u password='first SECOND' sslrootcert=/no/such/file": "/no/such/file",
		"postgres://u:first SECOND@127.0.0.1:1/x?sslmode=disable":                 "127.0.0.1",
	} {
		_, err := Open(context.Background(), "postgres", dsn, t.TempDir())
		if err == nil {
			t.Fatal(dsn)
		}
		if got := err.Error(); strings.Contains(got, "SECOND") || strings.Contains(got, "first") || !strings.Contains(got, want) {
			t.Errorf("%s\n%s", dsn, got)
		}
	}
}

package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/backup"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// The copy that a restore makes of the data it replaces has what a server of
// another host changed, and what it began with, while the restore waited for
// the confirmation and that server was then stopped.
func TestRestoreCopyIsOfNow(t *testing.T) {
	src := t.TempDir()
	startServer(t, src, "laptop")
	file := makeBackup(t, src)
	for _, empty := range []bool{false, true} {
		dst, other := t.TempDir(), t.TempDir()
		out, dsn := useDB(t, dst) // MySQL or PostgreSQL: only these can be shared
		driver := os.Getenv("WGSUI_TEST_DB_DRIVER")
		environment := func(dir string) { t.Setenv("WGSUI_DATA_DIR", dir) }
		want := []string{"phone", "tablet"}
		if empty { // the schema and no data
			st, err := store.Open(context.Background(), driver, dsn, dst)
			if err != nil {
				t.Fatal(err)
			}
			st.Close()
			want = want[1:]
		} else {
			serve(t, "phone")
			b, err := os.ReadFile(filepath.Join(dst, "secret.key"))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(other, "secret.key"), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		isTerminal = func() bool { return true }
		stdin = &onRead{r: strings.NewReader("restore\n"), do: func() {
			environment(other)
			ctx := context.Background()
			st, err := store.Open(ctx, driver, dsn, other)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			if empty {
				if err := st.CreateUser(ctx, &store.User{Username: "admin", Role: "admin"}); err != nil {
					t.Fatal(err)
				}
			}
			if err := st.CreateClient(ctx, &store.Client{Name: "tablet", PublicKey: "tablet-pub", Addresses: []string{"10.8.0.10/32"}}); err != nil {
				t.Fatal(err)
			}
			environment(dst)
		}}
		if err := runRestore(restoreOptions{passFile: passFile(t, testPass), file: file}); err != nil {
			t.Logf("empty %t: refused: %v", empty, err)
			continue // that is fine too
		}
		copies, _ := filepath.Glob(filepath.Join(dst, "backups", "*"+backup.Ext))
		var got []string
		for _, f := range copies {
			c, err := backup.ReadFile(f, testPass)
			if err != nil {
				t.Fatal(err)
			}
			for _, row := range c.Tables["clients"] {
				got = append(got, row["name"].(string))
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("empty %t: %q was replaced, the copy has %q\n%s", empty, want, got, out)
		}
	}
}

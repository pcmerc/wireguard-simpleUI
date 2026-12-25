package store_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// The database is in the data directory whatever that is called, and one that
// an earlier version made elsewhere is not taken for a new installation.
func TestDatabaseInDataDirectory(t *testing.T) {
	ctx := t.Context()
	open := func(dir string) error {
		s, err := store.Open(ctx, "sqlite", "", dir)
		if err != nil {
			return err
		}
		return s.Close()
	}
	for name, old := range map[string]string{
		"data#1": "data", "a?b": "a", "100%25": "100%/wireguard-simpleui.db", "with space": "", "50% [x]": "", "a%zz%41": "a%zzA/wireguard-simpleui.db", "b%00c": "b",
	} {
		top := t.TempDir()
		dir := filepath.Join(top, name)
		for range 2 {
			if err := open(dir); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		path := filepath.Join(dir, "wireguard-simpleui.db")
		if fi, err := os.Stat(path); err != nil || fi.Size() == 0 || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", name, fi, err)
		}
		if all, err := os.ReadDir(top); err != nil || len(all) != 1 {
			t.Errorf("%s: %v %v", name, all, err)
		}
		if old == "" {
			continue
		}
		old = filepath.Join(top, old)
		if err := os.MkdirAll(filepath.Dir(old), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path, old); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil { // as it was left
			t.Fatal(err)
		}
		if err := open(dir); err == nil || !strings.Contains(err.Error(), old+",") {
			t.Errorf("%s: %v", name, err)
		}
		if fi, err := os.Stat(path); err != nil || fi.Size() != 0 {
			t.Errorf("%s: %v %v", name, fi, err)
		}
		if _, _, err := store.OpenAsIs(ctx, "sqlite", "", dir); err == nil || !strings.Contains(err.Error(), old+",") {
			t.Errorf("%s: %v", name, err)
		}
		if err := os.Rename(old, path); err != nil {
			t.Fatal(err)
		}
		if err := open(dir); err != nil {
			t.Errorf("%s: moved: %v", name, err)
		}
	}
}

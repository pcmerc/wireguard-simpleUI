//go:build linux

package cluster

import (
	"os"
	"path/filepath"
	"testing"
)

// A boot ID that cannot be read, for example while no file descriptor is
// left, is read again at the next call; once read, it is kept.
func TestBootIDReadAgainAfterFailure(t *testing.T) {
	path := bootIDPath
	bootIDCache.Lock()
	cached := bootIDCache.id
	bootIDCache.id = ""
	bootIDCache.Unlock()
	t.Cleanup(func() {
		bootIDPath = path
		bootIDCache.Lock()
		bootIDCache.id = cached
		bootIDCache.Unlock()
	})

	dir := t.TempDir()
	bootIDPath = filepath.Join(dir, "missing")
	if id := bootID(); id != "" {
		t.Fatalf("bootID of a missing file = %q", id)
	}
	first := filepath.Join(dir, "first")
	if err := os.WriteFile(first, []byte("boot-a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bootIDPath = first
	if id := bootID(); id != "boot-a" {
		t.Fatalf("bootID after a failed read = %q, want boot-a", id)
	}
	second := filepath.Join(dir, "second")
	if err := os.WriteFile(second, []byte("boot-b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bootIDPath = second
	if id := bootID(); id != "boot-a" {
		t.Errorf("bootID once read = %q, want boot-a", id)
	}
}

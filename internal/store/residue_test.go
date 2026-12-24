package store

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// What was deleted from an SQLite database does not stay in its file.
func TestDeletedIsOverwritten(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := Open(ctx, "sqlite", "", dir)
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{Name: "laptop", PublicKey: "pub", PrivateKey: "sealed-private-key", Enabled: true}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	b := &HistoryBatch{}
	for i := range 200 {
		b.New = append(b.New, &Connection{ClientID: c.ID, Address: fmt.Sprintf("203.0.113.%d", 1+i), Network: "203.0.113.0/24", StartedAt: 1, LastSeen: 2})
	}
	if err := s.SaveHistory(ctx, b); err != nil {
		t.Fatal(err)
	}
	read := func() []byte {
		t.Helper()
		// Closing it writes the write-ahead log back and removes it.
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(dir, "wireguard-simpleui.db"))
		if err != nil {
			t.Fatal(err)
		}
		if s, err = Open(ctx, "sqlite", "", dir); err != nil {
			t.Fatal(err)
		}
		return b
	}
	if f := read(); !bytes.Contains(f, []byte("203.0.113.")) || !bytes.Contains(f, []byte("sealed-private-key")) {
		t.Fatal("the database is not in the file")
	}
	if err := s.ClearHistory(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.SetClientKeys(ctx, c, "pub2", ""); err != nil {
		t.Fatal(err)
	}
	if f := read(); bytes.Contains(f, []byte("203.0.113.")) || bytes.Contains(f, []byte("sealed-private-key")) {
		t.Error("what was deleted is still in the file")
	}
	s.Close()
}

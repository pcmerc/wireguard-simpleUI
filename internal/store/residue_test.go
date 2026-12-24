package store

import (
	"bytes"
	"context"
	"database/sql"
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

// Nor does it stay in the write-ahead log until the server stops.
func TestLogEmptied(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := Open(ctx, "sqlite", "", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := &Client{Name: "laptop", PublicKey: "pub", PrivateKey: "sealed-private-key", Enabled: true}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	if err := s.SetClientKeys(ctx, c, "pub2", ""); err != nil {
		t.Fatal(err)
	}
	found := func() (in []string) {
		for _, f := range []string{"wireguard-simpleui.db", "wireguard-simpleui.db-wal"} {
			b, err := os.ReadFile(filepath.Join(dir, f))
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(b, []byte("sealed-private-key")) {
				in = append(in, f)
			}
		}
		return in
	}
	if in := found(); len(in) == 0 {
		t.Fatal("the log has nothing to empty")
	}
	if err := s.EmptyLog(ctx); err != nil {
		t.Fatal(err)
	}
	if in := found(); len(in) > 0 {
		t.Errorf("the old key is still in %v", in)
	}
}

// What versions before 0.11.1 left of deleted data goes when the file is
// rewritten, once.
func TestOverwriteResidue(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "wireguard-simpleui.db")
	residue := func() bool {
		t.Helper()
		f, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return bytes.Contains(f, []byte("203.0.113.")) || bytes.Contains(f, []byte("sealed-private-key"))
	}
	s, err := Open(ctx, "sqlite", "", dir)
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{Name: "laptop", PublicKey: "pub", PrivateKey: "sealed-private-key", Enabled: true}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	b := &HistoryBatch{}
	for i := range 2000 {
		b.New = append(b.New, &Connection{ClientID: c.ID, Address: fmt.Sprintf("203.0.113.%d", 1+i%250), Network: "203.0.113.0/24", StartedAt: int64(i), LastSeen: int64(i)})
	}
	if err := s.SaveHistory(ctx, b); err != nil {
		t.Fatal(err)
	}
	if did, err := s.Overwrite(ctx); err != nil || did {
		t.Errorf("a new database is rewritten: %t %v", did, err)
	}
	s.Close()
	// As 0.11.0 opened it.
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"DELETE FROM client_connections", "UPDATE clients SET private_key = ''", "PRAGMA user_version = 0"} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	if !residue() {
		t.Fatal("nothing is left to overwrite")
	}
	for i := range 3 {
		if s, err = Open(ctx, "sqlite", "", dir); err != nil {
			t.Fatal(err)
		}
		if did, err := s.Overwrite(ctx); err != nil || did != (i == 0) {
			t.Errorf("start %d: rewritten %t %v", i, did, err)
		}
		if residue() {
			t.Error("the file still holds what was deleted")
		}
		if got, err := s.GetClient(ctx, c.ID); err != nil || got.Name != "laptop" {
			t.Errorf("client: %+v %v", got, err)
		}
		s.Close()
	}
	if es, err := os.ReadDir(dir); err != nil || len(es) != 1 {
		t.Errorf("files: %v %v", es, err)
	}
}

// One that cannot be rewritten stays as it is, and is tried again.
func TestOverwriteFails(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := Open(ctx, "sqlite", "", dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := &Client{Name: "laptop", PublicKey: "pub", Enabled: true}
	if err := s.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	s.db.SetMaxOpenConns(1)
	if _, err := s.db.Exec(`PRAGMA user_version = 0; PRAGMA busy_timeout = 50`); err != nil {
		t.Fatal(err)
	}
	// Another process reads it meanwhile.
	other, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "wireguard-simpleui.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	tx, err := other.Begin()
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM clients`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if did, err := s.Overwrite(ctx); err == nil || did {
		t.Errorf("rewritten while it is read: %t %v", did, err)
	}
	_ = tx.Rollback()
	if _, err := s.GetClient(ctx, c.ID); err != nil {
		t.Error(err)
	}
	if did, err := s.Overwrite(ctx); err != nil || !did {
		t.Errorf("not tried again: %t %v", did, err)
	}
}

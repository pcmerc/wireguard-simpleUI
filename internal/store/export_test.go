package store

import (
	"context"
	"time"
)

// Test hooks for package store_test.

// BackupSchema returns the backed-up and wiped tables and every table's
// columns as the migrations define them.
func BackupSchema() (backup, wipe []string, columns map[string][]string) {
	columns = map[string][]string{}
	for table, cols := range schemaColumns() {
		for _, c := range cols {
			columns[table] = append(columns[table], c.Name)
		}
	}
	return backupTables, wipeTables, columns
}

// DBColumns returns the columns the database reports for a table.
func (s *Store) DBColumns(ctx context.Context, table string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT * FROM "+table+" WHERE 1 = 0")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return rows.Columns()
}

// CountRows returns the number of rows in a table.
func (s *Store) CountRows(ctx context.Context, table string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&n)
	return n, err
}

// MinBackupSchema and DumpUpgrades expose the backup upgrade path.
const MinBackupSchema = minBackupSchema

func DumpUpgradeVersions() map[int64]bool {
	m := map[int64]bool{}
	for v := range dumpUpgrades {
		m[v] = true
	}
	return m
}

// RowSize is about the size of a row as JSON, as Export counts it.
func RowSize(row map[string]any) int64 { return rowSize(row) }

// ImportAccountToken stores a link without checking the account, as one
// stored by an earlier version.
func (s *Store) ImportAccountToken(ctx context.Context, t *AccountToken) error {
	_, err := s.exec(ctx, s.db, `INSERT INTO account_tokens (token_hash, user_id, purpose, created_by, created_at, expires_at, used_at)
		VALUES (?, ?, ?, ?, ?, ?, 0)`, t.TokenHash, t.UserID, t.Purpose, t.CreatedBy, t.CreatedAt, t.ExpiresAt)
	return wrapErr(err)
}

// MovedAt is what every client and user moved in the periods at time at.
func (s *Store) MovedAt(ctx context.Context, at time.Time) (map[string]Moved, error) {
	return s.moved(ctx, s.db, at.Unix()/86400, ``)
}

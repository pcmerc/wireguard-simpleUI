package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
)

// Deadlocks and serialization failures are tried again; other errors are
// not.
func TestRetryTx(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{&mysql.MySQLError{Number: 1213}, true},
		{fmt.Errorf("revoke: %w", &mysql.MySQLError{Number: 1213}), true},
		{&mysql.MySQLError{Number: 1062}, false},
		{&pgconn.PgError{Code: "40P01"}, true},
		{&pgconn.PgError{Code: "40001"}, true},
		{&pgconn.PgError{Code: "23505"}, false},
		{errors.New("deadlock"), false},
		{sql.ErrNoRows, false},
	} {
		if got := isTransient(tc.err); got != tc.want {
			t.Errorf("isTransient(%v) = %t, want %t", tc.err, got, tc.want)
		}
	}

	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	calls := 0
	err = s.retryTx(ctx, func(*sql.Tx) error {
		if calls++; calls < 3 {
			return &pgconn.PgError{Code: "40P01"}
		}
		return nil
	})
	if err != nil || calls != 3 {
		t.Errorf("transient failures: %v after %d calls, want success after 3", err, calls)
	}
	calls = 0
	err = s.retryTx(ctx, func(*sql.Tx) error { calls++; return &mysql.MySQLError{Number: 1213} })
	if err == nil || calls != 3 {
		t.Errorf("lasting deadlock: %v after %d calls, want an error after 3", err, calls)
	}
	calls = 0
	err = s.retryTx(ctx, func(*sql.Tx) error { calls++; return sql.ErrNoRows })
	if !errors.Is(err, sql.ErrNoRows) || calls != 1 {
		t.Errorf("other error: %v after %d calls, want it after 1", err, calls)
	}
}

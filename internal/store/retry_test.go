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
		{&mysql.MySQLError{Number: 1020}, true},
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
	if err == nil || calls != retryAttempts {
		t.Errorf("lasting deadlock: %v after %d calls, want an error after %d", err, calls, retryAttempts)
	}
	calls = 0
	err = s.retryTx(ctx, func(*sql.Tx) error { calls++; return sql.ErrNoRows })
	if !errors.Is(err, sql.ErrNoRows) || calls != 1 {
		t.Errorf("other error: %v after %d calls, want it after 1", err, calls)
	}
}

// A transaction the database keeps aborting as a deadlock is run up to
// retryAttempts times; other errors are returned at once.
func TestRetryAttempts(t *testing.T) {
	ctx := context.Background()
	deadlock := &mysql.MySQLError{Number: 1213, Message: "Deadlock found"}
	for _, failures := range []int{0, 1, retryAttempts - 1, retryAttempts, retryAttempts + 3} {
		runs := 0
		err := retry(ctx, func() error {
			runs++
			if runs <= failures {
				return deadlock
			}
			return nil
		})
		want := min(failures+1, retryAttempts)
		if runs != want || (failures < retryAttempts) != (err == nil) {
			t.Errorf("%d failures: %d runs, err %v; want %d runs", failures, runs, err, want)
		}
	}
	other, runs := errors.New("other"), 0
	if err := retry(ctx, func() error { runs++; return other }); err != other || runs != 1 {
		t.Errorf("other error: %v after %d runs", err, runs)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	runs = 0
	if err := retry(cctx, func() error { runs++; return deadlock }); !errors.Is(err, deadlock) || runs != 1 {
		t.Errorf("cancelled: %v after %d runs", err, runs)
	}
}

// Transactions that run alone are tried again too: other writers to the
// same rows (enabling a client, its keys, its links) can deadlock with them.
func TestLockedTxRetries(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	calls := 0
	err = s.lockedTx(ctx, func(*sql.Tx) error {
		if calls++; calls < retryAttempts {
			return &mysql.MySQLError{Number: 1213}
		}
		return nil
	})
	if err != nil || calls != retryAttempts {
		t.Errorf("transient failures: %v after %d calls, want success after %d", err, calls, retryAttempts)
	}
	calls = 0
	err = s.lockedTx(ctx, func(*sql.Tx) error { calls++; return ErrChanged })
	if !errors.Is(err, ErrChanged) || calls != 1 {
		t.Errorf("other error: %v after %d calls, want it after 1", err, calls)
	}
}

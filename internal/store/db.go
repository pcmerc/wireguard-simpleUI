// Package store persists wireguard-simpleUI state in SQLite (default), MySQL
// or PostgreSQL. The schema avoids dialect specific features (no NULLs, no
// auto-increment, no upserts) so the same SQL runs on all three engines.
package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-sql-driver/mysql"   // MySQL driver
	"github.com/jackc/pgx/v5/pgconn"   // PostgreSQL errors
	_ "github.com/jackc/pgx/v5/stdlib" // PostgreSQL driver
	"modernc.org/sqlite"               // pure Go SQLite driver
)

// ErrNotFound is returned when a record does not exist.
var ErrNotFound = errors.New("store: not found")

// ErrConflict is returned when a unique constraint would be violated.
var ErrConflict = errors.New("store: already exists")

// ErrEmailInUse is returned when another account already has the email
// address being stored.
var ErrEmailInUse = errors.New("store: email address in use")

// ErrProviderLinked is returned when an identity would be linked to an
// account that already has one from the same provider.
var ErrProviderLinked = errors.New("store: account already linked to this provider")

// SQLite's own LOWER leaves every letter but A to Z as it is, so that a
// search for a name in lower case, as the other databases have it, would not
// find "Österreich".
func init() {
	sqlite.MustRegisterDeterministicScalarFunction("lower", 1, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		if s, ok := args[0].(string); ok {
			return strings.ToLower(s), nil
		}
		return args[0], nil
	})
}

type dialect int

const (
	dialectSQLite dialect = iota
	dialectMySQL
	dialectPostgres
)

// Store wraps the database connection.
type Store struct {
	db *sql.DB
	d  dialect
	// site is the relying party ID of the passkeys that can be used here
	// (see SetPasskeySite), "" for none.
	site atomic.Pointer[string]
}

// Open connects to the database and runs pending migrations.
func Open(ctx context.Context, driver, dsn, dataDir string) (*Store, error) {
	return open(ctx, driver, dsn, dataDir, true)
}

// ErrNoDatabase is returned by OpenExisting and OpenAsIs when there is no
// database yet.
var ErrNoDatabase = errors.New("store: no database found")

// OpenExisting connects to a database that already has the current schema,
// without creating or changing anything: for reading it next to a running
// server, which may be an older version.
func OpenExisting(ctx context.Context, driver, dsn, dataDir string) (*Store, error) {
	s, v, err := OpenAsIs(ctx, driver, dsn, dataDir)
	if err != nil {
		return nil, err
	}
	if v != SchemaVersion() {
		s.Close()
		if v > SchemaVersion() {
			return nil, errNewerSchema(v)
		}
		return nil, fmt.Errorf("store: the database schema is version %d, this version uses %d: run the service of this version once to upgrade it", v, SchemaVersion())
	}
	return s, nil
}

func errNewerSchema(v int64) error {
	return fmt.Errorf("store: the database was used by a newer version (its schema is version %d, this version uses %d): use that version or a newer one", v, SchemaVersion())
}

// OpenAsIs connects to an existing database without creating or changing
// anything, and returns the version of its schema: with an older one, only
// Instances, CountUsers, GetSetting and Upgrade can be used.
func OpenAsIs(ctx context.Context, driver, dsn, dataDir string) (*Store, int64, error) {
	if (driver == "sqlite" || driver == "") && dsn == "" {
		if _, err := os.Stat(filepath.Join(dataDir, "wireguard-simpleui.db")); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, 0, ErrNoDatabase
			}
			return nil, 0, err
		}
	}
	s, err := open(ctx, driver, dsn, dataDir, false)
	if err != nil {
		return nil, 0, err
	}
	v, err := s.version(ctx)
	if err != nil && !isNoTable(err) {
		s.Close()
		return nil, 0, fmt.Errorf("store: read the version of the database schema: %w", err)
	} else if v == 0 {
		s.Close()
		return nil, 0, ErrNoDatabase
	}
	return s, v, nil
}

// Upgrade brings the schema of a database opened with OpenAsIs up to date.
func (s *Store) Upgrade(ctx context.Context) error { return s.migrate(ctx) }

func open(ctx context.Context, driver, dsn, dataDir string, migrate bool) (*Store, error) {
	var (
		s   = &Store{}
		err error
	)
	switch driver {
	case "sqlite", "":
		s.d = dialectSQLite
		if dsn == "" {
			path := filepath.Join(dataDir, "wireguard-simpleui.db")
			if err := checkMovedFile(path); err != nil {
				return nil, err
			}
			if migrate {
				if err := os.MkdirAll(dataDir, 0o700); err != nil {
					return nil, err
				}
				// Pre-create the file with restrictive permissions.
				if f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600); err == nil {
					f.Close()
				}
			}
			dsn = fileURI(path)
		}
		sep := "?"
		if strings.Contains(dsn, "?") {
			sep = "&"
		}
		// What is deleted, such as keys and the history, is overwritten.
		dsn += sep + "_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)&_pragma=secure_delete(1)&_txlock=immediate"
		s.db, err = sql.Open("sqlite", dsn)
		if err == nil {
			s.db.SetMaxOpenConns(4)
		}
	case "mysql":
		s.d = dialectMySQL
		c, cerr := strictMySQL(dsn)
		if cerr != nil {
			return nil, cerr
		}
		conn, cerr := mysql.NewConnector(c)
		if cerr != nil {
			return nil, cerr
		}
		s.db = sql.OpenDB(conn)
	case "postgres":
		s.d = dialectPostgres
		s.db, err = sql.Open("pgx", dsn)
	default:
		return nil, fmt.Errorf("store: unsupported driver %q", driver)
	}
	if err != nil {
		return nil, err
	}
	if s.d != dialectSQLite {
		s.db.SetMaxOpenConns(16)
		s.db.SetConnMaxLifetime(30 * time.Minute)
	}
	pingCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := s.db.PingContext(pingCtx); err != nil {
		s.db.Close()
		return nil, fmt.Errorf("store: connect: %w", withoutDSN(err))
	}
	if s.d == dialectMySQL {
		if err := s.checkStrictMySQL(pingCtx); err != nil {
			s.db.Close()
			return nil, err
		}
	}
	if migrate {
		if err := s.migrate(ctx); err != nil {
			s.db.Close()
			return nil, err
		}
	}
	return s, nil
}

// fileURI returns path for SQLite, which would take a ?, # or % in it for the
// end of the name or an escape.
func fileURI(path string) string { return "file:" + (&url.URL{Path: path}).EscapedPath() }

// checkMovedFile returns an error when the database that belongs at path is
// where versions before 0.14.4 made it, with one of those characters in path.
func checkMovedFile(path string) error {
	old := path
	if i := strings.IndexAny(old, "?#"); i >= 0 {
		old = old[:i]
	}
	old = unescape(old)
	size := func(name string) int64 {
		if fi, err := os.Stat(name); err == nil && fi.Mode().IsRegular() {
			return fi.Size()
		}
		return 0
	}
	if old == path || size(path) > 0 || size(old) == 0 {
		return nil
	}
	return fmt.Errorf("store: an earlier version may have put the database of this server in %s, as the name of its data directory has a ?, # or %%: move that file there, as %s, with those next to it that end in -wal and -shm; or, if it is something else, use another data directory", old, path)
}

// unescape returns the file that SQLite takes the path of a URI for: with the
// escapes that are none left as they are, and until one of a zero byte.
func unescape(path string) string {
	var b strings.Builder
	for i := 0; i < len(path); i++ {
		if path[i] == '%' && i+2 < len(path) {
			if n, err := strconv.ParseUint(path[i+1:i+3], 16, 8); err == nil {
				if n == 0 {
					break
				}
				b.WriteByte(byte(n))
				i += 2
				continue
			}
		}
		b.WriteByte(path[i])
	}
	return b.String()
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Ping checks database connectivity.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// rebind converts '?' placeholders to the dialect's syntax. Queries in this
// package never contain literal question marks.
func (s *Store) rebind(q string) string {
	if s.d != dialectPostgres {
		return q
	}
	var b strings.Builder
	n := 0
	for _, r := range q {
		if r == '?' {
			n++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (s *Store) exec(ctx context.Context, q querier, query string, args ...any) (sql.Result, error) {
	return q.ExecContext(ctx, s.rebind(query), args...)
}

func (s *Store) query(ctx context.Context, q querier, query string, args ...any) (*sql.Rows, error) {
	return q.QueryContext(ctx, s.rebind(query), args...)
}

func (s *Store) queryRow(ctx context.Context, q querier, query string, args ...any) *sql.Row {
	return q.QueryRowContext(ctx, s.rebind(query), args...)
}

// tx runs fn inside a transaction.
func (s *Store) tx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, s.txOptions())
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // also at a panic; nothing after the commit
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// txOptions returns the isolation of the transactions that write: READ
// COMMITTED on PostgreSQL whatever the server's default is, so that each
// statement after one that waited for a lock sees what the holder committed.
func (s *Store) txOptions() *sql.TxOptions {
	if s.d == dialectPostgres {
		return &sql.TxOptions{Isolation: sql.LevelReadCommitted}
	}
	return nil
}

// strictMySQL parses a MySQL DSN and makes each session refuse a value that
// does not fit its column, instead of cutting it with a warning: a cut
// settings value no longer decodes (which switched mandatory 2FA off), and a
// cut name or address is not what was entered. The server's other modes are
// kept. A DSN that sets sql_mode itself is used as given; checkStrictMySQL
// then refuses it unless it is strict.
func strictMySQL(dsn string) (*mysql.Config, error) {
	c, err := mysql.ParseDSN(dsn)
	if err != nil {
		return nil, fmt.Errorf("store: mysql dsn: %w", err)
	}
	for k := range c.Params {
		if strings.EqualFold(k, "sql_mode") {
			return c, nil
		}
	}
	if c.Params == nil {
		c.Params = map[string]string{}
	}
	c.Params["sql_mode"] = "CONCAT_WS(',', NULLIF(@@SESSION.sql_mode, ''), 'STRICT_ALL_TABLES')"
	return c, nil
}

// withoutDSN returns err without the text of a PostgreSQL DSN that cannot be
// read. The driver leaves out the password, but not what follows a space in it.
func withoutDSN(err error) error {
	var dsn *pgconn.ParseConfigError
	if !errors.As(err, &dsn) || strings.HasPrefix(dsn.ConnString, "postgres://") || strings.HasPrefix(dsn.ConnString, "postgresql://") {
		return err
	}
	why, text := "it is not valid", dsn.Error() // cannot parse `the DSN`: why
	in := dsn.Unwrap()
	names := in != nil && strings.HasPrefix(in.Error(), "missing ") // a part of it, too
	if i := strings.LastIndex(text, "`: "); i >= 0 && !names {
		why = text[i+3:]
	}
	return fmt.Errorf("the DSN cannot be read: %s; a value with a space must be in single quotes", why)
}

// checkStrictMySQL refuses a MySQL session whose sql_mode lets values be cut.
func (s *Store) checkStrictMySQL(ctx context.Context) error {
	var mode string
	if err := s.db.QueryRowContext(ctx, `SELECT @@SESSION.sql_mode`).Scan(&mode); err != nil {
		return fmt.Errorf("store: read the MySQL sql_mode: %w", err)
	}
	for _, m := range strings.Split(strings.ToUpper(mode), ",") {
		if m == "STRICT_ALL_TABLES" || m == "STRICT_TRANS_TABLES" {
			return nil
		}
	}
	return fmt.Errorf("store: the MySQL sql_mode %q is not strict, so values too long for a column would be cut; add STRICT_ALL_TABLES to the sql_mode in the DSN, or leave sql_mode out of it", mode)
}

// retryTx runs fn in a transaction, and again, up to retryAttempts times in
// all, when the database aborts it as a deadlock or a serialization failure:
// fn must be safe to run again.
func (s *Store) retryTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	return retry(ctx, func() error { return s.tx(ctx, fn) })
}

// retryAttempts is how often retry runs a transaction that the database keeps
// aborting. Under load MySQL can abort the same pair of transactions more
// than twice in a row.
const retryAttempts = 6

// retry runs the transaction run, and again as retryTx does. Each wait is a
// little longer, with jitter, so transactions that deadlocked with each other
// do not start again together.
func retry(ctx context.Context, run func() error) error {
	var err error
	for attempt := range retryAttempts {
		if err = run(); err == nil || !isTransient(err) || attempt == retryAttempts-1 {
			return err
		}
		wait := time.Duration(attempt+1)*20*time.Millisecond + rand.N(20*time.Millisecond)
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return err
		case <-t.C:
		}
	}
	return err
}

// isTransient detects a transaction aborted by the database to resolve a
// deadlock (MySQL 1213, PostgreSQL 40P01) or a serialization failure
// (PostgreSQL 40001; MariaDB 1020, with innodb_snapshot_isolation, which is on
// by default since 11.6), which may succeed when run again.
func isTransient(err error) bool {
	var my *mysql.MySQLError
	if errors.As(err, &my) {
		return my.Number == 1213 || my.Number == 1020
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return pg.Code == "40P01" || pg.Code == "40001"
	}
	return false
}

// lockedTx runs fn in a transaction that runs alone: one that changes
// which locations clients may use (group and client assignments, location
// and group deletions, joins), or that records or replaces the services
// using the database (MarkRunning, Import). Their checks read rows the
// others write, which MySQL and PostgreSQL let interleave at their default
// isolation, so these transactions first lock one row that every database
// has, the first row of schema_migrations (see also txOptions). SQLite needs no lock:
// every transaction takes the write lock when it begins (_txlock=immediate).
//
// A transaction that the database aborts as a deadlock or a serialization
// failure, which other writers to the same rows can cause, runs again as in
// retryTx: fn must be safe to run again.
func (s *Store) lockedTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	return retry(ctx, func() error { return s.lockedTxOnce(ctx, fn) })
}

func (s *Store) lockedTxOnce(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, s.txOptions())
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // also at a panic; nothing after the commit
	if s.d != dialectSQLite {
		var v int64
		if err := s.queryRow(ctx, tx, `SELECT version FROM schema_migrations WHERE version = 1 FOR UPDATE`).Scan(&v); err != nil {
			return fmt.Errorf("store: lock assignments: %w", err)
		}
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// placeholders returns "?, ?, ?" with n entries.
func placeholders(n int) string {
	if n <= 0 {
		return ""
	}
	return strings.TrimSuffix(strings.Repeat("?, ", n), ", ")
}

// isUniqueViolation detects unique constraint errors across drivers.
func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unique constraint") || // sqlite
		strings.Contains(msg, "duplicate entry") || // mysql
		strings.Contains(msg, "duplicate key") || // postgres
		strings.Contains(msg, "sqlstate 23505")
}

func isNoTable(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no such table") || // sqlite
		strings.Contains(msg, "error 1146") || // mysql
		strings.Contains(msg, "sqlstate 42p01") // postgres
}

func wrapErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, sql.ErrNoRows):
		return ErrNotFound
	case isUniqueViolation(err):
		return ErrConflict
	}
	return err
}

func now() int64 { return time.Now().Unix() }

// overwritten is the user_version of a SQLite file that holds nothing of
// what was deleted from it: deletions overwrite what they delete (see open),
// but versions before 0.11.1 left it in the file.
const overwritten = 1

// Overwrite rewrites the file of a SQLite database once, without what earlier
// versions deleted. It needs free space for two copies of the database, next
// to its file: a temporary one, and the pages of the write-ahead log. It
// reports whether it did; when it fails, nothing is lost, and it can be tried
// again.
func (s *Store) Overwrite(ctx context.Context) (bool, error) {
	if s.d != dialectSQLite {
		return false, nil
	}
	c, err := s.db.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer c.Close()
	var v int
	if err := c.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&v); err != nil || v >= overwritten {
		return false, err
	}
	var file string
	if err := c.QueryRowContext(ctx, `SELECT file FROM pragma_database_list WHERE name = 'main'`).Scan(&file); err != nil {
		return false, err
	}
	if file == "" { // in memory
		return false, nil
	}
	// The copy is made next to the database: a folder for temporary files can
	// be small, and is not where its content belongs. The file has no name.
	dir := strings.ReplaceAll(filepath.Dir(file), "'", "''")
	if _, err := c.ExecContext(ctx, `PRAGMA temp_store_directory = '`+dir+`'`); err != nil { //nolint:gosec // quoted
		return false, err
	}
	defer func() { _, _ = c.ExecContext(context.WithoutCancel(ctx), `PRAGMA temp_store_directory = ''`) }()
	if _, err := c.ExecContext(ctx, `VACUUM`); err != nil {
		// Give back the space that the write-ahead log took.
		_, _ = c.ExecContext(context.WithoutCancel(ctx), `PRAGMA wal_checkpoint(TRUNCATE)`)
		return false, err
	}
	// The write-ahead log can still have pages of before.
	var busy, frames, done int
	if err := c.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &frames, &done); err != nil {
		return false, err
	}
	if busy != 0 {
		return false, errors.New("store: the database is in use")
	}
	_, err = c.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version = %d`, overwritten))
	return err == nil, err
}

// EmptyLog moves what is in SQLite's write-ahead log to the database and
// empties it: what was deleted stays in the log otherwise until it is written
// over. While the database is in use it can be left for the next time.
func (s *Store) EmptyLog(ctx context.Context) error {
	if s.d != dialectSQLite {
		return nil
	}
	c, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	// Writes wait as long as this one waits for those who read.
	if _, err := c.ExecContext(ctx, `PRAGMA busy_timeout = 1000`); err != nil {
		return err
	}
	defer func() { _, _ = c.ExecContext(context.WithoutCancel(ctx), `PRAGMA busy_timeout = 10000`) }()
	var busy, frames, done int
	return c.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &frames, &done)
}

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5/pgconn"
)

// Column kinds of the portable schema (see migrations).
const (
	kindString = "string" // VARCHAR(n) and TEXT
	kindInt    = "int"    // BIGINT
	kindBool   = "bool"   // BOOLEAN
)

// backupTables are the tables a backup holds, in restore order. Sessions,
// one-time links and account tokens are left out on purpose: a restored
// server starts with everyone signed out and no outstanding links or
// invitations. So are pending join tokens of locations (see voidColumns)
// and the records of running services.
var backupTables = []string{
	"app_settings",
	"app_users",
	"app_groups",
	"group_members",
	"sso_identities",
	"recovery_codes",
	"passkeys",
	"clients",
	"notifications_sent",
	"audit_log",
	"locations",
	"group_locations",
	"client_locations",
	"resources",
	"group_resources",
	"group_policies",
	"alert_channels",
	// Or a restore would connect those again whose data is used up.
	"bandwidth_usage",
}

// voidColumns are columns a backup does not keep, with the values it
// holds instead: a join token is spent or void after a restore, like a
// one-time link. Backups made before they were left out hold them, so a
// restore voids them too.
var voidColumns = map[string]map[string]any{
	"locations": {"join_hash": "", "join_expires": int64(0)},
}

// voidRow sets the void columns of a row of table.
func voidRow(table string, row map[string]any) {
	for col, v := range voidColumns[table] {
		if _, ok := row[col]; ok {
			row[col] = v
		}
	}
}

// wipeTables are emptied by a restore: every table of the schema.
var wipeTables = []string{
	"alert_messages", "alerts", "alert_channels",
	"client_connections", "client_usage", "client_activity", "watched_days", "bandwidth_usage", "client_unlocks", "group_policies", "group_resources", "resources",
	"client_locations", "group_locations", "locations",
	"sessions", "one_time_links", "account_tokens",
	"audit_log", "notifications_sent", "clients", "passkeys", "recovery_codes",
	"sso_identities", "group_members", "app_groups", "app_users", "app_settings",
}

var (
	createRe = regexp.MustCompile(`(?s)^\s*CREATE TABLE (\w+) \((.*)\)\s*$`)
	columnRe = regexp.MustCompile(`^\s*(\w+) (VARCHAR\(\d+\)|TEXT|BIGINT|BOOLEAN) NOT NULL`)
	alterRe  = regexp.MustCompile(`^\s*ALTER TABLE (\w+) ADD COLUMN (\w+) (VARCHAR\(\d+\)|TEXT|BIGINT|BOOLEAN) NOT NULL`)
)

// column is a column of the current schema.
type column struct {
	Name string
	Kind string
}

// schemaColumns returns every table's columns, in order, as the migrations
// define them. The schema uses only VARCHAR, TEXT, BIGINT and BOOLEAN, so a
// backup is independent of the database it was made from.
func schemaColumns() map[string][]column { return columnsOf(migrations) }

func columnsOf(migrations [][]string) map[string][]column {
	kind := func(t string) string {
		switch {
		case t == "BIGINT":
			return kindInt
		case t == "BOOLEAN":
			return kindBool
		default:
			return kindString
		}
	}
	tables := map[string][]column{}
	for _, stmts := range migrations {
		for _, stmt := range stmts {
			if m := createRe.FindStringSubmatch(stmt); m != nil {
				var cols []column
				for _, line := range strings.Split(m[2], "\n") {
					if c := columnRe.FindStringSubmatch(line); c != nil {
						cols = append(cols, column{c[1], kind(c[2])})
					}
				}
				tables[m[1]] = cols
			} else if m := alterRe.FindStringSubmatch(stmt); m != nil {
				tables[m[1]] = append(tables[m[1]], column{m[2], kind(m[3])})
			}
		}
	}
	return tables
}

// Dump is the content of the database as a backup holds it.
type Dump struct {
	SchemaVersion int64                       `json:"schema_version"`
	Tables        map[string][]map[string]any `json:"tables"`
	// AuditLeftOut is how many of the oldest audit log entries Export left
	// out to stay within its limits.
	AuditLeftOut int `json:"-"`
}

// SchemaVersion returns the schema version this binary creates.
func SchemaVersion() int64 { return int64(len(migrations)) }

// minBackupSchema is the schema version of the first release with backups.
const minBackupSchema = 3

// dumpUpgrades bring a dump from the previous schema version up to the
// version of its key, the way the migration of that version changes the
// database: add new columns to every row and change data like its UPDATE
// statements do. Every migration after minBackupSchema needs an entry, even
// one that does nothing; TestDumpUpgrades checks that.
var dumpUpgrades = map[int64]func(*Dump) error{
	// 4: locations. Like the migration, every group and the clients without
	// a group may use the main location.
	4: func(d *Dump) error {
		rows := []map[string]any{{"group_id": "", "location_id": MainLocation}}
		for _, g := range d.Tables["app_groups"] {
			id, ok := g["id"].(string)
			if !ok {
				return errors.New("app_groups: a row has no id")
			}
			rows = append(rows, map[string]any{"group_id": id, "location_id": MainLocation})
		}
		d.Tables["group_locations"] = rows
		d.Tables["locations"] = []map[string]any{}
		d.Tables["client_locations"] = []map[string]any{}
		return nil
	},
	// 5: passkeys. A backup from before has none.
	5: func(d *Dump) error {
		d.Tables["passkeys"] = []map[string]any{}
		return nil
	},
	// 6: the host name of a passkey, named by SetPasskeySite.
	6: func(d *Dump) error {
		for _, p := range d.Tables["passkeys"] {
			p["rp_id"] = ""
		}
		return nil
	},
	// 7: resources. A backup from before has none, and restricts no group.
	7: func(d *Dump) error {
		for _, t := range []string{"resources", "group_resources", "group_policies"} {
			d.Tables[t] = []map[string]any{}
		}
		return nil
	},
	// 8: sign-in hours. A backup from before has none.
	8: func(d *Dump) error {
		for _, p := range d.Tables["group_policies"] {
			p["sign_in_hours"] = int64(0)
		}
		for _, c := range d.Tables["clients"] {
			c["sign_in_exempt"] = false
		}
		return nil
	},
	// 9: the history, which no backup holds.
	9: func(*Dump) error { return nil },
	// 10: channels for alerts. A backup from before has none.
	10: func(d *Dump) error {
		d.Tables["alert_channels"] = []map[string]any{}
		return nil
	},
	// 11: keys made on the device. In a backup from before none is awaited.
	11: func(d *Dump) error {
		for _, c := range d.Tables["clients"] {
			c["key_pending"] = false
		}
		return nil
	},
	// 12: since when a client is its owner's. For one from before it is not
	// known.
	12: func(d *Dump) error {
		for _, c := range d.Tables["clients"] {
			c["handed_at"] = int64(0)
		}
		return nil
	},
	// 13: clients that go on without their owner or unused. In a backup
	// from before there are none.
	13: func(d *Dump) error {
		for _, c := range d.Tables["clients"] {
			c["keep_without_owner"], c["keep_unused"], c["idle_from"], c["idle_noted"] = false, false, int64(0), int64(0)
		}
		return nil
	},
	// 14: limits of data and speed. In a backup from before there are none.
	14: func(d *Dump) error {
		for _, t := range []string{"clients", "app_users"} {
			for _, r := range d.Tables[t] {
				r["bandwidth"] = ""
			}
		}
		for _, r := range d.Tables["group_policies"] {
			r["client_bandwidth"], r["member_bandwidth"] = "", ""
		}
		return nil
	},
	// 15: since when a client is its owner's, whatever key it has, and what
	// was counted for the limits of data.
	15: func(d *Dump) error {
		d.Tables["bandwidth_usage"] = []map[string]any{}
		for _, c := range d.Tables["clients"] {
			c["owned_from"] = c["handed_at"]
		}
		return nil
	},
}

// ExportLimits bound the audit log entries Export holds: once it has read
// the other tables, it reads the newest entries while the rows, values and
// bytes (of the values, roughly as JSON) of the whole dump stay within
// them. 0 is no limit.
type ExportLimits struct {
	Rows, Values int
	Bytes        int64
}

func (l ExportLimits) over(rows, values int, size int64) bool {
	return (l.Rows > 0 && rows > l.Rows) || (l.Values > 0 && values > l.Values) || (l.Bytes > 0 && size > l.Bytes)
}

// rowSize is about the size of a row as JSON.
func rowSize(row map[string]any) int64 {
	n := int64(2)
	for k, v := range row {
		n += int64(len(k)) + 4
		switch v := v.(type) {
		case string:
			n += int64(len(v)) + 2
		case bool:
			n += 5
		default:
			n += 20
		}
	}
	return n
}

// Export reads every backed-up table in one read-only transaction, so the
// dump is consistent even while the server keeps running. Of the audit log
// it reads what lim leaves room for, newest first, and counts the entries
// it leaves out in AuditLeftOut.
func (s *Store) Export(ctx context.Context, lim ExportLimits) (*Dump, error) {
	schema := schemaColumns()
	opts := &sql.TxOptions{ReadOnly: true}
	if s.d != dialectSQLite {
		// A snapshot across all tables; SQLite transactions already are.
		opts.Isolation = sql.LevelRepeatableRead
	}
	tx, err := s.db.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // read-only

	d := &Dump{SchemaVersion: SchemaVersion(), Tables: map[string][]map[string]any{}}
	// The audit log last, with the room the other tables leave.
	tables := slices.DeleteFunc(slices.Clone(backupTables), func(t string) bool { return t == "audit_log" })
	tables = append(tables, "audit_log")
	nRows, nValues, size := 0, 0, int64(0)
	for _, table := range tables {
		cols := schema[table]
		names := make([]string, len(cols))
		for i, c := range cols {
			names[i] = c.Name
		}
		audit := table == "audit_log"
		// Table and column names come from the migrations, never from input.
		q := "SELECT " + strings.Join(names, ", ") + " FROM " + table
		var args []any
		if audit {
			q += " ORDER BY at DESC"
			if lim.Rows > 0 {
				q += " LIMIT ?"
				args = append(args, max(lim.Rows-nRows, 0))
			}
		}
		rows, err := s.query(ctx, tx, q, args...) //nolint:gosec
		if err != nil {
			return nil, fmt.Errorf("store: export %s: %w", table, err)
		}
		out := []map[string]any{}
		for rows.Next() {
			dst := make([]any, len(cols))
			for i, c := range cols {
				switch c.Kind {
				case kindInt:
					dst[i] = new(int64)
				case kindBool:
					dst[i] = new(bool)
				default:
					dst[i] = new(string)
				}
			}
			if err := rows.Scan(dst...); err != nil {
				rows.Close()
				return nil, fmt.Errorf("store: export %s: %w", table, err)
			}
			row := make(map[string]any, len(cols))
			for i, c := range cols {
				switch v := dst[i].(type) {
				case *int64:
					row[c.Name] = *v
				case *bool:
					row[c.Name] = *v
				case *string:
					row[c.Name] = *v
				}
			}
			if table == "app_settings" && isPassingRow(row) {
				continue
			}
			voidRow(table, row)
			n := rowSize(row)
			if audit && lim.over(nRows+1, nValues+len(row), size+n) {
				break // the older entries are left out
			}
			nRows, nValues, size = nRows+1, nValues+len(row), size+n
			out = append(out, row)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, fmt.Errorf("store: export %s: %w", table, err)
		}
		rows.Close()
		if audit {
			slices.Reverse(out) // oldest first, as in the log
			var total int
			if err := s.queryRow(ctx, tx, `SELECT COUNT(*) FROM audit_log`).Scan(&total); err != nil {
				return nil, fmt.Errorf("store: export %s: %w", table, err)
			}
			d.AuditLeftOut = max(total-len(out), 0)
		}
		d.Tables[table] = out
	}
	return d, nil
}

// HasData reports whether the database holds anything a backup keeps,
// beyond what a new database starts with.
func (s *Store) HasData(ctx context.Context) (bool, error) {
	for _, q := range []string{
		`SELECT 1 FROM app_settings WHERE name NOT LIKE '` + instancePrefix + `%'`,
		`SELECT 1 FROM app_users`, `SELECT 1 FROM app_groups`, `SELECT 1 FROM clients`,
		`SELECT 1 FROM locations`, `SELECT 1 FROM resources`, `SELECT 1 FROM audit_log`,
	} {
		var one int
		err := s.queryRow(ctx, s.db, q+` LIMIT 1`).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		return err == nil, err
	}
	return false, nil
}

// ErrBackupSchema is returned when a backup comes from a newer version.
var ErrBackupSchema = errors.New("store: the backup was made by a newer version; upgrade before restoring it")

// Import replaces the whole database with the dump, in one transaction: on
// any error nothing changes. Sessions, one-time links and account tokens are
// removed. Every table and column is checked against the current schema, and
// every value against its column's type. When running is not nil, it is
// called in the transaction, before anything changes, with the services
// that recorded that they use the database; an error from it stops the
// import. No service records meanwhile (see MarkRunning). With ErrUnsure it is
// not known whether the database was replaced.
func (s *Store) Import(ctx context.Context, d *Dump, running func([]*Instance) error) error {
	inserts, err := d.inserts()
	if err != nil {
		return err
	}
	done := false
	err = s.lockedTx(ctx, func(tx *sql.Tx) error {
		done = false
		if running != nil {
			all, err := s.instances(ctx, tx)
			if err != nil {
				return err
			}
			if err := running(all); err != nil {
				return err
			}
		}
		handed, err := s.handovers(ctx, tx, d.Tables["clients"])
		if err != nil {
			return err
		}
		for _, table := range wipeTables {
			if _, err := s.exec(ctx, tx, "DELETE FROM "+table); err != nil { //nolint:gosec // fixed names
				return fmt.Errorf("store: clear %s: %w", table, err)
			}
		}
		for _, in := range inserts {
			q := "INSERT INTO " + in.table + " (" + strings.Join(in.names, ", ") + ") VALUES (" + placeholders(len(in.names)) + ")" //nolint:gosec // validated names
			if _, err := s.exec(ctx, tx, q, in.args...); err != nil {
				return fmt.Errorf("store: restore %s: %w", in.table, err)
			}
		}
		for key, at := range handed {
			for column, at := range map[string]int64{"handed_at": at.key, "owned_from": at.client} {
				if _, err := s.exec(ctx, tx, `UPDATE clients SET `+column+` = ? WHERE public_key = ? AND `+column+` < ?`, at, key, at); err != nil { //nolint:gosec // fixed names
					return fmt.Errorf("store: restore clients: %w", err)
				}
			}
		}
		done = true
		return nil
	})
	if done && s.d != dialectSQLite && !answered(err) {
		return fmt.Errorf("%w (%w)", ErrUnsure, err)
	}
	return err
}

// ErrUnsure is returned by Import when the connection is lost before the
// database says that it has the changes, or has not.
var ErrUnsure = errors.New("store: the connection to the database was lost at the end, so it is not known whether the data was replaced")

// answered reports whether err, that of a commit, is what the database said:
// it was done, or was not.
func answered(err error) bool {
	var my *mysql.MySQLError
	var pg *pgconn.PgError
	return err == nil || errors.As(err, &my) || errors.As(err, &pg) && pg.Severity == "ERROR"
}

// Check reports whether Import can store the dump, and brings it up to this
// version.
func (d *Dump) Check() error {
	_, err := d.inserts()
	return err
}

// insert is a row to restore.
type insert struct {
	table string
	names []string
	args  []any
}

// inserts brings the dump up to the current schema and checks every table,
// column and value against it.
func (d *Dump) inserts() ([]insert, error) {
	if d == nil || d.Tables == nil {
		return nil, errors.New("store: the backup holds no data")
	}
	if d.SchemaVersion > SchemaVersion() {
		return nil, ErrBackupSchema
	}
	if d.SchemaVersion < minBackupSchema {
		return nil, fmt.Errorf("store: unsupported backup schema version %d", d.SchemaVersion)
	}
	for table, rows := range d.Tables {
		for i, row := range rows {
			if row == nil {
				return nil, fmt.Errorf("store: %s row %d is empty", table, i+1)
			}
		}
	}
	for v := d.SchemaVersion + 1; v <= SchemaVersion(); v++ {
		up, ok := dumpUpgrades[v]
		if !ok {
			return nil, fmt.Errorf("store: no upgrade for backups to schema version %d", v)
		}
		if err := up(d); err != nil {
			return nil, fmt.Errorf("store: upgrade backup to schema version %d: %w", v, err)
		}
		d.SchemaVersion = v
	}
	schema := schemaColumns()
	for table := range d.Tables {
		if !slices.Contains(backupTables, table) {
			return nil, fmt.Errorf("store: the backup has an unexpected table %q", table)
		}
	}
	var out []insert
	for _, table := range backupTables {
		// Every version has written all tables it knew, also those without rows.
		if d.Tables[table] == nil {
			return nil, fmt.Errorf("store: the backup has no table %q", table)
		}
		kinds := map[string]string{}
		for _, c := range schema[table] {
			kinds[c.Name] = c.Kind
		}
		for i, row := range d.Tables[table] {
			if table == "app_settings" && isPassingRow(row) {
				continue
			}
			voidRow(table, row)
			names := make([]string, 0, len(row))
			for name := range row {
				if _, ok := kinds[name]; !ok {
					return nil, fmt.Errorf("store: %s row %d: unknown column %q", table, i+1, name)
				}
				names = append(names, name)
			}
			slices.Sort(names) // a stable statement per column set
			args := make([]any, len(names))
			for j, name := range names {
				v, err := convert(row[name], kinds[name])
				if err != nil {
					return nil, fmt.Errorf("store: %s row %d, column %s: %w", table, i+1, name, err)
				}
				args[j] = v
			}
			// A backup from an older schema lacks newer columns; those all
			// have defaults. Any other missing column is an error.
			for _, c := range schema[table] {
				if _, ok := row[c.Name]; !ok && d.SchemaVersion == SchemaVersion() {
					return nil, fmt.Errorf("store: %s row %d: missing column %q", table, i+1, c.Name)
				}
			}
			out = append(out, insert{table, names, args})
		}
	}
	return out, nil
}

// handover is the HandedAt and OwnedFrom of a client.
type handover struct{ key, client int64 }

// handovers returns, by public key, those of the clients that are there and
// that a restore of clients gives to someone else, or that were given to
// someone since the backup: the interface can go on counting for their keys.
func (s *Store) handovers(ctx context.Context, tx *sql.Tx, clients []map[string]any) (map[string]handover, error) {
	owners := map[any]any{}
	for _, c := range clients {
		owners[c["public_key"]] = c["owner_id"]
	}
	rows, err := s.query(ctx, tx, `SELECT public_key, owner_id, handed_at, owned_from FROM clients`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]handover{}
	for rows.Next() {
		var (
			key, owner string
			at         handover
		)
		if err := rows.Scan(&key, &owner, &at.key, &at.client); err != nil {
			return nil, err
		}
		restored, ok := owners[key]
		if !ok {
			continue
		}
		if restored != owner {
			at = handover{now(), now()}
		}
		out[key] = at
	}
	return out, rows.Err()
}

// convert checks a decoded JSON value against a column kind. Numbers must
// be decoded with json.Decoder.UseNumber.
func convert(v any, kind string) (any, error) {
	switch kind {
	case kindInt:
		switch n := v.(type) {
		case json.Number:
			i, err := n.Int64()
			if err != nil {
				return nil, errors.New("not an integer")
			}
			return i, nil
		case int64:
			return n, nil
		}
		return nil, errors.New("not an integer")
	case kindBool:
		if b, ok := v.(bool); ok {
			return b, nil
		}
		return nil, errors.New("not a boolean")
	default:
		// Text is restored as valid UTF-8 without NUL characters, as it is
		// stored since 0.7.7: SQLite kept such text before, and PostgreSQL
		// and MySQL refuse it.
		if s, ok := v.(string); ok {
			return validText(s), nil
		}
		return nil, errors.New("not a string")
	}
}

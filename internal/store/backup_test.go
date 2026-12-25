package store_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	. "github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// The backup lists must cover the schema exactly, and the columns parsed
// from the migrations must be the ones the database has.
func TestBackupSchemaMatchesDatabase(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	backup, wipe, columns := BackupSchema()

	var all []string
	for _, tbl := range storetest.Tables {
		if tbl != "schema_migrations" {
			all = append(all, tbl)
		}
	}
	sorted := func(v []string) []string {
		v = slices.Clone(v)
		for i := range v {
			v[i] = strings.ToLower(v[i])
		}
		slices.Sort(v)
		return v
	}
	if !slices.Equal(sorted(wipe), sorted(all)) {
		t.Fatalf("a restore must clear every table: %v", wipe)
	}
	var left []string
	for _, tbl := range all {
		if !slices.Contains(backup, tbl) {
			left = append(left, tbl)
		}
	}
	if !slices.Equal(sorted(left), []string{"account_tokens", "alert_messages", "alerts", "client_activity", "client_connections", "client_unlocks", "client_usage", "one_time_links", "sessions", "watched_days"}) {
		t.Fatalf("tables left out of a backup: %v", left)
	}
	for _, tbl := range all {
		got, err := s.DBColumns(ctx, tbl)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(sorted(got), sorted(columns[tbl])) {
			t.Errorf("%s: database has %v, migrations parse to %v", tbl, sorted(got), sorted(columns[tbl]))
		}
	}
}

// Every migration after the first release with backups needs a way to bring
// older backups up to date.
func TestDumpUpgrades(t *testing.T) {
	have := DumpUpgradeVersions()
	for v := int64(MinBackupSchema) + 1; v <= SchemaVersion(); v++ {
		if !have[v] {
			t.Errorf("migration %d has no dump upgrade", v)
		}
		delete(have, v)
	}
	if len(have) != 0 {
		t.Errorf("dump upgrades for unknown versions: %v", have)
	}
}

func seedBackup(t *testing.T, s *Store, tag string) {
	t.Helper()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	u := &User{
		Username: "alice" + tag, Email: "alice" + tag + "@example.com", DisplayName: "Älice \"A\" ✓\nline",
		PasswordHash: "$argon2id$v=19$hash", Role: "admin", MustChangePassword: true, TOTPSecret: "sealed-totp",
		TOTPEnabled: true, TOTPLastStep: 58_000_000, Language: "de", ClientQuota: -1, EmailVerified: true,
	}
	must(s.CreateUser(ctx, u))
	g := &Group{Name: "staff" + tag, Description: "", ClientQuota: 3}
	must(s.CreateGroup(ctx, g))
	must(s.SetUserGroups(ctx, u.ID, []string{g.ID}))
	must(s.LinkSSOIdentity(ctx, &SSOIdentity{Provider: "oidc", Subject: "sub-" + tag, UserID: u.ID, Email: u.Email, CreatedAt: 1}))
	must(s.ReplaceRecoveryCodes(ctx, u.ID, u.TOTPSecret, []string{"hash-a" + tag, "hash-b" + tag}, ""))
	c := &Client{
		Name: "laptop" + tag, Enabled: true, PublicKey: "pub" + tag, PrivateKey: "sealed-private", PresharedKey: "sealed-psk",
		Addresses: []string{"10.8.0.2/32", "fd00::2/128"}, AllowedIPs: []string{"0.0.0.0/0"}, DNS: []string{"1.1.1.1"},
		GroupID: g.ID, OwnerID: u.ID, MTU: 1420, Keepalive: 25,
	}
	must(s.CreateClient(ctx, c))
	l := &Location{Name: "fra" + tag, Enabled: true, Settings: `{"endpoint":"fra.example.com"}`}
	must(s.CreateLocation(ctx, l))
	must(s.SetLocationJoin(ctx, l.ID, "join"+tag, 1<<40))
	_, err := s.JoinLocation(ctx, "join"+tag, 1, "pin"+tag, "wgpub"+tag, "wireguard", "0.7.0")
	must(err)
	must(s.SetLocationGroups(ctx, l.ID, []string{g.ID}))
	must(s.SetClientLocations(ctx, c.ID, []string{l.ID}))
	must(s.CreateResource(ctx, &Resource{Name: "NAS" + tag, Description: "Dateien ✓", Rules: []string{"192.168.1.10/32 tcp 443", "fd00::/8"}}, []string{g.ID, ""}))
	_, _, err = s.UpdateGroupAccess(ctx, g.ID, GroupAccess{}, GroupAccess{Restricted: true})
	must(err)
	_, err = s.MarkNotified(ctx, "expiry", c.ID)
	must(err)
	must(s.AddAudit(ctx, &AuditEntry{ActorID: u.ID, Actor: u.Username, Action: "client.create", Target: c.Name, Details: "x", IP: "192.0.2.1"}))
	storetest.Exec(t, s, fmt.Sprintf("INSERT INTO bandwidth_usage VALUES ('%s', 1, 2, 3, 4, 5, 4611686018427387904, 80, 5)", ClientSubject(c.ID)))
	must(s.SetSetting(ctx, "server"+tag, `{"endpoint":"vpn.example.com"}`))
	now := time.Now().Unix()
	// Through the second step, as u has 2FA on.
	must(s.CreateSession(ctx, &Session{IDHash: "pending" + tag, UserID: u.ID, MFAPending: true, CreatedAt: now, LastSeen: now, ExpiresAt: now + 300}, SessionFor{}))
	must(s.CreateSession(ctx, &Session{IDHash: "session" + tag, UserID: u.ID, CreatedAt: now, LastSeen: now, ExpiresAt: now + 3600}, SessionFor{Replaces: "pending" + tag}))
	_, err = s.AddPasskey(ctx, &Passkey{ID: "pk" + tag, UserID: u.ID, CredentialID: []byte("cred\x00\xff" + tag), PublicKey: []byte{0xa5, 1, 2},
		Name: "Laptop ✓", SignCount: 7, Transports: []string{"usb", "nfc"}, AttestationFormat: "none", BackupEligible: true, RPID: "vpn.example.com"}, nil, "session"+tag)
	must(err)
	must(s.CreateOneTimeLink(ctx, &OneTimeLink{TokenHash: "otl" + tag, CreatedBy: u.ID, CreatedAt: now, ExpiresAt: now + 3600}, c, nil))
	must(s.CreateAccountToken(ctx, &AccountToken{TokenHash: "tok" + tag, UserID: u.ID, Purpose: TokenReset, CreatedAt: now, ExpiresAt: now + 3600}, LinkFor{Email: u.Email}))
}

// canonical renders a dump with rows in a fixed order, so two dumps of the
// same data compare equal whatever order the database returns rows in.
func canonical(t *testing.T, d *Dump) string {
	t.Helper()
	var b strings.Builder
	tables := make([]string, 0, len(d.Tables))
	for tbl := range d.Tables {
		tables = append(tables, tbl)
	}
	slices.Sort(tables)
	for _, tbl := range tables {
		rows := make([]string, 0, len(d.Tables[tbl]))
		for _, r := range d.Tables[tbl] {
			j, err := json.Marshal(r)
			if err != nil {
				t.Fatal(err)
			}
			rows = append(rows, string(j))
		}
		slices.Sort(rows)
		b.WriteString(tbl + "\n" + strings.Join(rows, "\n") + "\n")
	}
	return b.String()
}

// reload sends a dump through JSON the way a backup file does.
func reload(t *testing.T, raw []byte) *Dump {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var d Dump
	if err := dec.Decode(&d); err != nil {
		t.Fatal(err)
	}
	return &d
}

func exportJSON(t *testing.T, s *Store) ([]byte, *Dump) {
	t.Helper()
	d, err := s.Export(context.Background(), ExportLimits{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return raw, d
}

func TestExportImportRoundTrip(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	seedBackup(t, s, "1")
	raw, before := exportJSON(t, s)
	if before.SchemaVersion != SchemaVersion() {
		t.Fatalf("schema version %d", before.SchemaVersion)
	}
	for _, tbl := range []string{"app_users", "app_groups", "group_members", "sso_identities", "clients", "notifications_sent", "audit_log", "app_settings",
		"locations", "group_locations", "client_locations", "bandwidth_usage"} {
		if len(before.Tables[tbl]) == 0 {
			t.Errorf("%s was not exported", tbl)
		}
	}
	for _, tbl := range []string{"sessions", "one_time_links", "account_tokens"} {
		if _, ok := before.Tables[tbl]; ok {
			t.Errorf("%s must not be exported", tbl)
		}
	}
	if len(before.Tables["recovery_codes"]) != 2 {
		t.Errorf("recovery codes: %v", before.Tables["recovery_codes"])
	}
	if len(before.Tables["passkeys"]) != 1 {
		t.Errorf("passkeys: %v", before.Tables["passkeys"])
	}

	// Change everything, then restore.
	seedBackup(t, s, "2")
	users, err := s.ListUsers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range users {
		if u.Username == "alice1" {
			if _, err := s.DeleteUser(ctx, u.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := s.Import(ctx, reload(t, raw), nil); err != nil {
		t.Fatal(err)
	}
	// alice1's client had no owner any more, and is hers again.
	handed := 0
	clients, err := s.ListClients(ctx, ClientScope{All: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range clients {
		if c.HandedAt > 0 && c.OwnedFrom > 0 {
			handed++
		}
	}
	if handed != 1 {
		t.Errorf("%d clients changed hands", handed)
	}
	storetest.Exec(t, s, "UPDATE clients SET handed_at = 0, owned_from = 0")
	_, after := exportJSON(t, s)
	if got, want := canonical(t, after), canonical(t, reload(t, raw)); got != want {
		t.Fatalf("restored data differs:\n%s\nwant:\n%s", got, want)
	}
	for _, tbl := range []string{"sessions", "one_time_links", "account_tokens"} {
		if n, err := s.CountRows(ctx, tbl); err != nil || n != 0 {
			t.Errorf("%s after restore: %d rows, %v", tbl, n, err)
		}
	}
	u, err := s.GetUserByUsername(ctx, "alice1")
	if err != nil {
		t.Fatal(err)
	}
	if u.DisplayName != "Älice \"A\" ✓\nline" || !u.TOTPEnabled || u.TOTPLastStep != 58_000_000 || u.ClientQuota != -1 || !u.EmailVerified {
		t.Fatalf("restored user: %+v", u)
	}
	if _, err := s.GetUserByUsername(ctx, "alice2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("data added after the backup survived the restore: %v", err)
	}
	k, err := s.GetPasskeyByCredential(ctx, []byte("cred\x00\xff1"))
	if err != nil || k.UserID != u.ID || k.SignCount != 7 || k.Name != "Laptop ✓" || k.RPID != "vpn.example.com" || !bytes.Equal(k.PublicKey, []byte{0xa5, 1, 2}) ||
		strings.Join(k.Transports, ",") != "usb,nfc" || u.Passkeys != 1 {
		t.Fatalf("restored passkey: %+v %v", k, err)
	}
}

// A backup from schema 3 (0.6.x) gets the locations of the migration: its
// groups and the clients without a group use the main location.
func TestImportSchema3(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	seedBackup(t, s, "1")
	raw, _ := exportJSON(t, s)
	d := reload(t, raw)
	d.SchemaVersion = 3
	for _, tbl := range []string{"locations", "group_locations", "client_locations"} {
		delete(d.Tables, tbl)
	}
	if err := s.Import(ctx, d, nil); err != nil {
		t.Fatal(err)
	}
	g, err := s.GetGroupByName(ctx, "staff1")
	if err != nil {
		t.Fatal(err)
	}
	m, err := s.LocationGroups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(m[g.ID], []string{MainLocation}) || !slices.Equal(m[""], []string{MainLocation}) || len(m) != 2 {
		t.Fatalf("locations after a schema 3 restore: %v", m)
	}
	if l, _ := s.ListLocations(ctx); len(l) != 0 {
		t.Fatalf("locations: %v", l)
	}
	if cl, _ := s.ClientLocations(ctx); len(cl) != 0 {
		t.Fatalf("client locations: %v", cl)
	}

	d = reload(t, raw)
	d.SchemaVersion = 3
	d.Tables["app_groups"][0]["id"] = json.Number("1")
	if err := s.Import(ctx, d, nil); err == nil {
		t.Fatal("a group without a string id was accepted")
	}
}

// A backup from schema 5 (0.8.0) does not say which host name its passkeys
// are for: they are taken to be for the first one used after the restore.
func TestImportSchema5(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	seedBackup(t, s, "1")
	raw, _ := exportJSON(t, s)
	d := reload(t, raw)
	d.SchemaVersion = 5
	for _, p := range d.Tables["passkeys"] {
		delete(p, "rp_id")
	}
	if err := s.Import(ctx, d, nil); err != nil {
		t.Fatal(err)
	}
	for _, site := range []string{"vpn.example.com", "other.example.com"} {
		if err := s.SetPasskeySite(ctx, site); err != nil {
			t.Fatal(err)
		}
		k, err := s.GetPasskeyByCredential(ctx, []byte("cred\x00\xff1"))
		if err != nil || k.RPID != "vpn.example.com" {
			t.Fatalf("at %s: %+v %v", site, k, err)
		}
	}
}

// A backup from schema 6 (0.8.1) has no resources, and restoring it leaves
// none of the server's own behind.
func TestImportSchema6(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	seedBackup(t, s, "1")
	raw, _ := exportJSON(t, s)
	d := reload(t, raw)
	d.SchemaVersion = 6
	for _, tbl := range []string{"resources", "group_resources", "group_policies"} {
		if len(d.Tables[tbl]) == 0 {
			t.Fatalf("the backup has no %s", tbl)
		}
		delete(d.Tables, tbl)
	}
	if err := s.Import(ctx, d, nil); err != nil {
		t.Fatal(err)
	}
	a, err := s.ReadAccess(ctx)
	if err != nil || len(a.ByID)+len(a.Restricted)+len(a.Resources) != 0 {
		t.Fatalf("%+v, %v", a, err)
	}
	if _, err := s.GetGroupByName(ctx, "staff1"); err != nil {
		t.Fatal(err)
	}
}

// Values at the edges of their types survive a backup.
func TestImportLimits(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	seedBackup(t, s, "1")
	raw, _ := exportJSON(t, s)
	d := reload(t, raw)
	d.Tables["audit_log"][0]["at"] = json.Number("9223372036854775807")
	d.Tables["app_users"][0]["locked_until"] = json.Number("-9223372036854775808")
	// 60,000 bytes: MySQL's TEXT holds 65,535.
	d.Tables["app_settings"][0]["val"] = strings.Repeat("ü", 30_000)
	if err := s.Import(ctx, d, nil); err != nil {
		t.Fatal(err)
	}
	entries, _, err := s.ListAudit(ctx, AuditFilter{}, 10, 0)
	if err != nil || len(entries) != 1 || entries[0].At != 9223372036854775807 {
		t.Fatalf("audit: %v %v", entries, err)
	}
}

func TestImportRejects(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	seedBackup(t, s, "1")
	raw, _ := exportJSON(t, s)
	want := canonical(t, reload(t, raw))
	user := func(d *Dump) map[string]any { return d.Tables["app_users"][0] }

	cases := []struct {
		name   string
		mutate func(d *Dump) *Dump
		is     error
	}{
		{"nil", func(*Dump) *Dump { return nil }, nil},
		{"no tables", func(d *Dump) *Dump { d.Tables = nil; return d }, nil},
		{"newer schema", func(d *Dump) *Dump { d.SchemaVersion = SchemaVersion() + 1; return d }, ErrBackupSchema},
		{"no schema", func(d *Dump) *Dump { d.SchemaVersion = 0; return d }, nil},
		{"schema before backups", func(d *Dump) *Dump { d.SchemaVersion = MinBackupSchema - 1; return d }, nil},
		{"sessions table", func(d *Dump) *Dump {
			d.Tables["sessions"] = []map[string]any{{"id_hash": "x"}}
			return d
		}, nil},
		{"schema_migrations table", func(d *Dump) *Dump { d.Tables["schema_migrations"] = nil; return d }, nil},
		{"injected table name", func(d *Dump) *Dump { d.Tables["app_users; DROP TABLE clients"] = nil; return d }, nil},
		{"unknown column", func(d *Dump) *Dump { user(d)["is_admin"] = true; return d }, nil},
		{"injected column name", func(d *Dump) *Dump { user(d)["role) VALUES ('admin'); --"] = "x"; return d }, nil},
		{"missing column", func(d *Dump) *Dump { delete(user(d), "email_verified"); return d }, nil},
		{"string for bool", func(d *Dump) *Dump { user(d)["disabled"] = "false"; return d }, nil},
		{"number for bool", func(d *Dump) *Dump { user(d)["disabled"] = json.Number("0"); return d }, nil},
		{"string for int", func(d *Dump) *Dump { user(d)["client_quota"] = "1"; return d }, nil},
		{"fraction for int", func(d *Dump) *Dump { user(d)["client_quota"] = json.Number("1.5"); return d }, nil},
		{"overflowing int", func(d *Dump) *Dump { user(d)["client_quota"] = json.Number("9223372036854775808"); return d }, nil},
		{"float for int", func(d *Dump) *Dump { user(d)["client_quota"] = float64(1); return d }, nil},
		{"number for string", func(d *Dump) *Dump { user(d)["username"] = json.Number("1"); return d }, nil},
		{"null", func(d *Dump) *Dump { user(d)["username"] = nil; return d }, nil},
		{"null row", func(d *Dump) *Dump {
			d.Tables["clients"] = append(d.Tables["clients"], nil)
			return d
		}, nil},
		{"null row of an earlier version", func(d *Dump) *Dump {
			d.SchemaVersion = 12
			d.Tables["clients"] = append(d.Tables["clients"], nil)
			return d
		}, nil},
		{"no table of clients", func(d *Dump) *Dump { delete(d.Tables, "clients"); return d }, nil},
		{"null for a table", func(d *Dump) *Dump { d.Tables["resources"] = nil; return d }, nil},
		// The duplicate fails only at INSERT time, after every table was
		// cleared: the transaction must roll all of it back.
		{"duplicate key", func(d *Dump) *Dump {
			d.Tables["app_users"] = append(d.Tables["app_users"], user(d))
			return d
		}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := s.Import(ctx, tc.mutate(reload(t, raw)), nil)
			if err == nil {
				t.Fatal("accepted")
			}
			if tc.is != nil && !errors.Is(err, tc.is) {
				t.Fatalf("got %v, want %v", err, tc.is)
			}
			_, now := exportJSON(t, s)
			if got := canonical(t, now); got != want {
				t.Fatalf("a rejected backup changed the database:\n%s", got)
			}
			if n, err := s.CountRows(ctx, "sessions"); err != nil || n != 1 {
				t.Fatalf("a rejected backup removed sessions: %d %v", n, err)
			}
		})
	}
}

// OpenExisting neither creates nor upgrades a database.
func TestOpenExisting(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if _, err := OpenExisting(ctx, "sqlite", "", dir); !errors.Is(err, ErrNoDatabase) {
		t.Fatalf("empty dir: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("created %v", entries)
	}
	s, err := Open(ctx, "sqlite", "", dir)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = OpenExisting(ctx, "sqlite", "", dir)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()

	// A database of another schema version is refused.
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "wireguard-simpleui.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`DELETE FROM schema_migrations WHERE version = ?`, SchemaVersion()); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenExisting(ctx, "sqlite", "", dir); err == nil || !strings.Contains(err.Error(), "schema is version") {
		t.Fatalf("older schema: %v", err)
	}
}

// A backup holds no pending join tokens and no records of running
// services, and a restore takes none from older backups either.
func TestBackupLeavesOutTokensAndInstances(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	if has, err := s.HasData(ctx); err != nil || has {
		t.Fatalf("a new database has data: %v %v", has, err)
	}
	if err := s.MarkRunning(ctx, &Instance{ID: "a", Host: "vpn", PID: 1, At: 100}); err != nil {
		t.Fatal(err)
	}
	if has, err := s.HasData(ctx); err != nil || has {
		t.Fatalf("a running service counts as data: %v %v", has, err)
	}
	l := &Location{Name: "fra", Enabled: true, Settings: "{}"}
	if err := s.CreateLocation(ctx, l); err != nil {
		t.Fatal(err)
	}
	if has, err := s.HasData(ctx); err != nil || !has {
		t.Fatalf("a location is not data: %v %v", has, err)
	}
	if err := s.SetLocationJoin(ctx, l.ID, "pending-hash", 1<<40); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveRelease(ctx, Release{Version: "9.9.9", At: 1}); err != nil {
		t.Fatal(err)
	}
	if err := s.NoteChange(ctx); err != nil {
		t.Fatal(err)
	}
	raw, d := exportJSON(t, s)
	for _, row := range d.Tables["locations"] {
		if row["join_hash"] != "" || row["join_expires"] != int64(0) {
			t.Fatalf("exported a join token: %v", row)
		}
	}
	for _, row := range d.Tables["app_settings"] {
		if name, _ := row["name"].(string); strings.HasPrefix(name, "instance:") || name == "release" || name == "change" {
			t.Fatalf("exported a running service, the latest release or the last change: %v", row)
		}
	}

	// A backup made before join tokens were left out.
	old := reload(t, raw)
	old.Tables["locations"][0]["join_hash"] = "pending-hash"
	old.Tables["locations"][0]["join_expires"] = json.Number("1099511627776")
	old.Tables["app_settings"] = append(old.Tables["app_settings"], map[string]any{"name": "instance:b", "val": `{"host":"x","pid":2,"at":200}`}, map[string]any{"name": "release", "val": `{"version":"9.9.9","at":1}`})
	if err := s.Import(ctx, old, nil); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetLocation(ctx, l.ID)
	if err != nil || got.JoinHash != "" || got.JoinExpires != 0 {
		t.Fatalf("restored a join token: %+v %v", got, err)
	}
	if _, err := s.JoinLocation(ctx, "pending-hash", 1, "pin", "pub", "wireguard", "0.7.1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a restored join token works: %v", err)
	}
	if all, err := s.Instances(ctx); err != nil || len(all) != 0 {
		t.Fatalf("running services after a restore: %v %v", all, err)
	}
	if r, err := s.Release(ctx); err != nil || r != (Release{}) {
		t.Fatalf("restored the latest release: %v %v", r, err)
	}
}

func TestInstances(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	for _, in := range []*Instance{{ID: "a", Host: "one", PID: 1, At: 100}, {ID: "b", Host: "two", PID: 2, At: 300}} {
		if err := s.MarkRunning(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.MarkRunning(ctx, &Instance{ID: "a", Host: "one", PID: 1, At: 400}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetting(ctx, "instance:bad", "not json"); err != nil {
		t.Fatal(err)
	}
	all, err := s.Instances(ctx)
	if err != nil || len(all) != 2 {
		t.Fatalf("instances: %v %v", all, err)
	}
	if err := s.PurgeInstances(ctx, 350); err != nil {
		t.Fatal(err)
	}
	all, _ = s.Instances(ctx)
	if len(all) != 1 || all[0].ID != "a" || all[0].At != 400 || all[0].Host != "one" {
		t.Fatalf("after purge: %+v", all)
	}
	if err := s.MarkStopped(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if all, _ := s.Instances(ctx); len(all) != 0 {
		t.Fatalf("after stop: %+v", all)
	}
}

// Export reads only the newest audit log entries that fit its limits, and
// counts the others.
func TestExportLimitsAuditLog(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	seedBackup(t, s, "1")
	_, full := exportJSON(t, s)
	others, values := 0, 0
	var size int64
	for table, rows := range full.Tables {
		if table == "audit_log" {
			continue
		}
		others += len(rows)
		for _, r := range rows {
			values += len(r)
			size += RowSize(r)
		}
	}
	before := len(full.Tables["audit_log"])
	const n = 50
	for i := range n {
		if err := s.AddAudit(ctx, &AuditEntry{At: int64(2_000_000_000_000_000_000 + i), Action: fmt.Sprintf("test.%02d", i), Details: strings.Repeat("x", 100)}); err != nil {
			t.Fatal(err)
		}
	}
	row := RowSize(map[string]any{"id": secure.RandomID(), "at": int64(0), "actor_id": "", "actor": "system", "action": "test.00",
		"target": "", "details": strings.Repeat("x", 100), "ip": ""})
	for name, lim := range map[string]ExportLimits{
		"rows":   {Rows: others + 10},
		"values": {Values: values + 10*8},
		"bytes":  {Bytes: size + 10*row + row/2},
	} {
		d, err := s.Export(ctx, lim)
		if err != nil {
			t.Fatal(err)
		}
		audit := d.Tables["audit_log"]
		if len(audit) != 10 || d.AuditLeftOut != n+before-10 {
			t.Fatalf("%s: %d entries, %d left out", name, len(audit), d.AuditLeftOut)
		}
		for i, r := range audit {
			if want := fmt.Sprintf("test.%02d", n-10+i); r["action"] != want {
				t.Fatalf("%s: entry %d is %v, not %s", name, i, r["action"], want)
			}
		}
		if len(d.Tables["clients"]) != len(full.Tables["clients"]) {
			t.Fatalf("%s: clients left out", name)
		}
	}
	if d, err := s.Export(ctx, ExportLimits{}); err != nil || len(d.Tables["audit_log"]) != n+before || d.AuditLeftOut != 0 {
		t.Fatalf("no limits: %d entries, %d left out (%v)", len(d.Tables["audit_log"]), d.AuditLeftOut, err)
	}
}

// Text a backup holds is restored as valid UTF-8 without NUL characters,
// as entries are stored since 0.7.7: up to 0.7.6, SQLite kept the NUL of a
// failed sign-in's name, and PostgreSQL and MySQL refuse it.
func TestImportCleansText(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	seedBackup(t, s, "1")
	raw, _ := exportJSON(t, s)
	d := reload(t, raw)
	d.Tables["audit_log"][0]["target"] = "nobody\x00"
	d.Tables["audit_log"][0]["details"] = "bad\xffname\x00\x00"
	if err := s.Import(ctx, d, nil); err != nil {
		t.Fatalf("a backup with a NUL in an audit entry was not restored: %v", err)
	}
	entries, _, err := s.ListAudit(ctx, AuditFilter{}, 10, 0)
	if err != nil || len(entries) != 1 {
		t.Fatalf("audit: %v %v", entries, err)
	}
	if e := entries[0]; e.Target != "nobody\uFFFD" || e.Details != "bad\uFFFDname\uFFFD\uFFFD" {
		t.Errorf("restored as %q / %q", e.Target, e.Details)
	}
}

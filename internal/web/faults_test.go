package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/auth/webauthntest"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// emailLookupFails makes looking for an account by its address fail while f
// runs, and nothing else: json() fails for the one row that no other
// condition finds.
func (e *env) emailLookupFails(f func()) {
	e.t.Helper()
	db := e.svc.Store
	storetest.Exec(e.t, db, "ALTER TABLE app_users RENAME TO real_users")
	defer storetest.Exec(e.t, db, "ALTER TABLE real_users RENAME TO app_users")
	cols := storetest.Columns(e.t, db, "real_users")
	broken := make([]string, len(cols))
	for i, c := range cols {
		broken[i] = "'none' AS " + c
		if c == "email" {
			broken[i] = "json('{') AS email"
		}
	}
	storetest.Exec(e.t, db, "CREATE VIEW app_users AS SELECT "+strings.Join(cols, ", ")+" FROM real_users UNION ALL SELECT "+strings.Join(broken, ", "))
	defer storetest.Exec(e.t, db, "DROP VIEW app_users")
	f()
}

// refuseWrites makes the statement kind (such as "UPDATE OF totp_last_step") of
// the table fail while f runs, and nothing else.
func (e *env) refuseWrites(kind, table string, f func()) {
	e.t.Helper()
	storetest.Exec(e.t, e.svc.Store, "CREATE TRIGGER no_write BEFORE "+kind+" ON "+table+" BEGIN SELECT RAISE(ABORT, 'refused'); END")
	defer storetest.Exec(e.t, e.svc.Store, "DROP TRIGGER no_write")
	f()
}

// sqliteOnly skips a test whose way to break the database is SQLite's.
func (e *env) sqliteOnly() {
	e.t.Helper()
	if d := os.Getenv("WGSUI_TEST_DB_DRIVER"); d != "" && d != "sqlite" {
		e.t.Skip("breaks the database in a way of SQLite")
	}
}

// While the database fails, what someone gave is not called wrong, in use or
// too much, and no email that was not sent is blamed on the email settings.
func TestReasonsWhileTheDatabaseFails(t *testing.T) {
	e := passkeyEnv(t)
	e.sqliteOnly()
	e.enableMail()
	msg := func(key string) string { return htmlText(e.srv.i18n.T("en", key)) }
	a := e.login("admin")
	dave := e.user("dave", rbac.RoleUser)
	e.setEmail(dave, "dave@example.com")
	d := e.login("dave")
	key := webauthntest.New(pkOrigin)
	d.addPasskey(key, "Laptop")
	e.enableApp(dave.ID)

	// The step of an app code.
	b := e.passwordStep("dave")
	e.refuseWrites("UPDATE OF totp_last_step", "app_users", func() {
		if r := b.post("/login/2fa", url.Values{"code": {auth.TOTPCode(appSecret, time.Now())}}); r.StatusCode != http.StatusInternalServerError {
			t.Errorf("an app code at the sign-in: %d", r.StatusCode)
		}
		for _, path := range []string{"/reauth", "/profile/2fa/disable"} {
			if r := d.post(path, url.Values{"code": {auth.TOTPCode(appSecret, time.Now())}}); r.StatusCode != http.StatusInternalServerError {
				t.Errorf("an app code on %s: %d %s", path, r.StatusCode, r.Header.Get("Location"))
			}
		}
	})
	if n := e.auditCount("login.mfa_failed", "") + e.auditCount("reauth.failed", ""); n != 0 {
		t.Errorf("%d refusals are recorded", n)
	}

	// A passkey that confirms.
	reply, _ := d.begin("/reauth/passkey/begin")
	body, err := key.Get(reply.Options, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.refuseWrites("UPDATE", "passkeys", func() {
		if r := d.post("/reauth/passkey", url.Values{"credential": {string(body)}}); r.StatusCode != http.StatusInternalServerError {
			t.Errorf("a passkey that confirms: %d", r.StatusCode)
		}
	})

	// Whether an address is in use.
	inUse := msg("user.err_email_in_use")
	e.emailLookupFails(func() {
		if r := d.post("/profile", url.Values{"display_name": {"Dave"}, "email": {"new@example.com"}, "password": {testPassword}}); strings.Contains(r.Body, inUse) || r.StatusCode != http.StatusInternalServerError {
			t.Errorf("the profile: %d", r.StatusCode)
		}
		if r := a.post("/users", url.Values{"username": {"erin"}, "email": {"erin@example.com"}, "role": {"user"}, "password": {testPassword}}); strings.Contains(r.Body, inUse) || !strings.Contains(r.Body, msg("error.internal")) {
			t.Errorf("a new user: %d", r.StatusCode)
		}
		if r := a.post("/users/import", url.Values{"access": {"invite"}, "csv": {"username,email\nerin,erin@example.com\n"}}); strings.Contains(r.Body, inUse) || !strings.Contains(r.Body, msg("error.internal")) {
			t.Errorf("an import: %d", r.StatusCode)
		}
	})

	// The action that unlocks, and a password reset, which unlocks too.
	storetest.Exec(t, e.svc.Store, "UPDATE app_users SET failed_logins = 9, locked_until = "+fmt.Sprint(time.Now().Add(time.Hour).Unix())+" WHERE username = 'dave'")
	action := func(name string) result { return a.post("/users/"+dave.ID+"/action", url.Values{"action": {name}}) }
	e.refuseWrites("UPDATE OF failed_logins", "app_users", func() {
		if r := action("unlock"); r.StatusCode != http.StatusInternalServerError || e.auditCount("user.unlocked", "") != 0 {
			t.Errorf("unlock: %d, %d entries", r.StatusCode, e.auditCount("user.unlocked", ""))
		}
	})
	was := e.fresh("dave")
	if was.LockedUntil == 0 {
		t.Fatal("not locked")
	}
	if r := action("reset_password"); r.StatusCode != http.StatusOK {
		t.Errorf("reset: %d", r.StatusCode)
	}
	if u := e.fresh("dave"); u.LockedUntil != 0 || u.FailedLogins != 0 || u.PasswordHash == was.PasswordHash {
		t.Errorf("still locked after a new password: %+v", u)
	}

	// Emails with a link: the reset link's and the one-time link's.
	c := e.client("laptop", "", dave.ID)
	version := store.ClientVersion(c, nil)
	c.Email = "dave@example.com"
	if err := e.svc.Store.UpdateClient(context.Background(), c, version); err != nil {
		t.Fatal(err)
	}
	e.refuseWrites("INSERT", "account_tokens", func() {
		if r := action("send_link"); r.StatusCode != http.StatusInternalServerError {
			t.Errorf("a reset link: %d %s", r.StatusCode, r.Header.Get("Location"))
		}
		if r := a.post("/users", url.Values{"username": {"zoe"}, "email": {"zoe@example.com"}, "role": {"user"}, "send_invite": {"on"}}); !strings.Contains(r.Body, `alert-error" role="status" data-autohide>`+msg("error.internal")) {
			t.Errorf("a new user with an invitation: %d", r.StatusCode)
		}
	})
	e.refuseWrites("INSERT", "one_time_links", func() {
		if r := a.post("/clients/"+c.ID+"/otl", url.Values{"action": {"email"}}); r.StatusCode != http.StatusInternalServerError {
			t.Errorf("a one-time link: %d %s", r.StatusCode, r.Header.Get("Location"))
		}
	})
}

// unreadable makes reading the row id of a table fail while f runs: json()
// fails for its value of column.
func (e *env) unreadable(table, id, column string, f func()) {
	e.t.Helper()
	db := e.svc.Store
	storetest.Exec(e.t, db, "ALTER TABLE "+table+" RENAME TO real_rows")
	defer storetest.Exec(e.t, db, "ALTER TABLE real_rows RENAME TO "+table)
	cols := storetest.Columns(e.t, db, "real_rows")
	for i, c := range cols {
		if c == column {
			cols[i] = "CASE WHEN id = '" + id + "' THEN json('{') ELSE " + c + " END AS " + c
		}
	}
	storetest.Exec(e.t, db, "CREATE VIEW "+table+" AS SELECT "+strings.Join(cols, ", ")+" FROM real_rows")
	defer storetest.Exec(e.t, db, "DROP VIEW "+table)
	f()
}

// A client that cannot be read is not left out of a bulk action without a
// word.
func TestBulkWhileTheDatabaseFails(t *testing.T) {
	e := newEnv(t)
	e.sqliteOnly()
	a := e.login("admin")
	one, two := e.client("one", "", ""), e.client("two", "", "")
	disable := func() result {
		return a.post("/clients/bulk", url.Values{"action": {"disable"}, "ids": {one.ID, two.ID}})
	}
	e.unreadable("clients", two.ID, "name", func() {
		if r := disable(); r.StatusCode != http.StatusInternalServerError {
			t.Errorf("%d %s", r.StatusCode, r.Header.Get("Location"))
		}
	})
	if !e.reload(one).Enabled || e.auditCount("client.bulk_disable", "") != 0 {
		t.Error("the first client was changed")
	}
	if r := disable(); !strings.Contains(r.Header.Get("Location"), "bulk_done") || e.reload(one).Enabled || e.reload(two).Enabled {
		t.Errorf("%d %s", r.StatusCode, r.Header.Get("Location"))
	}
}

// A password set with a link is in the audit log whatever happens to the
// account next.
func TestLinkPasswordAudited(t *testing.T) {
	e := newEnv(t)
	e.sqliteOnly()
	bob := e.user("bob", rbac.RoleUser)
	tok, _, err := e.svc.IssueAccountToken(t.Context(), bob, store.TokenReset, "", time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	b := e.anon()
	b.get("/account/" + tok)
	storetest.Exec(t, e.svc.Store, "CREATE TRIGGER bye AFTER UPDATE OF password_hash ON app_users BEGIN DELETE FROM app_users WHERE id = NEW.id; END")
	r := b.post("/account/"+tok, url.Values{"new_password": {"Another-Passw0rd-1"}, "confirm_password": {"Another-Passw0rd-1"}})
	if n := e.auditCount("password.set_via_link", "bob"); r.StatusCode != http.StatusSeeOther || n != 1 {
		t.Errorf("%d, %d entries", r.StatusCode, n)
	}
}

// An account that single sign-on makes has its groups from the start, or is
// not made: later sign-ins do not have to apply them.
func TestSSOAccountWithItsGroups(t *testing.T) {
	e := newEnv(t)
	e.sqliteOnly()
	g := e.group("staff")
	p := ssoProvider()
	p.Cfg.AutoCreate, p.Cfg.SyncOnLogin = true, false
	p.Cfg.GroupMappings = []config.ClaimMapping{{Claim: "ops", Value: "staff"}}
	signIn := func() (*store.User, error) {
		return e.srv.resolveSSOUser(httptest.NewRequest("GET", "/auth/corp/callback", nil), p, ssoIdentity("sue@example.test"),
			auth.Decision{Allowed: true, Role: rbac.RoleUser, GroupNames: []string{"staff"}})
	}
	n := e.userCount(t)
	e.refuseWrites("INSERT", "group_members", func() {
		if u, err := signIn(); err == nil {
			t.Errorf("signed in: %+v", u)
		}
	})
	if e.userCount(t) != n || e.auditCount("user.provisioned", "") != 0 {
		t.Error("there is an account without its groups")
	}
	u, err := signIn()
	if err != nil {
		t.Fatal(err)
	}
	if ids, err := e.svc.Store.UserGroupIDs(t.Context(), u.ID); err != nil || len(ids) != 1 || ids[0] != g.ID {
		t.Errorf("%v %v", ids, err)
	}
	if d := lastAudit(t, e, "user.groups_synced"); d.Target != u.Username || d.Details != "groups added=[staff]" {
		t.Errorf("%s %q", d.Target, d.Details)
	}
}

// A group or an owner that cannot be read exists all the same.
func TestAssignmentWhileTheDatabaseFails(t *testing.T) {
	e := newEnv(t)
	e.sqliteOnly()
	g := e.group("sales")
	bob := e.user("bob", rbac.RoleUser, "sales")
	r := httptest.NewRequest("POST", "/clients", nil)
	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, &reqCtx{user: e.users["admin"], subject: rbac.Subject{Role: rbac.RoleAdmin}}))
	check := func(in core.ClientInput) (errs []string) {
		e.srv.authorizeAssignment(r, &in, nil, &errs)
		return errs
	}
	var errs []string
	e.unreadable("app_groups", g.ID, "name", func() { errs = check(core.ClientInput{GroupID: g.ID}) })
	e.unreadable("app_users", bob.ID, "username", func() { errs = append(errs, check(core.ClientInput{OwnerID: bob.ID})...) })
	if strings.Join(errs, ",") != "error.internal,error.internal" {
		t.Errorf("both exist: %q", errs)
	}
	// The same for the owner of a client that is imported.
	a := e.login("admin")
	e.unreadable("app_users", bob.ID, "username", func() {
		if r := a.post("/clients/import", url.Values{"csv": {"name,owner\nphone,bob\n"}}); r.StatusCode == http.StatusOK || strings.Contains(r.Body, e.svc.I18n.T("en", "clientimport.err_owner", "bob")) {
			t.Errorf("import: %d", r.StatusCode)
		}
	})
	errs = append(check(core.ClientInput{GroupID: "00"}), check(core.ClientInput{OwnerID: "00"})...)
	if strings.Join(errs, ",") != "group does not exist,owner does not exist" {
		t.Errorf("neither exists: %q", errs)
	}
}

// An import in which an account cannot be saved shows what was done before.
func TestImportStopsInTheMiddle(t *testing.T) {
	e := newEnv(t)
	e.sqliteOnly()
	e.enableMail()
	a := e.login("admin")
	storetest.Exec(t, e.svc.Store, "CREATE TRIGGER no_carl BEFORE INSERT ON app_users WHEN NEW.username = 'carl' BEGIN SELECT RAISE(ABORT, 'refused'); END")
	before := e.userCount(t)
	r := a.post("/users/import", url.Values{"access": {"invite"}, "email_verified": {"on"}, "create_client": {"on"}, "client_link": {"on"},
		"csv": {"username,email\nann,ann@example.com\nbob,bob@example.com\ncarl,carl@example.com\ndora,dora@example.com\n"}})
	done := e.svc.I18n.T("en", "import.done", 2, 4)
	if r.StatusCode != http.StatusInternalServerError || !strings.Contains(r.Body, done) || !strings.Contains(r.Body, e.svc.I18n.T("en", "error.internal")) ||
		strings.Count(r.Body, e.svc.I18n.T("en", "import.link_emailed")) != 2 {
		t.Errorf("answer %d without what was done", r.StatusCode)
	}
	if n := e.userCount(t); n != before+2 {
		t.Errorf("%d new users", n-before)
	}
	clients, err := e.svc.Store.ListClients(t.Context(), store.ClientScope{All: true})
	if err != nil || len(clients) != 2 {
		t.Fatalf("%d clients (%v)", len(clients), err)
	}
	for _, c := range clients {
		if !e.served(c) {
			t.Errorf("client %s is not applied", c.Name)
		}
	}
	if e.auditCount("users.imported", "2 users") != 1 {
		t.Error("the import is not in the audit log")
	}
}

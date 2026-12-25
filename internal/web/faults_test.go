package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/auth/webauthntest"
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
	})
	e.refuseWrites("INSERT", "one_time_links", func() {
		if r := a.post("/clients/"+c.ID+"/otl", url.Values{"action": {"email"}}); r.StatusCode != http.StatusInternalServerError {
			t.Errorf("a one-time link: %d %s", r.StatusCode, r.Header.Get("Location"))
		}
	})
}

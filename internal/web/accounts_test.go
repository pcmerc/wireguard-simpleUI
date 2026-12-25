package web

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// Guesses of the password on the password page count with those of a
// confirmation, by the hour.
func TestPasswordPageGuesses(t *testing.T) {
	e := newEnv(t)
	e.user("dave", rbac.RoleAdmin)
	b := e.sessionWithoutProof("dave")
	change := func(current string) result {
		e.srv.mfa = auth.NewRateLimiter(6) // a minute later
		return b.post("/profile/password", url.Values{"current_password": {current}, "new_password": {"Another-Passw0rd-1"}, "confirm_password": {"Another-Passw0rd-1"}})
	}
	limited := html.EscapeString(e.srv.i18n.T("en", "flash.err_reauth_limited"))
	// What is wrong with the new password is not a guess.
	for range mfaAttemptsPerHour {
		for _, v := range []url.Values{{"new_password": {"short"}, "confirm_password": {"short"}}, {"new_password": {"Another-Passw0rd-1"}, "confirm_password": {"Another-Passw0rd-2"}},
			{"new_password": {testPassword}, "confirm_password": {testPassword}}} {
			v.Set("current_password", testPassword)
			if r := b.post("/profile/password", v); r.StatusCode != http.StatusUnprocessableEntity || strings.Contains(r.Body, limited) {
				t.Fatalf("%v: %d", v, r.StatusCode)
			}
		}
	}
	for i := range mfaAttemptsPerHour {
		if r := change(fmt.Sprintf("wrong-guess-%dA", i)); strings.Contains(r.Body, limited) {
			t.Fatalf("attempt %d refused", i)
		}
	}
	if r := change(testPassword); r.StatusCode == http.StatusSeeOther || !strings.Contains(r.Body, limited) {
		t.Errorf("another attempt within the hour: %d", r.StatusCode)
	}
	if r := b.post("/reauth", url.Values{"password": {testPassword}, "next": {"/"}}); r.StatusCode == http.StatusSeeOther || !strings.Contains(r.Body, limited) {
		t.Errorf("a confirmation: %d", r.StatusCode)
	}
	// Every page says so, not that the password is wrong.
	if r := b.post("/backup", url.Values{"passphrase": {"a-long-passphrase-1"}, "passphrase_confirm": {"a-long-passphrase-1"}, "password": {testPassword}}); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, limited) {
		t.Errorf("a backup: %d", r.StatusCode)
	}
	if r := b.post("/profile", url.Values{"email": {"dave@example.test"}, "password": {testPassword}}); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, limited) {
		t.Errorf("another address: %d", r.StatusCode)
	}
	// Whoever has one session does not keep the owner from changing the
	// password in another, but all together have a limit too.
	b = e.sessionWithoutProof("dave")
	if r := change(testPassword); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("in another session: %d", r.StatusCode)
	}
	n := mfaAttemptsPerHour + 1
	for range 3 {
		b = e.sessionWithoutProof("dave")
		for range mfaAttemptsPerHour {
			if r := change("wrong-guess-A1"); strings.Contains(r.Body, limited) {
				break
			}
			n++
		}
	}
	if n != confirmsPerHour {
		t.Errorf("%d attempts in all sessions, want %d", n, confirmsPerHour)
	}
}

// Lifting a lock needs a recent sign-in.
func TestUnlockNeedsRecentSignIn(t *testing.T) {
	e := newEnv(t)
	bob := e.user("bob", rbac.RoleUser)
	if err := e.svc.Store.RecordLoginFailure(context.Background(), bob.ID, time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	unlock := func() url.Values { return url.Values{"action": {"unlock"}} }
	if r := e.sessionWithoutProof("admin").post("/users/"+bob.ID+"/action", unlock()); !strings.HasPrefix(r.Header.Get("Location"), "/reauth") || e.fresh("bob").LockedUntil == 0 {
		t.Errorf("without one: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if r := e.login("admin").post("/users/"+bob.ID+"/action", unlock()); e.fresh("bob").LockedUntil != 0 {
		t.Errorf("still locked: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
}

// A role that single sign-on changes ends the account's sessions and locks
// its devices, as on the Users page.
func TestRoleSyncEndsSessions(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	staff := e.group("staff")
	e.signInEvery(staff.ID, 12)
	alice := e.user("alice", rbac.RoleUser)
	if err := e.svc.Store.LinkSSOIdentity(ctx, &store.SSOIdentity{Provider: "corp", Subject: "sub-alice@example.test", UserID: alice.ID, Email: "alice@example.test"}); err != nil {
		t.Fatal(err)
	}
	c := e.client("laptop", staff.ID, alice.ID)
	old := e.login("alice")
	old.post("/unlock", unlockForm(c))
	p := ssoProvider()
	p.Cfg.RoleMappings = []config.ClaimMapping{{Claim: "admins", Value: rbac.RoleAdmin}}
	signIn := func(role string) {
		t.Helper()
		r := httptest.NewRequest("GET", "/auth/corp/callback", nil)
		if _, err := e.srv.resolveSSOUser(r, p, ssoIdentity("alice@example.test"), auth.Decision{Allowed: true, Role: role}); err != nil {
			t.Fatal(err)
		}
	}
	signIn(rbac.RoleUser)
	if signedOut(old) || e.locked(c) {
		t.Fatal("a sign-in with the same role ended the session or locked the device")
	}
	signIn(rbac.RoleAdmin)
	if e.fresh("alice").Role != rbac.RoleAdmin || !signedOut(old) || !e.locked(c) {
		t.Errorf("role %s, signed out %t, locked %t", e.fresh("alice").Role, signedOut(old), e.locked(c))
	}
}

// Every client that a bulk action changed is in the audit log.
func TestBulkAuditNamesAll(t *testing.T) {
	e := newEnv(t)
	form := url.Values{"action": {"delete"}}
	var names []string
	for i := range 100 {
		c := e.client(fmt.Sprintf("client-%03d-%s", i, strings.Repeat("x", 52)), "", "")
		names = append(names, c.Name)
		form.Add("ids", c.ID)
	}
	if r := e.login("admin").post("/clients/bulk", form); !strings.Contains(r.Header.Get("Location"), "bulk_done") {
		t.Fatalf("%d %s", r.StatusCode, r.Header.Get("Location"))
	}
	entries, _, err := e.svc.Store.ListAudit(context.Background(), store.AuditFilter{Query: "client.bulk_delete"}, 1000, 0)
	if err != nil || len(entries) != 2 {
		t.Fatalf("%d entries, %v", len(entries), err)
	}
	all := entries[0].Details + entries[1].Details
	for _, n := range names {
		if !strings.Contains(all, n) {
			t.Errorf("%s is missing", n)
		}
	}
}

// The audit log says what of an account, or a client, was changed.
func TestAuditNamesChanges(t *testing.T) {
	e := newEnv(t)
	e.group("servers")
	sales := e.group("sales")
	bob := e.user("bob", rbac.RoleOperator, "servers")
	e.setEmail(bob, "bob@example.test")
	if r := e.login("admin").saveUser(bob.ID, url.Values{"username": {"robert"}, "display_name": {`R; role: "x" -> "y"`}, "email": {"new@example.test"},
		"email_verified": {"on"}, "role": {rbac.RoleOperator}, "groups": {sales.ID}, "client_quota": {"500"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d", r.StatusCode)
	}
	d := lastAudit(t, e, "user.updated").Details
	for _, want := range []string{"role=operator", "username: bob -> robert", "email: bob@example.test -> new@example.test", "client_quota: -1 -> 500",
		"groups added=[sales]", "groups removed=[servers]", `display_name: "" -> "R; role: \"x\" -> \"y\""`} {
		if !strings.Contains(d, want) {
			t.Errorf("no %q in %q", want, d)
		}
	}
	b := e.login("robert")
	if r := b.post("/profile", url.Values{"display_name": {"Rob"}, "email": {"other@example.test"}, "language": {"de"}, "password": {testPassword}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("profile: %d", r.StatusCode)
	}
	d = lastAudit(t, e, "profile.updated").Details
	for _, want := range []string{"email: new@example.test -> other@example.test", "-> Rob", "language: automatic -> de"} {
		if !strings.Contains(d, want) {
			t.Errorf("no %q in %q", want, d)
		}
	}

	// A client's name cannot look like more than one, nor be shown as
	// something else.
	for name, want := range map[string]string{"x], (failed); sign_in_exempt: false -> true; clients=[y": `clients=["x], (failed); sign_in_exempt: false -> true; clients=[y"]`,
		"a\u202eb": `clients=["a\u202eb"]`, "Büro 1": "clients=[Büro 1]"} {
		c := e.client("new", "", "")
		// One that an earlier version took.
		storetest.Exec(t, e.svc.Store, "UPDATE clients SET name = '"+name+"' WHERE id = '"+c.ID+"'")
		e.login("admin").post("/clients/bulk", url.Values{"action": {"disable"}, "ids": {c.ID}})
		if got := lastAudit(t, e, "client.bulk_disable").Details; got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}

	// What a client's long list of rules says does not hide the rest.
	before := core.ClientInput{Name: "a", SignInExempt: true, ExpiresAt: 1766000000, Notes: "x"}
	after := core.ClientInput{Name: "b", ExpiresAt: 1767000000, Notes: "private"}
	for i := range 200 {
		after.FilterRules = append(after.FilterRules, fmt.Sprintf("192.0.2.%d tcp 10000-20000", i))
	}
	entries := clientDiff(before, after, after).entries()
	all := strings.Join(entries, "\n")
	for _, x := range entries {
		if len(x) > store.MaxAuditDetails {
			t.Errorf("an entry of %d bytes", len(x))
		}
	}
	for _, want := range []string{"Name: a -> b", "SignInExempt: true -> false", "ExpiresAt: 1766000000 -> 1767000000", "192.0.2.199 tcp", "Notes changed"} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in %q", want, all)
		}
	}
	if got := clientDiff(before, before, before).entries(); len(got) != 1 || got[0] != "no changes" {
		t.Errorf("without changes: %q", got)
	}
}

// A page that is only left open does not keep the session.
func TestOpenPageIsIdle(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	c := e.client("laptop", "", "")
	for path, keeps := range map[string]bool{"/dashboard/live": false, "/clients/" + c.ID + "/stats.json": false, "/clients": true} {
		b := e.login("admin")
		long := time.Now().Add(-20 * time.Minute).Unix()
		storetest.Exec(t, e.svc.Store, fmt.Sprintf("UPDATE sessions SET last_seen = %d", long))
		if r := b.get(path); r.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", path, r.StatusCode)
		}
		ss, err := e.svc.Store.ListSessions(ctx, e.users["admin"].ID, time.Now().Unix(), 0)
		if err != nil || len(ss) == 0 {
			t.Fatal(ss, err)
		}
		kept := slices.ContainsFunc(ss, func(s *store.Session) bool { return s.LastSeen > long })
		if kept != keeps {
			t.Errorf("%s: counts as use: %t", path, kept)
		}
	}
}

// The Resources page warns when only clients in groups need a sign-in.
func TestNoGroupSignInWarning(t *testing.T) {
	e := newEnv(t)
	staff := e.group("staff")
	admin := e.login("admin")
	warned := func() bool {
		return strings.Contains(admin.get("/resources").Body, "clients without a group do not.")
	}
	if warned() {
		t.Error("without any")
	}
	e.signInEvery(staff.ID, 12)
	if !warned() {
		t.Error("no warning")
	}
	e.signInEvery("", 12)
	if warned() {
		t.Error("although all need one")
	}
}

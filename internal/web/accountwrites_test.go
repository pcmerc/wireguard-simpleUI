package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// saveUser posts the user form of account id with the fields v, as a form
// opened just now sends it: with the version its page shows.
func (b *browser) saveUser(id string, v url.Values) result {
	b.e.t.Helper()
	if m := versionRe.FindStringSubmatch(b.get("/users/" + id).Body); m != nil {
		v.Set("version", m[1])
	}
	return b.post("/users/"+id, v)
}

// postDuringChange posts form to path in b's session, with change run after
// the session middleware loaded the account and before the handler runs:
// as if an administrator changed the account while the request was in
// flight.
func (b *browser) postDuringChange(path string, form url.Values, change func()) *httptest.ResponseRecorder {
	b.e.t.Helper()
	if !form.Has("csrf_token") {
		form.Set("csrf_token", b.csrf())
	}
	req := httptest.NewRequest(http.MethodPost, b.e.ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	u, _ := url.Parse(b.e.ts.URL)
	for _, c := range b.c.Jar.Cookies(u) {
		req.AddCookie(c)
	}
	mux := http.NewServeMux()
	b.e.srv.routes(mux)
	inner := b.e.srv.csrfMiddleware(mux)
	w := httptest.NewRecorder()
	b.e.srv.requestContext(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		change()
		inner.ServeHTTP(w, r)
	})).ServeHTTP(w, req)
	return w
}

// disableAndDemote is an administrator's change to u.
func (e *env) disableAndDemote(u *store.User) func() {
	return func() {
		ctx := context.Background()
		cur, err := e.svc.Store.GetUser(ctx, u.ID)
		if err != nil {
			e.t.Fatal(err)
		}
		cur.Role, cur.Disabled = rbac.RoleViewer, true
		if err := e.svc.Store.UpdateUser(ctx, cur); err != nil {
			e.t.Fatal(err)
		}
	}
}

func (e *env) checkDisabledViewer(u *store.User) *store.User {
	e.t.Helper()
	got, err := e.svc.Store.GetUser(context.Background(), u.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	if got.Role != rbac.RoleViewer || !got.Disabled {
		e.t.Fatalf("administrator's change undone: role %s, disabled %t", got.Role, got.Disabled)
	}
	return got
}

// A profile save that started before an administrator disabled and demoted
// the account does not undo that.
func TestProfileSaveKeepsAdministratorChange(t *testing.T) {
	e := newEnv(t)
	m := e.user("mallory", rbac.RoleAdmin)
	b := e.login("mallory")
	w := b.postDuringChange("/profile", url.Values{"display_name": {"Mallory"}, "email": {""}, "language": {""}}, e.disableAndDemote(m))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("profile save: %d", w.Code)
	}
	if got := e.checkDisabledViewer(m); got.DisplayName != "Mallory" {
		t.Fatalf("display name %q", got.DisplayName)
	}
}

// An address change from an address the administrator changed meanwhile is
// refused: the user re-authenticated for the old one.
func TestProfileEmailChangeAfterAdministratorChange(t *testing.T) {
	e := newEnv(t)
	jo := e.user("jo", rbac.RoleUser)
	e.confirmEmail(jo, "jo@example.test")
	b := e.login("jo")
	w := b.postDuringChange("/profile", url.Values{"display_name": {"Jo"}, "email": {"jo@evil.test"}, "password": {testPassword}}, func() {
		e.confirmEmail(jo, "jo@corp.test")
	})
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "changed while you were editing") {
		t.Fatalf("profile save: %d", w.Code)
	}
	got, _ := e.svc.Store.GetUser(context.Background(), jo.ID)
	if got.Email != "jo@corp.test" || !got.EmailVerified || got.DisplayName == "Jo" {
		t.Fatalf("account: %q verified %t name %q", got.Email, got.EmailVerified, got.DisplayName)
	}
}

// A password change checked against the old password does not undo an
// administrator's password reset made meanwhile.
func TestPasswordChangeKeepsAdministratorReset(t *testing.T) {
	e := newEnv(t)
	jo := e.user("jo", rbac.RoleUser)
	b := e.login("jo")
	reset, err := auth.HashPassword(context.Background(), "Admin-Reset-Passw0rd-9")
	if err != nil {
		t.Fatal(err)
	}
	w := b.postDuringChange("/profile/password", url.Values{"current_password": {testPassword},
		"new_password": {"Mine-Passw0rd-123456"}, "confirm_password": {"Mine-Passw0rd-123456"}}, func() {
		if err := e.svc.Store.SetPassword(context.Background(), jo.ID, reset, true); err != nil {
			t.Fatal(err)
		}
	})
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "changed while you were editing") {
		t.Fatalf("password change: %d", w.Code)
	}
	if got, _ := e.svc.Store.GetUser(context.Background(), jo.ID); got.PasswordHash != reset || !got.MustChangePassword {
		t.Fatal("the administrator's reset was undone")
	}
	// Without the race the change goes through.
	b = e.anon()
	b.get("/login")
	if r := b.post("/login", url.Values{"username": {"jo"}, "password": {"Admin-Reset-Passw0rd-9"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-in with the reset password: %d", r.StatusCode)
	}
	if r := b.post("/profile/password", url.Values{"current_password": {"Admin-Reset-Passw0rd-9"},
		"new_password": {"Mine-Passw0rd-123456"}, "confirm_password": {"Mine-Passw0rd-123456"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("password change: %d", r.StatusCode)
	}
	if got, _ := e.svc.Store.GetUser(context.Background(), jo.ID); got.MustChangePassword || !auth.VerifyPassword(context.Background(), got.PasswordHash, "Mine-Passw0rd-123456") {
		t.Fatal("password not changed")
	}
}

// The user form saves only over the account it showed.
func TestStaleUserFormRefused(t *testing.T) {
	e := newEnv(t)
	e.group("ops")
	bob := e.user("bob", rbac.RoleOperator)
	admin := e.login("admin")
	m := versionRe.FindStringSubmatch(admin.get("/users/" + bob.ID).Body)
	if m == nil {
		t.Fatal("no version on the user form")
	}
	e.disableAndDemote(bob)()
	form := url.Values{"username": {"bob"}, "email": {""}, "role": {rbac.RoleOperator}, "display_name": {"Bob"}, "version": {m[1]}}
	r := admin.post("/users/"+bob.ID, form)
	if r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "changed while you were editing") {
		t.Fatalf("stale form: %d", r.StatusCode)
	}
	// The refused form keeps the version it was sent with: sending it again
	// is refused again.
	if m2 := versionRe.FindStringSubmatch(r.Body); m2 == nil || m2[1] != m[1] {
		t.Fatalf("refused form shows another version: %v", m2)
	}
	if got := e.checkDisabledViewer(bob); got.DisplayName != "" {
		t.Fatalf("stale form wrote the display name %q", got.DisplayName)
	}

	// A form without a version is refused like a stale one.
	delete(form, "version")
	if r := admin.post("/users/"+bob.ID, form); r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("form without a version: %d", r.StatusCode)
	}
	e.checkDisabledViewer(bob)

	// Groups changed meanwhile count too.
	m = versionRe.FindStringSubmatch(admin.get("/users/" + bob.ID).Body)
	if err := e.svc.Store.SetUserGroups(context.Background(), bob.ID, []string{e.groups["ops"].ID}); err != nil {
		t.Fatal(err)
	}
	form.Set("version", m[1])
	if r := admin.post("/users/"+bob.ID, form); r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("form over changed groups: %d", r.StatusCode)
	}
	if ids, _ := e.svc.Store.UserGroupIDs(context.Background(), bob.ID); len(ids) != 1 {
		t.Fatalf("stale form wrote groups: %v", ids)
	}

	// Reloaded, it saves.
	if r := admin.saveUser(bob.ID, url.Values{"username": {"bob"}, "email": {""}, "role": {rbac.RoleOperator}, "display_name": {"Bob"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("current form: %d", r.StatusCode)
	}
	if got, _ := e.svc.Store.GetUser(context.Background(), bob.ID); got.Disabled || got.Role != rbac.RoleOperator || got.DisplayName != "Bob" {
		t.Fatalf("after save: %+v", got)
	}
}

// A password reset by an administrator writes the password only, and the
// form it shows afterwards is current.
func TestAdminPasswordResetKeepsForm(t *testing.T) {
	e := newEnv(t)
	bob := e.user("bob", rbac.RoleOperator)
	admin := e.login("admin")
	r := admin.post("/users/"+bob.ID+"/action", url.Values{"action": {"reset_password"}})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("reset: %d", r.StatusCode)
	}
	m := versionRe.FindStringSubmatch(r.Body)
	if m == nil {
		t.Fatal("no version after the reset")
	}
	got, _ := e.svc.Store.GetUser(context.Background(), bob.ID)
	if !got.MustChangePassword || auth.VerifyPassword(context.Background(), got.PasswordHash, testPassword) {
		t.Fatal("password not reset")
	}
	if r := admin.post("/users/"+bob.ID, url.Values{"username": {"bob"}, "email": {""}, "role": {rbac.RoleOperator}, "version": {m[1]}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("form after the reset: %d", r.StatusCode)
	}
}

// A password set through a link writes the password only.
func TestAccountLinkKeepsAdministratorChange(t *testing.T) {
	e := newEnv(t)
	e.enableMail()
	bob := e.user("bob", rbac.RoleOperator)
	e.confirmEmail(bob, "bob@example.test")
	tok, _, err := e.svc.IssueAccountToken(context.Background(), bob, store.TokenReset, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b := e.anon()
	page := b.get("/account/" + tok)
	if page.StatusCode != http.StatusOK {
		t.Fatalf("link page: %d", page.StatusCode)
	}
	w := b.postDuringChange("/account/"+tok, url.Values{"new_password": {"Link-Passw0rd-12345"}, "confirm_password": {"Link-Passw0rd-12345"}}, func() {
		cur, _ := e.svc.Store.GetUser(context.Background(), bob.ID)
		cur.Role = rbac.RoleViewer
		if err := e.svc.Store.UpdateUser(context.Background(), cur); err != nil {
			t.Fatal(err)
		}
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("set via link: %d", w.Code)
	}
	got, _ := e.svc.Store.GetUser(context.Background(), bob.ID)
	if set := auth.VerifyPassword(context.Background(), got.PasswordHash, "Link-Passw0rd-12345"); got.Role != rbac.RoleViewer || !set {
		t.Fatalf("role %s, password set %t", got.Role, set)
	}
}

// A role sync that read the account before an administrator disabled or
// changed it writes nothing, and the sign-in is refused.
func TestSSOSyncKeepsAdministratorChange(t *testing.T) {
	for _, c := range []struct {
		what   string
		change func(u *store.User)
		groups bool
	}{
		{"disabled", func(u *store.User) { u.Disabled = true }, false},
		{"demoted", func(u *store.User) { u.Role = rbac.RoleUser }, false},
		{"disabled, group mappings", func(u *store.User) { u.Disabled = true }, true},
	} {
		t.Run(c.what, func(t *testing.T) {
			e := newEnv(t)
			e.group("ops")
			eve := e.user("eve", rbac.RoleViewer)
			stale, _ := e.svc.Store.GetUser(context.Background(), eve.ID)
			cur, _ := e.svc.Store.GetUser(context.Background(), eve.ID)
			c.change(cur)
			if err := e.svc.Store.UpdateUser(context.Background(), cur); err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("GET", "/auth/corp/callback", nil)
			d := auth.Decision{Allowed: true, Role: rbac.RoleOperator}
			if c.groups {
				d.Role, d.GroupNames = stale.Role, []string{"ops"}
			}
			err := e.srv.applySSOMappings(r, stale, d, false, c.groups)
			if ae, ok := errors.AsType[*ssoAccountError](err); !ok || ae.user.ID != eve.ID {
				t.Fatalf("sync not refused for the account: %v", err)
			}
			got, _ := e.svc.Store.GetUser(context.Background(), eve.ID)
			if got.Role != cur.Role || got.Disabled != cur.Disabled {
				t.Fatalf("administrator's change undone: role %s disabled %t", got.Role, got.Disabled)
			}
			if ids, _ := e.svc.Store.UserGroupIDs(context.Background(), eve.ID); len(ids) != 0 {
				t.Fatalf("groups synced: %v", ids)
			}
			if n := e.auditCount("user.role_synced", "eve"); n != 0 {
				t.Fatalf("refused sync audited: %d", n)
			}
		})
	}
}

package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// shownRe finds the fields as a user or group form showed them.
var shownRe = regexp.MustCompile(`name="shown" value="([A-Za-z0-9_-]+)"`)

// shown returns the fields as the form at path shows them now.
func (b *browser) shown(path string) string {
	b.e.t.Helper()
	m := shownRe.FindStringSubmatch(b.get(path).Body)
	if m == nil {
		b.e.t.Fatalf("no shown fields on %s", path)
	}
	return m[1]
}

// saveUser posts the user form of account id with the fields v, as a form
// opened just now sends it: with the fields as its page shows them.
func (b *browser) saveUser(id string, v url.Values) result {
	b.e.t.Helper()
	if m := shownRe.FindStringSubmatch(b.get("/users/" + id).Body); m != nil {
		v.Set("shown", m[1])
	}
	return b.post("/users/"+id, v)
}

// postDuringChange posts form to path in b's session, with change run after
// the session middleware loaded the account and before the handler runs:
// as if an administrator changed the account while the request was in
// flight.
func (b *browser) postDuringChange(path string, form url.Values, change func()) *httptest.ResponseRecorder {
	b.e.t.Helper()
	if form == nil {
		form = url.Values{}
	}
	if !form.Has("csrf_token") {
		form.Set("csrf_token", b.csrf())
	}
	req := httptest.NewRequest(http.MethodPost, b.e.ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return b.duringChange(req, change)
}

// getDuringChange is postDuringChange for a GET of path.
func (b *browser) getDuringChange(path string, change func()) *httptest.ResponseRecorder {
	b.e.t.Helper()
	return b.duringChange(httptest.NewRequest(http.MethodGet, b.e.ts.URL+path, nil), change)
}

func (b *browser) duringChange(req *http.Request, change func()) *httptest.ResponseRecorder {
	b.e.t.Helper()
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
		if err := e.svc.Store.SetPassword(context.Background(), jo.ID, reset, true, ""); err != nil {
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

// A user form opened before someone else changed the account saves what
// the administrator changed and keeps the other change: a disable and a
// demotion by another administrator, a name the account's user changed, a
// group a sign-in added.
func TestStaleUserFormKeepsOtherChanges(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.group("ops")
	bob := e.user("bob", rbac.RoleOperator)
	admin := e.login("admin")
	shown := admin.shown("/users/" + bob.ID)
	e.disableAndDemote(bob)()
	if err := e.svc.Store.SetUserGroups(ctx, bob.ID, []string{e.groups["ops"].ID}); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"username": {"bob"}, "email": {""}, "role": {rbac.RoleOperator}, "display_name": {"Bob"}, "shown": {shown}}
	if r := admin.post("/users/"+bob.ID, form); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("stale form: %d", r.StatusCode)
	}
	if got := e.checkDisabledViewer(bob); got.DisplayName != "Bob" {
		t.Fatalf("display name %q", got.DisplayName)
	}
	if ids, _ := e.svc.Store.UserGroupIDs(ctx, bob.ID); len(ids) != 1 {
		t.Fatalf("group added meanwhile removed: %v", ids)
	}

	// The account's user changing their name cannot hold off a disable.
	jo := e.user("jo", rbac.RoleUser)
	shown = admin.shown("/users/" + jo.ID)
	if err := e.svc.Store.UpdateProfile(ctx, jo.ID, store.ProfileChange{DisplayName: "Jo"}); err != nil {
		t.Fatal(err)
	}
	form = url.Values{"username": {"jo"}, "email": {""}, "role": {rbac.RoleUser}, "disabled": {"on"}, "shown": {shown}}
	if r := admin.post("/users/"+jo.ID, form); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("disable over a name change: %d", r.StatusCode)
	}
	if got, _ := e.svc.Store.GetUser(ctx, jo.ID); !got.Disabled || got.DisplayName != "Jo" {
		t.Fatalf("after disable: disabled %t name %q", got.Disabled, got.DisplayName)
	}

	// A field both changed, to different values, is refused and writes
	// nothing. The refused form names the field and shows it as it is now
	// (as shown, too), keeping the other changes, so sending it again
	// saves those.
	shown = admin.shown("/users/" + bob.ID)
	cur, _ := e.svc.Store.GetUser(ctx, bob.ID)
	cur.Role = rbac.RoleUser
	if err := e.svc.Store.UpdateUser(ctx, cur); err != nil {
		t.Fatal(err)
	}
	form = url.Values{"username": {"bob"}, "email": {""}, "role": {rbac.RoleOperator}, "display_name": {"Robert"}, "disabled": {"on"}, "shown": {shown}}
	r := admin.post("/users/"+bob.ID, form)
	if r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "changed these fields while you were editing: Role.") {
		t.Fatalf("both changed: %d", r.StatusCode)
	}
	again := shownRe.FindStringSubmatch(r.Body)
	if again == nil || again[1] == shown {
		t.Fatalf("refused form shows the fields it was sent with: %v", again)
	}
	if !strings.Contains(r.Body, `<option value="user" selected>`) || !strings.Contains(r.Body, `value="Robert"`) {
		t.Fatal("refused form does not show the role as it is now, or lost the other changes")
	}
	if got, _ := e.svc.Store.GetUser(ctx, bob.ID); got.Role != rbac.RoleUser || got.DisplayName != "Bob" {
		t.Fatalf("refused form wrote: %+v", got)
	}

	// A form without the shown fields, or with unreadable ones, is refused
	// like a stale one.
	for _, v := range []string{"", "!!", "bm90IGpzb24"} {
		form.Set("shown", v)
		if v == "" {
			form.Del("shown")
		}
		if r := admin.post("/users/"+bob.ID, form); r.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("form with shown %q: %d", v, r.StatusCode)
		}
		if got, _ := e.svc.Store.GetUser(ctx, bob.ID); got.DisplayName != "Bob" || got.Role != rbac.RoleUser {
			t.Fatalf("form with shown %q wrote: %+v", v, got)
		}
	}

	// The refused form, sent again as it shows the fields now, saves the
	// other changes, also while the role keeps changing.
	cur, _ = e.svc.Store.GetUser(ctx, bob.ID)
	cur.Role = rbac.RoleViewer
	if err := e.svc.Store.UpdateUser(ctx, cur); err != nil {
		t.Fatal(err)
	}
	form = url.Values{"username": {"bob"}, "email": {""}, "role": {rbac.RoleUser}, "display_name": {"Robert"}, "disabled": {"on"}, "shown": {again[1]}}
	if r := admin.post("/users/"+bob.ID, form); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("refused form sent again: %d", r.StatusCode)
	}
	if got, _ := e.svc.Store.GetUser(ctx, bob.ID); !got.Disabled || got.Role != rbac.RoleViewer || got.DisplayName != "Robert" {
		t.Fatalf("after the second save: %+v", got)
	}

	// Reloaded, it saves.
	if r := admin.saveUser(bob.ID, url.Values{"username": {"bob"}, "email": {""}, "role": {rbac.RoleOperator}, "display_name": {"Robert"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("current form: %d", r.StatusCode)
	}
	if got, _ := e.svc.Store.GetUser(ctx, bob.ID); got.Disabled || got.Role != rbac.RoleOperator || got.DisplayName != "Robert" {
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
	m := shownRe.FindStringSubmatch(r.Body)
	if m == nil {
		t.Fatal("no shown fields after the reset")
	}
	got, _ := e.svc.Store.GetUser(context.Background(), bob.ID)
	if !got.MustChangePassword || auth.VerifyPassword(context.Background(), got.PasswordHash, testPassword) {
		t.Fatal("password not reset")
	}
	// The form shows "must change" checked: saved as shown, it stays.
	if r := admin.post("/users/"+bob.ID, url.Values{"username": {"bob"}, "email": {""}, "role": {rbac.RoleOperator}, "must_change_password": {"on"}, "shown": {m[1]}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("form after the reset: %d", r.StatusCode)
	}
	if got, _ := e.svc.Store.GetUser(context.Background(), bob.ID); !got.MustChangePassword {
		t.Fatal("must change cleared")
	}
}

// A password set through a link writes the password only.
func TestAccountLinkKeepsAdministratorChange(t *testing.T) {
	e := newEnv(t)
	e.enableMail()
	bob := e.user("bob", rbac.RoleOperator)
	e.confirmEmail(bob, "bob@example.test")
	tok, _, err := e.svc.IssueAccountToken(context.Background(), bob, store.TokenReset, "", time.Hour, 0)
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

// A link stops working once an administrator reset the password: the reset
// stays.
func TestAccountLinkAfterAdministratorReset(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.enableMail()
	bob := e.user("bob", rbac.RoleOperator)
	e.confirmEmail(bob, "bob@example.test")
	tok, _, err := e.svc.IssueAccountToken(ctx, bob, store.TokenReset, "", time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	b := e.anon()
	if page := b.get("/account/" + tok); page.StatusCode != http.StatusOK {
		t.Fatalf("link page: %d", page.StatusCode)
	}
	w := b.postDuringChange("/account/"+tok, url.Values{"new_password": {"Link-Passw0rd-12345"}, "confirm_password": {"Link-Passw0rd-12345"}}, func() {
		if err := e.svc.Store.SetPassword(ctx, bob.ID, "admin-reset", true, ""); err != nil {
			t.Fatal(err)
		}
	})
	// Unknown (404) when the reset came first, gone (410) when it came
	// while the password was hashed.
	if w.Code != http.StatusNotFound && w.Code != http.StatusGone {
		t.Fatalf("link after a reset: %d", w.Code)
	}
	if got, _ := e.svc.Store.GetUser(ctx, bob.ID); got.PasswordHash != "admin-reset" || !got.MustChangePassword {
		t.Fatal("the link overwrote the reset")
	}
}

// pendingCode returns a current code for the pending (or enabled) TOTP
// secret of the account id.
func (e *env) pendingCode(id string) string {
	e.t.Helper()
	u, err := e.svc.Store.GetUser(context.Background(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	secret, err := e.svc.Box.OpenString(u.TOTPSecret, totpAAD(u.ID))
	if err != nil || secret == "" {
		e.t.Fatalf("no TOTP secret: %v", err)
	}
	return auth.TOTPCode(secret, time.Now())
}

// Enrolment enables 2FA with its recovery codes; new recovery codes replace
// them; turning 2FA off clears both.
func TestTOTPEnrolmentAndRecoveryCodes(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	dave := e.user("dave", rbac.RoleOperator)
	b := e.login("dave")
	// Opening the page changes nothing, also as links to it did before.
	for _, page := range []string{"/profile/2fa", "/profile/2fa?setup=app"} {
		if r := b.get(page); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, `action="/profile/2fa/setup"`) || strings.Contains(r.Body, "qr-box") {
			t.Fatalf("%s: %d", page, r.StatusCode)
		}
	}
	if u, _ := e.svc.Store.GetUser(ctx, dave.ID); u.TOTPSecret != "" {
		t.Fatal("a secret was made for a page that was only opened")
	}
	if r := b.post("/profile/2fa/setup", nil); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "qr-box") {
		t.Fatalf("set-up: %d", r.StatusCode)
	}
	// A wrong code shows the same secret again.
	made, _ := e.svc.Store.GetUser(ctx, dave.ID)
	secret, _ := e.svc.Box.OpenString(made.TOTPSecret, totpAAD(dave.ID))
	if r := b.post("/profile/2fa/enable", url.Values{"code": {"abc"}}); r.StatusCode != http.StatusUnprocessableEntity ||
		!strings.Contains(r.Body, ">"+secret+"<") || !strings.Contains(r.Body, e.srv.i18n.T("en", "flash.err_code_invalid")) || e.fresh("dave").TOTPSecret != made.TOTPSecret {
		t.Fatalf("wrong code: %d", r.StatusCode)
	}
	if r := b.post("/profile/2fa/enable", url.Values{"code": {e.pendingCode(dave.ID)}}); r.StatusCode != http.StatusOK {
		t.Fatalf("enable: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	u, _ := e.svc.Store.GetUser(ctx, dave.ID)
	if !u.TOTPEnabled || u.TOTPLastStep == 0 {
		t.Fatalf("after enable: enabled %t last step %d", u.TOTPEnabled, u.TOTPLastStep)
	}
	if n, _ := e.svc.Store.CountRecoveryCodes(ctx, dave.ID); n != 10 {
		t.Fatalf("recovery codes: %d", n)
	}
	// Reopened after it was enabled: the page shows it enabled, and keeps it.
	if r := b.get("/profile/2fa"); r.StatusCode != http.StatusOK {
		t.Fatalf("2FA page when enabled: %d", r.StatusCode)
	}
	if r := b.post("/profile/2fa/recovery", url.Values{"password": {testPassword}}); r.StatusCode != http.StatusOK {
		t.Fatalf("new recovery codes: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if n, _ := e.svc.Store.CountRecoveryCodes(ctx, dave.ID); n != 10 {
		t.Fatalf("recovery codes after renewal: %d", n)
	}
	if r := b.post("/profile/2fa/disable", url.Values{"password": {testPassword}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("disable: %d", r.StatusCode)
	}
	if u, _ := e.svc.Store.GetUser(ctx, dave.ID); u.TOTPEnabled || u.TOTPSecret != "" {
		t.Fatal("2FA still set after disable")
	}
	if n, _ := e.svc.Store.CountRecoveryCodes(ctx, dave.ID); n != 0 {
		t.Fatalf("recovery codes after disable: %d", n)
	}
}

// The set-up, started again while 2FA was enabled in another tab, does not
// turn it off with a new pending secret.
func TestTOTPPageKeepsEnrolmentMadeMeanwhile(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	dave := e.user("dave", rbac.RoleOperator)
	b := e.login("dave")
	if r := b.post("/profile/2fa/setup", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("set-up: %d", r.StatusCode)
	}
	pending, _ := e.svc.Store.GetUser(ctx, dave.ID)
	w := b.postDuringChange("/profile/2fa/setup", nil, func() {
		if _, err := e.svc.Store.EnableTOTP(ctx, dave.ID, pending.TOTPSecret, 1, nil, ""); err != nil {
			t.Fatal(err)
		}
	})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("2FA page over an enrolment: %d", w.Code)
	}
	if u, _ := e.svc.Store.GetUser(ctx, dave.ID); !u.TOTPEnabled || u.TOTPSecret != pending.TOTPSecret {
		t.Fatal("the enrolment made meanwhile was undone")
	}
}

// A group form opened before someone else changed the group's members
// joins and removes only the accounts the administrator checked or
// unchecked.
func TestStaleGroupFormKeepsOtherChanges(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	staff := e.group("staff")
	other := e.group("other")
	ann := e.user("ann", rbac.RoleUser, "staff")
	ben := e.user("ben", rbac.RoleUser, "staff", "other")
	cat := e.user("cat", rbac.RoleUser)
	admin := e.login("admin")
	shown := admin.shown("/groups/" + staff.ID)

	// Meanwhile ben leaves the group, keeping the other one.
	if err := e.svc.Store.SetUserGroups(ctx, ben.ID, []string{other.ID}); err != nil {
		t.Fatal(err)
	}
	// The stale form, with ann and ben checked as it showed them, checks cat.
	form := url.Values{"name": {"staff"}, "members": {ann.ID, ben.ID, cat.ID}, "shown": {shown}}
	if r := admin.post("/groups/"+staff.ID, form); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("stale form: %d", r.StatusCode)
	}
	members, _ := e.svc.Store.GroupMemberIDs(ctx, staff.ID)
	if want := []string{ann.ID, cat.ID}; !sameSet(members, want) {
		t.Fatalf("members %v, want %v", members, want)
	}
	if ids, _ := e.svc.Store.UserGroupIDs(ctx, ben.ID); len(ids) != 1 || ids[0] != other.ID {
		t.Fatalf("ben's groups: %v", ids)
	}

	// A field both changed is refused and named, and shown as it is now.
	shown = admin.shown("/groups/" + staff.ID)
	cur, _ := e.svc.Store.GetGroup(ctx, staff.ID)
	cur.Description = "theirs"
	if err := e.svc.Store.UpdateGroup(ctx, cur); err != nil {
		t.Fatal(err)
	}
	form = url.Values{"name": {"staff"}, "description": {"mine"}, "members": {ann.ID, cat.ID, ben.ID}, "shown": {shown}}
	r := admin.post("/groups/"+staff.ID, form)
	if r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "changed these fields while you were editing: Description.") {
		t.Fatalf("both changed: %d", r.StatusCode)
	}
	again := shownRe.FindStringSubmatch(r.Body)
	if again == nil || again[1] == shown || !strings.Contains(r.Body, `value="theirs"`) {
		t.Fatalf("refused form does not show the description as it is now: %v", again)
	}
	if members, _ := e.svc.Store.GroupMemberIDs(ctx, staff.ID); len(members) != 2 {
		t.Fatalf("refused form wrote members: %v", members)
	}
	// Sent again as it shows the fields now, it saves the other changes.
	if r := admin.post("/groups/"+staff.ID, url.Values{"name": {"staff"}, "description": {"theirs"}, "members": {ann.ID, cat.ID, ben.ID}, "shown": {again[1]}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("refused form sent again: %d", r.StatusCode)
	}
	if members, _ := e.svc.Store.GroupMemberIDs(ctx, staff.ID); !sameSet(members, []string{ann.ID, ben.ID, cat.ID}) {
		t.Fatalf("members after the second save: %v", members)
	}
	// Without the shown fields it is refused like a stale one.
	form.Del("shown")
	if r := admin.post("/groups/"+staff.ID, form); r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("form without shown fields: %d", r.StatusCode)
	}
	if g, _ := e.svc.Store.GetGroup(ctx, staff.ID); g.Description != "theirs" {
		t.Fatalf("description %q", g.Description)
	}
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

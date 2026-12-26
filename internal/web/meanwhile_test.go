package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// The entry about an account names the groups that it joined and left with this
// save, not those that somebody else had changed before.
func TestUserFormGroupsInAudit(t *testing.T) {
	e := newEnv(t)
	_, lab := e.group("dev"), e.group("lab")
	bob := e.user("bob", rbac.RoleUser, "dev")
	a, b := e.login("admin"), e.login("admin")
	page := "/users/" + bob.ID
	form := url.Values{"username": {"bob"}, "role": {rbac.RoleUser}, "groups": {lab.ID}, "shown": {a.shown(page)}}
	other := url.Values{"username": {"bob"}, "role": {rbac.RoleUser}, "groups": {lab.ID}, "shown": {b.shown(page)}}
	if r := b.post(page, other); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if d := lastAudit(t, e, "user.updated").Details; !strings.Contains(d, "groups added=[lab]; groups removed=[dev]") {
		t.Fatal(d)
	}
	// The same form, opened before, now changes nothing.
	if r := a.post(page, form); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if d := lastAudit(t, e, "user.updated").Details; strings.Contains(d, "added") || strings.Contains(d, "removed") {
		t.Errorf("a save that changed no group says %q", d)
	}
}

// A group that is deleted while accounts are imported into it.
func TestGroupDeletedDuringImport(t *testing.T) {
	e := newEnv(t)
	e.enableMail()
	ctx := context.Background()
	e.user("eve", rbac.RoleAdmin)
	a, b := e.login("admin"), e.login("eve")
	g := e.group("staff")
	csv := "username,email,groups\n"
	const n = 60
	for i := range n {
		csv += fmt.Sprintf("u%d,u%d@example.com,staff\n", i, i)
	}
	var wg sync.WaitGroup
	var r result
	wg.Go(func() { r = a.post("/users/import", url.Values{"access": {"invite"}, "csv": {csv}}) })
	for e.auditCount("user.created", "") < 5 {
		time.Sleep(time.Millisecond)
	}
	if r := b.post("/groups/"+g.ID+"/delete", nil); r.StatusCode != http.StatusSeeOther {
		t.Errorf("delete: %d", r.StatusCode)
	}
	wg.Wait()
	us, _ := e.svc.Store.ListUsers(ctx)
	in := 0
	for _, u := range us {
		if ids, _ := e.svc.Store.UserGroupIDs(ctx, u.ID); len(ids) > 0 {
			in++
		}
	}
	said := strings.Count(r.Body, `<span class="tag">staff</span>`)
	entries, _, _ := e.svc.Store.ListAudit(ctx, store.AuditFilter{Actions: []string{"user.created"}}, 500, 0)
	groups := 0
	for _, x := range entries {
		if strings.Contains(x.Details, "groups=[staff]") {
			groups++
		}
	}
	t.Logf("%d: %d accounts, %d in a group, page says %d, entries %d say so", r.StatusCode, len(us)-2, in, said, groups)
	if r.StatusCode != http.StatusOK || len(us)-2 != n {
		t.Fatalf("%d, %d accounts", r.StatusCode, len(us)-2)
	}
	if in != 0 {
		t.Errorf("%d accounts are members of a deleted group", in)
	}
	if groups == n || said != groups || strings.Count(r.Body, "Not in staff: deleted meanwhile.") != n-groups {
		t.Errorf("%d joined it before; the page says %d", groups, said)
	}
}

// An account that changes only its language, on a page opened before an
// administrator changed its display name, keeps that name: "a user's own
// changes write only what they change" (README).
func TestProfileKeepsAdministratorsName(t *testing.T) {
	e := newEnv(t)
	bob := e.user("bob", rbac.RoleUser)
	a, b := e.login("admin"), e.login("bob")
	page := "/users/" + bob.ID
	mine := formOf(b.get("/profile").Body, "/profile")
	theirs := formOf(a.get(page).Body, page)
	mine.Del("csrf_token")
	theirs.Del("csrf_token")
	theirs.Set("display_name", "Bob (contractor)")
	if r := a.post(page, theirs); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	mine.Set("language", "de")
	if r := b.post("/profile", mine); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if u := e.fresh("bob"); u.DisplayName != "Bob (contractor)" {
		t.Errorf("the name is %q again; the audit log says %q", u.DisplayName, lastAudit(t, e, "profile.updated").Details)
	}
}

// A location that is deleted while its form is saved is not found; that is
// no error of the server.
func TestLocationDeletedDuringSave(t *testing.T) {
	e := mainEnv(t)
	e.user("eve", rbac.RoleAdmin)
	a, b := e.login("admin"), e.login("eve")
	answers := map[int]int{}
	for i := range 25 {
		name := fmt.Sprintf("fra%d", i)
		if r := a.post("/locations", url.Values{"name": {name}, "enabled": {"on"}, "endpoint": {"fra.example.com"}, "listen_port": {"51820"}, "firewall_backend": {"auto"}}); r.StatusCode != http.StatusSeeOther {
			t.Fatal(r.StatusCode)
		}
		page := "/locations/" + e.location(name).ID
		v := formOf(a.get(page).Body, page)
		v.Set("endpoint", "other.example.com")
		v.Del("csrf_token")
		var wg sync.WaitGroup
		var saved result
		wg.Go(func() { saved = a.post(page, v) })
		wg.Go(func() { b.post(page+"/delete", nil) })
		wg.Wait()
		answers[saved.StatusCode]++
	}
	if answers[http.StatusInternalServerError] > 0 {
		t.Errorf("answers: %v", answers)
	}
}

// The same for the language, which the user changed in another tab, and the
// address: one that an administrator changed since the page was opened is
// neither put back nor does the page ask for a password. A new one that the
// user enters there is refused, as the page did not show the current one.
func TestProfileKeepsAddressAndLanguage(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	bob := e.user("bob", rbac.RoleUser)
	a, b := e.login("admin"), e.login("bob")
	page := "/users/" + bob.ID
	stale := func() url.Values {
		v := formOf(b.get("/profile").Body, "/profile")
		v.Del("csrf_token")
		return v
	}
	name, address := stale(), stale()
	other := stale()
	other.Set("language", "fr")
	if r := b.post("/profile", other); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	theirs := formOf(a.get(page).Body, page)
	theirs.Del("csrf_token")
	theirs.Set("email", "robert@example.com")
	theirs.Set("email_verified", "on")
	if r := a.post(page, theirs); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	name.Set("display_name", "Bob")
	if r := b.post("/profile", name); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("%d %s", r.StatusCode, r.Body)
	}
	if d := lastAudit(t, e, "profile.updated").Details; strings.Contains(d, "email") || strings.Contains(d, "language") || !strings.Contains(d, "display_name") {
		t.Errorf("the audit log says %q", d)
	}
	address.Set("email", "bobby@example.com")
	address.Set("password", testPassword)
	if r := b.post("/profile", address); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "Le compte a été modifié pendant") {
		t.Errorf("a new address: %d", r.StatusCode)
	}
	// What the page is said to have shown gives nobody an address without
	// the password.
	forged := stale()
	forged.Set("email", "bobby@example.com")
	forged.Set("shown", encodeShown(profileFields{DisplayName: "Bob", Email: "bobby@example.com", Language: "fr"}))
	if r := b.post("/profile", forged); r.StatusCode != http.StatusSeeOther {
		t.Errorf("%d", r.StatusCode)
	}
	forged.Set("shown", encodeShown(profileFields{Email: "x@example.com"}))
	if r := b.post("/profile", forged); r.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("without a password: %d", r.StatusCode)
	}
	forged.Set("shown", "x")
	if r := b.post("/profile", forged); r.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("not from the page: %d", r.StatusCode)
	}
	u, err := e.svc.Store.GetUser(ctx, bob.ID)
	if err != nil || u.Email != "robert@example.com" || !u.EmailVerified || u.Language != "fr" || u.DisplayName != "Bob" {
		t.Errorf("%+v, %v", u, err)
	}
}

// A new account is in those of its groups that exist, and the audit log names
// no other.
func TestNewAccountWithDeletedGroup(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.login("admin")
	dev, lab := e.group("dev"), e.group("lab")
	if _, err := e.svc.Store.DeleteGroup(ctx, lab.ID); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"username": {"zoe"}, "role": {rbac.RoleUser}, "generate_password": {"on"}, "groups": {lab.ID, dev.ID, dev.ID}}
	if r := a.post("/users", form); r.StatusCode != http.StatusOK && r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatal(r.StatusCode)
	}
	u, err := e.svc.Store.GetUserByUsername(ctx, "zoe")
	if err != nil {
		t.Fatal(err)
	}
	ids, err := e.svc.Store.UserGroupIDs(ctx, u.ID)
	if d := lastAudit(t, e, "user.created").Details; err != nil || len(ids) != 1 || ids[0] != dev.ID || !strings.Contains(d, "groups=[dev]") {
		t.Errorf("%v, %v; %q", ids, err, d)
	}
}

package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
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
	const n = 60
	// On one processor the deletion can come when all are in it already.
	for try := range 8 {
		name := fmt.Sprintf("staff%d", try)
		g := e.group(name)
		csv := "username,email,groups\n"
		for i := range n {
			csv += fmt.Sprintf("u%d-%d,u%d-%d@example.com,%s\n", try, i, try, i, name)
		}
		before := e.auditCount("user.created", "")
		var r result
		done := make(chan struct{})
		go func() {
			defer close(done)
			r = a.post("/users/import", url.Values{"access": {"invite"}, "csv": {csv}})
		}()
		for ended := false; !ended && e.auditCount("user.created", "") < before+5; {
			select {
			case <-done:
				ended = true
			case <-time.After(time.Millisecond):
			}
		}
		if r := b.post("/groups/"+g.ID+"/delete", nil); r.StatusCode != http.StatusSeeOther {
			t.Errorf("delete: %d", r.StatusCode)
		}
		<-done
		us, _ := e.svc.Store.ListUsers(ctx)
		made := 0
		for _, u := range us {
			if !strings.HasPrefix(u.Username, fmt.Sprintf("u%d-", try)) {
				continue
			}
			made++
			if ids, err := e.svc.Store.UserGroupIDs(ctx, u.ID); err != nil || len(ids) > 0 {
				t.Errorf("%s is a member of a deleted group: %v (%v)", u.Username, ids, err)
			}
		}
		if r.StatusCode != http.StatusOK || made != n {
			t.Fatalf("%d, %d accounts", r.StatusCode, made)
		}
		said := strings.Count(r.Body, `<span class="tag">`+name+`</span>`)
		entries, _, _ := e.svc.Store.ListAudit(ctx, store.AuditFilter{Actions: []string{"user.created"}}, 1000, 0)
		groups := 0
		for _, x := range entries {
			if strings.Contains(x.Details, "groups=["+name+"]") {
				groups++
			}
		}
		if said != groups || strings.Count(r.Body, "Not in "+name+": deleted meanwhile.") != n-groups {
			t.Errorf("%d joined it before; the page says %d", groups, said)
		}
		if groups < n {
			return
		}
	}
	t.Error("no group was deleted while its members were imported")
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

// deleting calls f while somebody deletes g: f can still read it, but by the
// time that it writes, g is gone.
func (e *env) deleting(g *store.Group, f func()) {
	e.t.Helper()
	commit := storetest.Uncommitted(e.t, e.svc.Store, "UPDATE schema_migrations SET version = 1 WHERE version = 1", // as Store.lockedTx
		"DELETE FROM group_members WHERE group_id = '"+g.ID+"'", "DELETE FROM app_groups WHERE id = '"+g.ID+"'")
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
		e.t.Error("it did not wait")
	case <-time.After(300 * time.Millisecond):
	}
	commit()
	<-done
}

// The entries about a new account name the groups that it is in, not one that
// was deleted while it was made.
func TestGroupDeletedWhileAnAccountIsMade(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.login("admin")
	dev, lab, ops := e.group("dev"), e.group("lab"), e.group("ops")
	in := func(name string) []string {
		t.Helper()
		u, err := e.svc.Store.GetUserByUsername(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		ids, err := e.svc.Store.UserGroupIDs(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		return ids
	}
	e.deleting(lab, func() {
		if r := a.post("/users", url.Values{"username": {"zoe"}, "role": {rbac.RoleUser}, "generate_password": {"on"}, "groups": {lab.ID, dev.ID}}); r.StatusCode != http.StatusOK {
			t.Errorf("%d", r.StatusCode)
		}
	})
	if ids, d := in("zoe"), lastAudit(t, e, "user.created").Details; len(ids) != 1 || ids[0] != dev.ID || d != "role=user; groups=[dev]" {
		t.Errorf("zoe: %v, %q", ids, d)
	}

	p := ssoProvider()
	p.Cfg.AutoCreate, p.Cfg.SyncOnLogin = true, true
	p.Cfg.GroupMappings = []config.ClaimMapping{{Claim: "ops", Value: "ops"}, {Claim: "dev", Value: "dev"}}
	signIn := func(names ...string) func() {
		return func() {
			if _, err := e.srv.resolveSSOUser(httptest.NewRequest("GET", "/auth/corp/callback", nil), p, ssoIdentity("sue@example.test"),
				auth.Decision{Allowed: true, Role: rbac.RoleUser, GroupNames: names}); err != nil {
				t.Error(err)
			}
		}
	}
	e.deleting(ops, signIn("ops", "dev"))
	d := lastAudit(t, e, "user.groups_synced")
	if ids := in(d.Target); len(ids) != 1 || ids[0] != dev.ID || d.Details != "groups added=[dev]" {
		t.Errorf("sue: %v, %q", ids, d.Details)
	}
	// The same at a later sign-in.
	qa, web := e.group("qa"), e.group("web")
	e.deleting(qa, signIn("qa", "web", "dev"))
	d = lastAudit(t, e, "user.groups_synced")
	if ids := in(d.Target); len(ids) != 2 || !slices.Contains(ids, web.ID) || d.Details != "groups added=[web]" {
		t.Errorf("sue again: %v, %q", ids, d.Details)
	}
}

// What somebody deletes while it is used is not found; that is no error of
// the server.
func TestDeletedWhileUsed(t *testing.T) {
	e := mainEnv(t)
	e.noLimits()
	e.user("eve", rbac.RoleAdmin)
	a, b := e.login("admin"), e.login("eve")
	answers := map[string]map[int]int{}
	both := func(what string, use, del func() result) {
		var wg sync.WaitGroup
		var r result
		wg.Go(func() { r = use() })
		wg.Go(func() { del() })
		wg.Wait()
		if answers[what] == nil {
			answers[what] = map[int]int{}
		}
		answers[what][r.StatusCode]++
	}
	location := func(name string) string {
		if r := a.post("/locations", url.Values{"name": {name}, "enabled": {"on"}, "endpoint": {"fra.example.com"}, "listen_port": {"51820"}, "firewall_backend": {"auto"}}); r.StatusCode != http.StatusSeeOther {
			t.Fatal(r.StatusCode)
		}
		return "/locations/" + e.location(name).ID
	}
	for i := range 12 {
		l := location(fmt.Sprintf("twice%d", i))
		both("location deleted twice", func() result { return a.post(l+"/delete", nil) }, func() result { return b.post(l+"/delete", nil) })
		l = location(fmt.Sprintf("token%d", i))
		both("join token", func() result { return a.post(l+"/token", nil) }, func() result { return b.post(l+"/delete", nil) })
		g := e.group(fmt.Sprintf("g%d", i))
		c := "/clients/" + e.client(fmt.Sprintf("c%d", i), g.ID, "").ID
		both("configuration", func() result { return a.get(c + "/config") }, func() result { return b.post("/groups/"+g.ID+"/delete", nil) })
		g = e.group(fmt.Sprintf("h%d", i))
		c = "/clients/" + e.client(fmt.Sprintf("d%d", i), g.ID, "").ID
		both("QR code", func() result { return a.get(c + "/qr.png") }, func() result { return b.post("/groups/"+g.ID+"/delete", nil) })
		u := e.user(fmt.Sprintf("u%d", i), rbac.RoleUser)
		own := e.login(u.Username)
		form := formOf(own.get("/profile").Body, "/profile")
		form.Set("language", "de")
		both("own profile", func() result { return own.post("/profile", form) }, func() result {
			return b.post("/users/"+u.ID+"/action", url.Values{"action": {"delete"}})
		})
	}
	for what, codes := range answers {
		if codes[http.StatusInternalServerError] > 0 {
			t.Errorf("%s: %v", what, codes)
		}
	}
	t.Log(answers)
}

// An entry that compares two lists names what is in both in the same way, also
// when it is deleted in between.
func TestNamesOfTwoListsAgree(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	g := e.group("staff")
	u := e.user("bob", rbac.RoleUser)
	x := &store.Resource{Name: "files", Rules: []string{"10.1.0.1"}}
	if err := e.svc.Store.CreateResource(ctx, x, nil); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/", nil)
	for want, c := range map[string]struct {
		label func([]string) []string
		id    string
		del   func() error
	}{
		"staff": {e.srv.auditGroups(r), g.ID, func() error { return nil }},
		"files": {e.srv.resourceNames(r), x.ID, func() error { _, _, err := e.svc.Store.DeleteResource(ctx, x.ID); return err }},
		"bob":   {e.srv.userLabels(r), u.ID, func() error { _, err := e.svc.Store.DeleteUser(ctx, u.ID); return err }},
	} {
		before := c.label([]string{c.id})
		if err := c.del(); err != nil {
			t.Fatal(err)
		}
		if after := c.label([]string{c.id}); len(before) != 1 || before[0] != want || !slices.Equal(before, after) {
			t.Errorf("%s: %v, then %v", want, before, after)
		}
	}
	label := e.srv.groupLabels(r)
	before := label([]string{"", g.ID})
	if _, err := e.svc.Store.DeleteGroup(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	if after := label([]string{"", g.ID}); len(before) != 2 || !slices.Equal(before, after) {
		t.Errorf("%v, then %v", before, after)
	}
}

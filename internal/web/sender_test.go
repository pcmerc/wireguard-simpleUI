package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// senderRequest is a request in b's session, as the session middleware
// leaves it.
func (b *browser) senderRequest() *http.Request {
	b.e.t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	u, _ := url.Parse(b.e.ts.URL)
	for _, c := range b.c.Jar.Cookies(u) {
		req.AddCookie(c)
	}
	rc := &reqCtx{}
	req = req.WithContext(context.WithValue(context.Background(), ctxKey{}, rc))
	b.e.srv.loadSession(httptest.NewRecorder(), req, rc)
	if rc.session == nil {
		b.e.t.Fatal("no session")
	}
	return req
}

// A request that writes many times may go on only while its session exists
// and its account is enabled, with the role and, for a role scoped by
// groups, the groups it was authorized with.
func TestSenderCheck(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	g, h := e.group("g"), e.group("h")
	e.user("op", rbac.RoleOperator, "g")
	e.user("ad", rbac.RoleAdmin)
	update := func(name string, change func(u *store.User)) func() {
		return func() {
			u, err := e.svc.Store.GetUser(ctx, e.users[name].ID)
			if err != nil {
				t.Fatal(err)
			}
			change(u)
			if err := e.svc.Store.UpdateUser(ctx, u); err != nil {
				t.Fatal(err)
			}
		}
	}
	groups := func(name string, ids ...string) func() {
		return func() {
			if err := e.svc.Store.SetUserGroups(ctx, e.users[name].ID, ids); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tc := range []struct {
		name, user string
		change     func()
		ok         bool
	}{
		{"unchanged", "op", func() {}, true},
		{"the same groups again", "op", groups("op", g.ID), true},
		{"an administrator's groups", "ad", groups("ad", h.ID), true},
		{"signed out", "op", func() {
			if err := e.svc.Store.DeleteUserSessions(ctx, e.users["op"].ID, ""); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"disabled", "op", update("op", func(u *store.User) { u.Disabled = true }), false},
		{"another role", "op", update("op", func(u *store.User) { u.Role = rbac.RoleViewer }), false},
		{"a group more", "op", groups("op", g.ID, h.ID), false},
		{"a group less", "op", groups("op"), false},
		{"deleted", "op", func() {
			if _, err := e.svc.Store.DeleteUser(ctx, e.users["op"].ID); err != nil {
				t.Fatal(err)
			}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reset := func() {
				role, ids := rbac.RoleOperator, []string{g.ID}
				if tc.user == "ad" {
					role, ids = rbac.RoleAdmin, nil
				}
				update(tc.user, func(u *store.User) { u.Disabled, u.Role = false, role })()
				groups(tc.user, ids...)()
			}
			reset()
			chk := e.srv.senderCheck(e.login(tc.user).senderRequest())
			if !chk.ok() {
				t.Fatal("refused before the change")
			}
			tc.change()
			if got := chk.ok(); got != tc.ok {
				t.Fatalf("after the change: %t, want %t", got, tc.ok)
			}
			if !tc.ok && tc.name != "deleted" {
				// Once stopped it stays stopped, whatever happens next.
				reset()
				if chk.ok() {
					t.Fatal("went on again")
				}
			}
		})
	}

	// A session past its absolute lifetime is not one.
	b := e.login("ad")
	req := b.senderRequest()
	chk := e.srv.senderCheck(req)
	sess := getRC(req).session
	if err := e.svc.Store.DeleteSession(ctx, sess.IDHash); err != nil {
		t.Fatal(err)
	}
	expired := *sess
	expired.ExpiresAt = time.Now().Unix() - 1
	if err := e.svc.Store.CreateSession(ctx, &expired, store.SessionFor{}); err != nil {
		t.Fatal(err)
	}
	if chk.ok() {
		t.Fatal("an expired session goes on")
	}
}

// A users import whose sender is disabled before it starts creates nothing,
// and one disabled while it runs stops after the row in progress.
func TestUsersImportStopsWhenSenderDisabled(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.svc.Cfg.Auth.Providers = []config.ProviderConfig{{ID: "corp", Type: "oidc", DisplayName: "Corp",
		IssuerURL: "https://idp.example.com", ClientID: "x", AllowedDomains: []string{"example.com"}, DefaultRole: "user"}}
	rogue := e.user("rogue", rbac.RoleAdmin)
	csv := func(prefix string, n int) string {
		var b strings.Builder
		b.WriteString("username,role\n")
		for i := range n {
			fmt.Fprintf(&b, "%s%03d,operator\n", prefix, i)
		}
		return b.String()
	}
	disable := e.disableAndDemote(rogue)
	enable := func() {
		u, _ := e.svc.Store.GetUser(ctx, rogue.ID)
		u.Role, u.Disabled = rbac.RoleAdmin, false
		if err := e.svc.Store.UpdateUser(ctx, u); err != nil {
			t.Fatal(err)
		}
	}

	base := e.userCount(t)
	w := e.login("rogue").postDuringChange("/users/import", url.Values{"access": {"sso"}, "create_client": {"on"}, "csv": {csv("pre", 20)}}, disable)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Fatalf("import by a disabled sender: %d %s", w.Code, w.Header().Get("Location"))
	}
	if n := e.userCount(t) - base; n != 0 {
		t.Fatalf("a disabled sender's import created %d accounts", n)
	}
	if e.auditCount("users.imported", "0 users") != 1 {
		t.Fatal("the stopped import was not recorded")
	}

	enable()
	br := e.login("rogue")
	ba := e.login("admin")
	base = e.userCount(t)
	done := make(chan result, 1)
	go func() {
		done <- br.post("/users/import", url.Values{"access": {"sso"}, "create_client": {"on"}, "csv": {csv("imp", importMaxRows)}})
	}()
	deadline := time.Now().Add(60 * time.Second)
	for e.userCount(t)-base < 10 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if r := ba.saveUser(rogue.ID, url.Values{"username": {"rogue"}, "display_name": {""}, "email": {""},
		"role": {rbac.RoleAdmin}, "disabled": {"on"}, "client_quota": {""}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("disable: %d", r.StatusCode)
	}
	at := e.userCount(t) - base
	r := <-done
	end := e.userCount(t) - base
	if at >= importMaxRows {
		t.Skip("the import ended before the sender was disabled")
	}
	if end > at+1 {
		t.Errorf("the import created %d accounts after its sender was disabled (%d before)", end-at, at)
	}
	if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/login" {
		t.Errorf("the stopped import answered %d %s", r.StatusCode, r.Header.Get("Location"))
	}
}

// A clients import stops in the same way, here when its sender signs out.
func TestClientsImportStopsWhenSenderSignsOut(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	count := func() int {
		cs, err := e.svc.Store.ListClients(ctx, store.ClientScope{All: true})
		if err != nil {
			t.Fatal(err)
		}
		return len(cs)
	}
	csv := func(prefix string, n int) string {
		var b strings.Builder
		b.WriteString("name\n")
		for i := range n {
			fmt.Fprintf(&b, "%s%03d\n", prefix, i)
		}
		return b.String()
	}
	b := e.login("admin")
	signOut := func() {
		if err := e.svc.Store.DeleteSession(ctx, getRCSession(t, b)); err != nil {
			t.Fatal(err)
		}
	}
	base := count()
	w := b.postDuringChange("/clients/import", url.Values{"csv": {csv("pre", 20)}}, signOut)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Fatalf("import after signing out: %d %s", w.Code, w.Header().Get("Location"))
	}
	if n := count() - base; n != 0 {
		t.Fatalf("an import whose sender signed out created %d clients", n)
	}

	b = e.login("admin")
	base = count()
	done := make(chan result, 1)
	go func() { done <- b.post("/clients/import", url.Values{"csv": {csv("imp", 250)}}) }()
	deadline := time.Now().Add(60 * time.Second)
	for count()-base < 10 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	signOut()
	at := count() - base
	r := <-done
	end := count() - base
	if at >= 250 {
		t.Skip("the import ended before the sender signed out")
	}
	if end > at+1 {
		t.Errorf("the import created %d clients after its sender signed out (%d before)", end-at, at)
	}
	if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/login" {
		t.Errorf("the stopped import answered %d %s", r.StatusCode, r.Header.Get("Location"))
	}
}

// getRCSession returns the token hash of b's session.
func getRCSession(t *testing.T, b *browser) string {
	t.Helper()
	u, _ := url.Parse(b.e.ts.URL)
	for _, c := range b.c.Jar.Cookies(u) {
		if c.Name == b.e.srv.cookieName("wgsui_session") {
			return secure.HashToken(c.Value)
		}
	}
	t.Fatal("no session cookie")
	return ""
}

// A bulk action of an operator who leaves the group meanwhile changes
// nothing more.
func TestBulkStopsWhenSenderLeavesGroup(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	g := e.group("g")
	op := e.user("op", rbac.RoleOperator, "g")
	form := url.Values{"action": {"disable"}}
	for i := range 5 {
		form.Add("ids", e.client(fmt.Sprintf("c%d", i), g.ID, "").ID)
	}
	leave := func() {
		if err := e.svc.Store.SetUserGroups(ctx, op.ID, nil); err != nil {
			t.Fatal(err)
		}
	}
	w := e.login("op").postDuringChange("/clients/bulk", form, leave)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Fatalf("bulk after leaving the group: %d %s", w.Code, w.Header().Get("Location"))
	}
	cs, err := e.svc.Store.ListClients(ctx, store.ClientScope{All: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		if !c.Enabled {
			t.Errorf("%s disabled by an operator no longer in its group", c.Name)
		}
	}
	if e.auditCount("client.bulk_disable", "0 clients") != 1 {
		t.Fatal("the stopped bulk action was not recorded, or with clients it left as they were")
	}
}

// A bulk action is recorded with the clients it changed, not with those
// that were selected but moved, or were gone, by the time it got to them.
func TestBulkRecordsWhatChanged(t *testing.T) {
	ctx := context.Background()
	for _, action := range []string{"disable", "delete"} {
		e := newEnv(t)
		g, other := e.group("g"), e.group("other")
		e.user("op", rbac.RoleOperator, "g")
		form := url.Values{"action": {action}}
		var cs []*store.Client
		for i := range 4 {
			c := e.client(fmt.Sprintf("c%d", i), g.ID, "")
			cs = append(cs, c)
			form.Add("ids", c.ID)
		}
		w := e.login("op").postDuringChange("/clients/bulk", form, func() {
			moved := e.reload(cs[1])
			version := store.ClientVersion(moved, nil)
			moved.GroupID = other.ID
			if err := e.svc.Store.UpdateClient(ctx, moved, version); err != nil {
				t.Fatal(err)
			}
			if err := e.svc.Store.DeleteClient(ctx, e.reload(cs[2])); err != nil {
				t.Fatal(err)
			}
		})
		if w.Code != http.StatusSeeOther {
			t.Fatalf("%s: %d", action, w.Code)
		}
		entries, _, err := e.svc.Store.ListAudit(ctx, store.AuditFilter{Query: "client.bulk_" + action}, 10, 0)
		if err != nil || len(entries) != 1 {
			t.Fatalf("%s: %d entries, %v", action, len(entries), err)
		}
		if en := entries[0]; en.Target != "2 clients" || !strings.HasSuffix(en.Details, "clients=[c0, c3]") || strings.Contains(en.Details, "c1") {
			t.Errorf("%s recorded as %q, %q", action, en.Target, en.Details)
		}
	}
}

// Deleting a client is recorded when the request deleted it, and one the
// database kept is reported as an error.
func TestClientDeleteRecorded(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin")
	c := e.client("x", "", "")
	undo := storetest.RefuseDeletes(t, e.svc.Store, "clients")
	r := admin.post("/clients/"+c.ID+"/delete", nil)
	undo()
	if n := e.auditCount("client.deleted", "x"); r.StatusCode != http.StatusInternalServerError || n != 0 {
		t.Errorf("not deleted: %d, %d entries", r.StatusCode, n)
	}
	r = admin.post("/clients/"+c.ID+"/delete", nil)
	if n := e.auditCount("client.deleted", "x"); r.StatusCode != http.StatusSeeOther || n != 1 {
		t.Errorf("deleted: %d, %d entries", r.StatusCode, n)
	}
}

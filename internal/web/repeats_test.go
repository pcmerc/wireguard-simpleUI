package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// What an open session can bring about as often as it likes, without changing
// anything, fills no audit log.
func TestRepeatsInAuditLog(t *testing.T) {
	e := passkeyEnv(t)
	b := e.login("admin")
	e.later()
	e.srv.mfa = auth.NewRateLimiterPer(6, time.Hour) // none more after 10 seconds, on a slow machine
	pass := url.Values{"passphrase": {"a-very-long-passphrase-1"}, "passphrase_confirm": {"a-very-long-passphrase-1"}, "password": {"x"}}
	for _, c := range []struct {
		what, action string
		most         int
		do           func()
	}{
		{"asked before a passkey is added", "reauth.required", 1, func() { b.begin("/profile/passkeys/begin") }},
		// What is checked is limited by itself; the rest once in all.
		{"a wrong password", "reauth.failed", mfaAttemptsPerHour + 1, func() { b.post("/reauth", url.Values{"password": {"x"}}) }},
		{"a passkey that is none", "reauth.failed", 0, func() { b.post("/reauth/passkey", url.Values{"credential": {"x"}}) }},
		{"a backup", "backup.download_failed", 1, func() { b.post("/backup", pass) }},
		{"the mail settings", "settings.smtp_failed", 1, func() { b.post("/settings/mail", url.Values{"password": {"x"}}) }},
		{"another address", "profile.email_change_failed", 1, func() { b.post("/profile", url.Values{"email": {"x@y.test"}, "password": {"x"}}) }},
	} {
		before := e.auditCount(c.action, "")
		for range 40 {
			c.do()
		}
		if n := e.auditCount(c.action, "") - before; n > c.most || c.most > 0 && n == 0 {
			t.Errorf("%s: %d entries for 40 requests, want at most %d", c.what, n, c.most)
		}
	}
	// How many there were is recorded when the server stops.
	e.srv.Close(context.Background())
	if d := lastAudit(t, e, "reauth.required"); d.Target != "admin" || !strings.HasPrefix(d.Details, "39 more in this session were not recorded since ") {
		t.Errorf("asked: %s %q", d.Target, d.Details)
	}
	if d := lastAudit(t, e, "reauth.failed"); d.Target != "admin" || !strings.Contains(d.Details, " more in this session were not recorded since ") {
		t.Errorf("refused: %s %q", d.Target, d.Details)
	}
}

// How many were left out is not lost when another session is asked first.
func TestLeftOutOfOtherSessions(t *testing.T) {
	e := newEnv(t)
	e.user("ann", rbac.RoleAdmin)
	a, b := e.login("admin"), e.login("ann")
	path := "/groups/" + e.group("g").ID + "/delete"
	at := time.Now().Add(time.Hour)
	e.srv.now = func() time.Time { return at }
	for range 50 {
		a.post(path, nil)
	}
	at = at.Add(reauthWindow + time.Second)
	b.post(path, nil)
	if n := e.auditCount("reauth.required", "admin"); n != 1 {
		t.Fatalf("%d entries for the first session", n)
	}
	all, _, err := e.svc.Store.ListAudit(context.Background(), store.AuditFilter{Query: "reauth.required"}, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range all {
		if x.Target == "admin" && !strings.HasPrefix(x.Details, "49 more in this session were not recorded since ") {
			t.Errorf("%q", x.Details)
		}
	}
	a.post(path, nil)
	if d := lastAudit(t, e, "reauth.required").Details; d != "" {
		t.Errorf("counted twice: %q", d)
	}
}

// Single sign-on gives a group by its name. One that does not exist, as after
// it was renamed, is made, but its clients reach nothing; and the groups that
// the account joins and leaves are recorded.
func TestSSOMakesRestrictedGroups(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	st := e.svc.Store
	old := e.group("Old")
	p := ssoProvider()
	p.Cfg.AutoCreate = true
	p.Cfg.GroupMappings = []config.ClaimMapping{{Claim: "support", Value: "Support"}}
	signIn := func(groups ...string) *store.User {
		t.Helper()
		u, err := e.srv.resolveSSOUser(httptest.NewRequest("GET", "/auth/corp/callback", nil), p, ssoIdentity("sue@example.test"),
			auth.Decision{Allowed: true, Role: rbac.RoleOperator, GroupNames: groups})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	u := signIn("Support")
	g, err := st.GetGroupByName(ctx, "Support")
	if err != nil {
		t.Fatal(err)
	}
	if a := e.access(g.ID); !a.Restricted || len(a.Resources) != 0 {
		t.Errorf("the new group's clients reach %+v", a)
	}
	if n := e.auditCount("group.created", "Support"); n != 1 {
		t.Errorf("%d entries for the new group", n)
	}
	if d := lastAudit(t, e, "user.groups_synced"); d.Target != u.Username || d.Details != "groups added=[Support]" {
		t.Errorf("joined: %s %q", d.Target, d.Details)
	}
	signIn("Support") // nothing changes
	if n := e.auditCount("user.groups_synced", ""); n != 1 {
		t.Errorf("%d entries", n)
	}
	signIn("Old", "Old")
	if d := lastAudit(t, e, "user.groups_synced"); d.Details != "groups added=[Old]; groups removed=[Support]" {
		t.Errorf("another one: %q", d.Details)
	}
	if ids, err := st.UserGroupIDs(ctx, u.ID); err != nil || len(ids) != 1 || ids[0] != old.ID {
		t.Errorf("groups %v, %v", ids, err)
	}
	if a := e.access(old.ID); a.Restricted {
		t.Error("a group that exists was changed")
	}
}

// A client form that is refused, because the group or the owner that was
// chosen is gone, does not offer "none" instead when it is shown again.
func TestFormKeepsChoiceThatIsGone(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	staff, other := e.group("staff"), e.group("other")
	zoe, max := e.user("zoe", rbac.RoleUser), e.user("max", rbac.RoleUser, "staff")
	e.user("olga", rbac.RoleOperator, "staff")
	c := e.client("laptop", staff.ID, zoe.ID)
	path := "/clients/" + c.ID
	twice := func(b *browser, v url.Values, field, want string) {
		t.Helper()
		for i := range 2 {
			r := b.post(path, v)
			if r.StatusCode != http.StatusUnprocessableEntity {
				t.Fatalf("%s, save %d: %d %s", field, i+1, r.StatusCode, r.Header.Get("Location"))
			}
			if v = sentAsShown(t, r.Body, path); v.Get(field) != want {
				t.Errorf("%s, save %d: shown again with %q, want %q", field, i+1, v.Get(field), want)
			}
		}
		if now := e.reload(c); now.GroupID != staff.ID || now.OwnerID != zoe.ID {
			t.Errorf("the client changed: group %q, owner %q", now.GroupID, now.OwnerID)
		}
	}

	b := e.login("olga")
	v := sentAsShown(t, b.get(path+"/edit").Body, path)
	v.Set("owner_id", max.ID)
	if err := e.svc.Store.SetUserGroups(ctx, max.ID, nil); err != nil {
		t.Fatal(err)
	}
	twice(b, v, "owner_id", max.ID)

	a := e.login("admin")
	v = sentAsShown(t, a.get(path+"/edit").Body, path)
	v.Set("group_id", other.ID)
	if _, err := e.svc.DeleteGroup(ctx, other.ID); err != nil {
		t.Fatal(err)
	}
	twice(a, v, "group_id", other.ID)
	if strings.Contains(a.get(path+"/edit").Body, "No longer available") {
		t.Error("the form says that a choice is gone when none is")
	}
}

package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

var sessionRefRe = regexp.MustCompile(`name="session" value="([0-9a-f]+)"`)

func (e *env) sessions(name string) []*store.Session {
	e.t.Helper()
	list, err := e.svc.Store.ListSessions(context.Background(), e.users[name].ID, time.Now().Unix(), 0)
	if err != nil {
		e.t.Fatal(err)
	}
	return list
}

func lastAudit(t *testing.T, e *env, action string) *store.AuditEntry {
	t.Helper()
	list, _, err := e.svc.Store.ListAudit(context.Background(), store.AuditFilter{Query: action}, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) == 0 {
		return nil
	}
	return list[0]
}

// Users see where they are signed in and end one session, or all others;
// the session they do it from stays.
func TestOwnSessions(t *testing.T) {
	e := newEnv(t)
	e.user("bob", rbac.RoleUser)
	here, there, third := e.login("bob"), e.login("bob"), e.login("bob")
	body := here.get("/profile").Body
	refs := sessionRefRe.FindAllStringSubmatch(body, -1)
	if len(refs) != 2 {
		t.Fatalf("the profile offers to end %d sessions, want the 2 others", len(refs))
	}
	for _, ss := range e.sessions("bob") {
		if strings.Contains(body, ss.IDHash) {
			t.Error("the page holds the stored hash of a session token")
		}
	}
	res := here.post("/profile/sessions", url.Values{"session": {refs[0][1]}})
	if res.StatusCode != http.StatusSeeOther || !strings.Contains(res.Header.Get("Location"), "flash.session_ended") {
		t.Fatalf("ending a session: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if n := len(e.sessions("bob")); n != 2 {
		t.Fatalf("%d sessions left, want 2", n)
	}
	if a := lastAudit(t, e, "user.session_ended"); a == nil || a.Actor != "bob" || a.Target != "bob" {
		t.Errorf("not recorded: %+v", a)
	}
	if here.get("/profile").StatusCode != http.StatusOK {
		t.Error("the session in use ended")
	}
	if a, b := there.get("/profile").StatusCode, third.get("/profile").StatusCode; (a == http.StatusOK) == (b == http.StatusOK) {
		t.Errorf("of the two others exactly one must have ended: %d and %d", a, b)
	}
	// Again: it is gone.
	if res := here.post("/profile/sessions", url.Values{"session": {refs[0][1]}}); !strings.Contains(res.Header.Get("Location"), "flash.err_session_gone") {
		t.Errorf("ending an ended session: %s", res.Header.Get("Location"))
	}
	if res := here.post("/profile/sessions", url.Values{"all": {"1"}}); !strings.Contains(res.Header.Get("Location"), "flash.sessions_revoked") {
		t.Errorf("ending all others: %s", res.Header.Get("Location"))
	}
	if n := len(e.sessions("bob")); n != 1 || here.get("/profile").StatusCode != http.StatusOK {
		t.Errorf("%d sessions left, want this one", n)
	}
}

// A session is ended only by its own user or an administrator, only on the
// page of the account it belongs to, and never the one of the request.
func TestSessionScope(t *testing.T) {
	e := newEnv(t)
	e.group("ops")
	e.user("bob", rbac.RoleUser)
	e.user("eve", rbac.RoleUser)
	e.user("op", rbac.RoleOperator, "ops")
	bob, eve, op, admin := e.login("bob"), e.login("eve"), e.login("op"), e.login("admin")
	bobRef, adminRef := sessionRef(e.sessions("bob")[0].IDHash), sessionRef(e.sessions("admin")[0].IDHash)

	for _, v := range []url.Values{{"session": {bobRef}}, {"session": {e.sessions("bob")[0].IDHash}}, {"session": {""}}, {}} {
		if res := eve.post("/profile/sessions", v); !strings.Contains(res.Header.Get("Location"), "flash.err_session_gone") {
			t.Errorf("%v: %d %s", v, res.StatusCode, res.Header.Get("Location"))
		}
	}
	bobPage := "/users/" + e.users["bob"].ID + "/action"
	for name, b := range map[string]*browser{"another user": eve, "an operator": op} {
		if res := b.post(bobPage, url.Values{"action": {"end_session"}, "session": {bobRef}}); res.StatusCode != http.StatusForbidden && res.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", name, res.StatusCode)
		}
	}
	// The administrator's own session, on another account's page and on
	// their own.
	for _, id := range []string{e.users["bob"].ID, e.users["admin"].ID} {
		if res := admin.post("/users/"+id+"/action", url.Values{"action": {"end_session"}, "session": {adminRef}}); !strings.Contains(res.Header.Get("Location"), "flash.err_session_gone") {
			t.Errorf("own session: %s", res.Header.Get("Location"))
		}
	}
	if res := admin.post("/profile/sessions", url.Values{"session": {adminRef}}); !strings.Contains(res.Header.Get("Location"), "flash.err_session_gone") {
		t.Errorf("own session on the profile: %s", res.Header.Get("Location"))
	}
	if bob.get("/profile").StatusCode != http.StatusOK || admin.get("/profile").StatusCode != http.StatusOK {
		t.Fatal("a session ended that nobody may end")
	}
	if page := admin.get("/users/" + e.users["bob"].ID).Body; !strings.Contains(page, bobRef) {
		t.Fatal("the user page does not list the session")
	}
	if res := admin.post(bobPage, url.Values{"action": {"end_session"}, "session": {bobRef}}); !strings.Contains(res.Header.Get("Location"), "flash.session_ended") {
		t.Fatalf("an administrator: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if bob.get("/profile").StatusCode == http.StatusOK {
		t.Error("the session goes on")
	}
	if a := lastAudit(t, e, "user.session_ended"); a == nil || a.Actor != "admin" || a.Target != "bob" {
		t.Errorf("not recorded: %+v", a)
	}
}

// Half-authenticated, expired and idle sessions are not listed.
func TestSessionsListed(t *testing.T) {
	e := newEnv(t)
	bob := e.user("bob", rbac.RoleUser)
	now := time.Now().Unix()
	idle := int64(e.svc.Cfg.Session.IdleTimeout / time.Second)
	for id, ss := range map[string]store.Session{
		"good":    {CreatedAt: now - 100, LastSeen: now - 10, ExpiresAt: now + 100},
		"pending": {MFAPending: true, CreatedAt: now, LastSeen: now, ExpiresAt: now + 100},
		"expired": {CreatedAt: now - 100, LastSeen: now, ExpiresAt: now - 1},
		"idle":    {CreatedAt: now - 9999, LastSeen: now - idle - 5, ExpiresAt: now + 100},
	} {
		ss.IDHash, ss.UserID, ss.UserAgent = id, bob.ID, "agent-"+id
		if err := e.svc.Store.CreateSession(context.Background(), &ss, store.SessionFor{PasswordHash: bob.PasswordHash}); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
	}
	page := e.login("admin").get("/users/" + bob.ID).Body
	if refs := sessionRefRe.FindAllStringSubmatch(page, -1); len(refs) != 1 || refs[0][1] != sessionRef("good") || !strings.Contains(page, "agent-good") {
		t.Errorf("listed %v, want only the active one", refs)
	}
}

func TestDescribeAgent(t *testing.T) {
	for ua, want := range map[string][2]string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0":              {"Edge", "Windows"},
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36":                            {"Chrome", "Windows"},
		"Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0":                                                                     {"Firefox", "Linux"},
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15":                      {"Safari", "macOS"},
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/140.0 Mobile/15E148 Safari/604.1":     {"Chrome", "iPhone"},
		"Mozilla/5.0 (Linux; Android 14; SM-S901B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/25.0 Chrome/121.0.0.0 Mobile Safari/537.36": {"Samsung Internet", "Android"},
		"curl/8.5.0": {"", ""},
		"":           {"", ""},
	} {
		if b, o := describeAgent(ua); b != want[0] || o != want[1] {
			t.Errorf("%q: %q on %q, want %v", ua, b, o, want)
		}
	}
}

// What was made while the clock of the server was ahead ends when it is put
// right: its limits would only hold from then on.
func TestClockWasAhead(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	u := e.user("us", rbac.RoleUser)
	c := e.client("laptop", "", u.ID)
	admin, b, still := e.login("admin"), e.login("us"), e.login("us")
	if r := admin.post("/clients/"+c.ID+"/otl", nil); r.StatusCode != http.StatusOK {
		t.Fatal(r.StatusCode)
	}
	links := func(want int) {
		t.Helper()
		if n, err := e.svc.Store.CountActiveOneTimeLinks(ctx, c.ID, time.Now().Unix()); err != nil || n != want {
			t.Error(n, err)
		}
	}
	links(1)
	ahead := func(table string, by time.Duration, columns ...string) {
		t.Helper()
		for _, col := range columns {
			storetest.Exec(t, e.svc.Store, fmt.Sprintf("UPDATE %s SET %s = %s + %d", table, col, col, int(by.Seconds())))
		}
	}
	ahead("sessions", 2*time.Minute, "created_at", "last_seen", "expires_at")
	if r := still.get("/profile"); r.StatusCode != http.StatusOK {
		t.Error("clocks can differ a little", r.StatusCode)
	}
	year := 365 * 24 * time.Hour
	ahead("one_time_links", year, "created_at", "expires_at")
	links(0)
	ahead("sessions", year, "created_at", "last_seen", "expires_at")
	if r := b.get("/profile"); r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), "/login") {
		t.Error("still signed in", r.StatusCode)
	}
	now := time.Now()
	if ss, err := e.svc.Store.ListSessions(ctx, u.ID, now.Unix(), 0); err != nil || len(ss) != 0 {
		t.Error(ss, err)
	}
	if err := e.svc.Store.PurgeSessions(ctx, now.Unix(), 0); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{u.ID, e.users["admin"].ID} {
		if ss, err := e.svc.Store.ListSessions(ctx, id, now.Add(year).Unix(), 0); err != nil || len(ss) != 0 {
			t.Error("still there", ss, err)
		}
	}
	// An account is locked for an hour at most.
	for until, locked := range map[int64]bool{now.Add(59 * time.Minute).Unix(): true, now.Add(year).Unix(): false} {
		storetest.Exec(t, e.svc.Store, fmt.Sprintf("UPDATE app_users SET locked_until = %d WHERE username = 'us'", until))
		if names, _, err := e.svc.Store.LockedUsernames(ctx, now.Unix(), 5); err != nil || (len(names) == 1) != (locked) {
			t.Error(until, names, err)
		}
		if body := e.login("admin").get("/users/" + u.ID).Body; strings.Contains(body, `value="unlock"`) != locked {
			t.Error("shown otherwise", until)
		}
		x := e.anon()
		x.get("/login")
		if r := x.post("/login", url.Values{"username": {"us"}, "password": {testPassword}}); (r.StatusCode != http.StatusSeeOther) != locked {
			t.Error(until, r.StatusCode)
		}
	}
}

// A copy of the cookie of the session in which a new password is set is
// worthless afterwards, and the session itself goes on.
func TestNewPasswordRenewsSession(t *testing.T) {
	e := newEnv(t)
	base, _ := url.Parse(e.ts.URL)
	const next = "Another-Passw0rd-1"
	copyOf := func(b *browser) *browser {
		c := e.anon()
		c.c.Jar.SetCookies(base, b.c.Jar.Cookies(base))
		return c
	}
	works := func(b *browser) bool {
		r := b.get("/profile")
		return r.StatusCode < 400 && !strings.HasPrefix(r.Header.Get("Location"), "/login")
	}
	for name, change := range map[string]func(b *browser) result{
		"own password": func(b *browser) result {
			return b.post("/profile/password", url.Values{"current_password": {testPassword}, "new_password": {next}, "confirm_password": {next}})
		},
		"own reset": func(b *browser) result {
			return b.post("/users/"+e.users["admin"].ID+"/action", url.Values{"action": {"reset_password"}})
		},
	} {
		if err := e.svc.Store.SetPassword(t.Context(), e.users["admin"].ID, e.users["admin"].PasswordHash, false, "", ""); err != nil {
			t.Fatal(err)
		}
		b, other := e.login("admin"), e.login("admin")
		thief := copyOf(b)
		if !works(b) || !works(other) || !works(thief) {
			t.Fatalf("%s: a session does not work before", name)
		}
		before := b.senderRequest()
		if r := change(b); r.StatusCode >= 400 {
			t.Fatalf("%s: %d", name, r.StatusCode)
		}
		if !works(b) || works(other) || works(copyOf(thief)) {
			t.Errorf("%s: own session %v, another %v, the copy %v", name, works(b), works(other), works(copyOf(thief)))
		}
		was, is := getRC(before).session, getRC(b.senderRequest()).session
		if was.IDHash == is.IDHash || was.CreatedAt != is.CreatedAt || was.ExpiresAt != is.ExpiresAt || was.UserAgent != is.UserAgent {
			t.Errorf("%s: %+v became %+v", name, was, is)
		}
		if !e.srv.stepUp.get(was.IDHash).IsZero() || e.srv.stepUp.get(is.IDHash).IsZero() {
			t.Errorf("%s: the confirmation of the identity did not go along", name)
		}
		// An open page that asked with the cookie before does not take away
		// the new one.
		for _, path := range []string{"/dashboard/live", "/clients/x/stats.json", "/dashboard", "/login"} {
			if r := thief.get(path); strings.Contains(strings.Join(r.Header.Values("Set-Cookie"), " "), "wgsui_session=") {
				t.Errorf("%s: %s: %d %q", name, path, r.StatusCode, r.Header.Values("Set-Cookie"))
			}
		}
	}
}

// There is no new password without a new token for the session.
func TestNewPasswordWhileSessionCannotBeRenewed(t *testing.T) {
	e := newEnv(t)
	e.sqliteOnly()
	b := e.login("admin")
	const next = "Another-Passw0rd-1"
	id := getRC(b.senderRequest()).session.IDHash
	storetest.Exec(t, e.svc.Store, "CREATE TRIGGER fixed BEFORE UPDATE OF id_hash ON sessions BEGIN SELECT RAISE(ABORT, 'refused'); END")
	for path, form := range map[string]url.Values{
		"/profile/password":                         {"current_password": {testPassword}, "new_password": {next}, "confirm_password": {next}},
		"/users/" + e.users["admin"].ID + "/action": {"action": {"reset_password"}},
	} {
		if r := b.post(path, form); r.StatusCode != http.StatusInternalServerError || r.Header.Get("Set-Cookie") != "" {
			t.Errorf("%s: %d %q", path, r.StatusCode, r.Header.Get("Set-Cookie"))
		}
	}
	if u := e.fresh("admin"); u.PasswordHash != e.users["admin"].PasswordHash || u.MustChangePassword {
		t.Error("the password is another one")
	}
	if n := e.auditCount("password.changed", "admin") + e.auditCount("user.password_reset", "admin"); n != 0 {
		t.Errorf("%d changes recorded", n)
	}
	if got := getRC(b.senderRequest()).session.IDHash; got != id || b.get("/profile").StatusCode != http.StatusOK {
		t.Error("the session does not go on")
	}
}

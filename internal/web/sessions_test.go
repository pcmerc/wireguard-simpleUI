package web

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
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

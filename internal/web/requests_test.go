package web

import (
	"html"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// When the database cannot be read for a moment, nobody is signed out.
func TestDatabaseErrorKeepsSession(t *testing.T) {
	e := newEnv(t)
	b := e.login("admin")
	for _, table := range []string{"sessions", "app_users", "group_members"} {
		storetest.Exec(t, e.svc.Store, "ALTER TABLE "+table+" RENAME TO gone")
		r, out := b.get("/profile"), b.post("/logout", nil)
		storetest.Exec(t, e.svc.Store, "ALTER TABLE gone RENAME TO "+table)
		if out.StatusCode != http.StatusInternalServerError || out.Header.Get("Set-Cookie") != "" {
			t.Errorf("%s: seems signed out: %d %q", table, out.StatusCode, out.Header.Get("Set-Cookie"))
		}
		if r.StatusCode != http.StatusInternalServerError {
			t.Errorf("%s: %d %s", table, r.StatusCode, r.Header.Get("Location"))
		}
		if r := b.get("/profile"); r.StatusCode != http.StatusOK {
			t.Errorf("%s: %d %s afterwards", table, r.StatusCode, r.Header.Get("Location"))
		}
	}
	// A session that is gone is not kept, and its cookie is not in the way.
	storetest.Exec(t, e.svc.Store, "DELETE FROM sessions")
	if r := b.get("/profile"); r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), "/login") {
		t.Errorf("%d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if r := b.post("/login", url.Values{"username": {"admin"}, "password": {testPassword}}); r.StatusCode != http.StatusSeeOther || b.get("/profile").StatusCode != http.StatusOK {
		t.Errorf("signing in again: %d", r.StatusCode)
	}
}

// The secret of a link is not in the query of another page.
func TestLanguageOfLinkPages(t *testing.T) {
	e := newEnv(t)
	link, err := e.svc.CreateOneTimeLink(t.Context(), e.client("laptop", "", ""), false, e.users["admin"], "")
	if err != nil {
		t.Fatal(err)
	}
	b := e.anon()
	for _, path := range []string{"/l/" + link.Token, "/l/unknown", "/account/unknown"} {
		page := b.get(path)
		if !strings.Contains(page.Body, `href="`+path+`?lang=de"`) || strings.Contains(page.Body, "/lang?") {
			t.Errorf("%s: %s", path, page.Body)
		}
	}
	if r := b.get("/l/" + link.Token + "?lang=de"); r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/l/"+link.Token {
		t.Errorf("%d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if page := b.get("/l/" + link.Token); !strings.Contains(page.Body, `<html lang="de"`) {
		t.Error("not in German")
	}
	if page := b.get("/login"); !strings.Contains(page.Body, `href="/lang?l=fr&amp;next=%2Flogin"`) {
		t.Error(page.Body)
	}
	if r := b.get("/lang?l=fr&next=%2Flogin"); r.Header.Get("Location") != "/login" {
		t.Error(r.Header.Get("Location"))
	}
}

// PostgreSQL refuses such text, and nothing here has it.
func TestInvalidTextInAddress(t *testing.T) {
	e := newEnv(t)
	b := e.login("admin")
	for _, path := range []string{"/activity?q=%00", "/activity?client=%ff%fe", "/activity?client=%00&x=%zz", "/clients/%00", "/clients?%00=1"} {
		if r := b.get(path); r.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d", path, r.StatusCode)
		}
	}
	if r := b.get("/activity?q=%C3%BC%20x"); r.StatusCode != http.StatusOK {
		t.Errorf("%d", r.StatusCode)
	}
}

// The same goes for what a form sends, such as the ID of a choice.
func TestInvalidTextInForms(t *testing.T) {
	e := newEnv(t)
	b := e.login("admin")
	c := e.client("laptop", "", "")
	for _, x := range []string{"\x00", "a\xff"} {
		for path, field := range map[string]string{"/unlock": "client", "/groups": "resources", "/resources": "groups", "/clients/" + c.ID + "/disable": "next"} {
			if r := b.post(path, url.Values{"name": {"x"}, "rules": {"10.1.1.1"}, field: {x}}); r.StatusCode != http.StatusBadRequest {
				t.Errorf("%s %s=%q: %d", path, field, x, r.StatusCode)
			}
		}
		a := e.anon()
		a.get("/login")
		if r := a.post("/login", url.Values{"username": {x}, "password": {"wrong"}}); r.StatusCode != http.StatusUnauthorized {
			t.Errorf("a sign-in as %q: %d", x, r.StatusCode)
		}
	}
	if !e.reload(c).Enabled {
		t.Error("the client was disabled")
	}
}

func TestNamesWithHiddenCharacters(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin")
	for name, want := range map[string]string{"phone\u202egpj.exe": "phonegpj.exe", "ad\u200bmin": "admin", "\u3164": "", "\u200b": ""} {
		r := admin.post("/groups", map[string][]string{"name": {name}, "client_quota": {""}})
		if want == "" {
			if r.StatusCode != http.StatusUnprocessableEntity {
				t.Errorf("%q: %d", name, r.StatusCode)
			}
		} else if _, err := e.svc.Store.GetGroupByName(t.Context(), want); r.StatusCode != http.StatusSeeOther || err != nil {
			t.Errorf("%q: %d, %v", name, r.StatusCode, err)
		}
	}
}

// A search is cut at a whole character: the links of the list have it.
func TestLongSearchInList(t *testing.T) {
	e := newEnv(t)
	b := e.login("admin")
	c := e.client("laptop", "", "")
	long := "a" + strings.Repeat("\u044f", 99)
	storetest.Exec(t, e.svc.Store, "UPDATE clients SET name = '"+long+"' WHERE id = '"+c.ID+"'")
	page := b.get("/clients?q=" + url.QueryEscape(long))
	links := regexp.MustCompile(`href="(/clients\?[^"]+)"`).FindAllStringSubmatch(page.Body, -1)
	if page.StatusCode != http.StatusOK || len(links) == 0 {
		t.Fatal(page.StatusCode, len(links))
	}
	for _, l := range links {
		if r := b.get(html.UnescapeString(l[1])); r.StatusCode != http.StatusOK {
			t.Errorf("%s: %d", l[1], r.StatusCode)
		}
	}
}

// The language links of a page that answers a form lead to a page.
func TestLanguageOfAnswers(t *testing.T) {
	e := passkeyEnv(t)
	b := e.login("admin")
	c := e.client("laptop", "", "")
	lang := regexp.MustCompile(`href="(/lang\?[^"]*l=de[^"]*)"`)
	for path, want := range map[string]string{
		"/login/passkey":             "/login",
		"/reauth/passkey":            "/reauth",
		"/clients/bulk":              "/clients",
		"/clients/" + c.ID + "/none": "/clients/" + c.ID + "/none",
		"/clients/" + c.ID + "/otl":  "/clients/" + c.ID,
		"/resources/no-group":        "/resources",
		"/profile/2fa/enable":        "/profile/2fa",
		"/groups":                    "/groups",
	} {
		r := httptest.NewRequest(http.MethodPost, path, nil)
		if got := e.srv.pageOf(r); got != want {
			t.Errorf("%s belongs to %s, want %s", path, got, want)
		}
	}
	a := e.anon()
	a.get("/login")
	m := lang.FindStringSubmatch(a.post("/login/passkey", url.Values{"credential": {"{}"}}).Body)
	if m == nil {
		t.Fatal("no language links")
	}
	if r := b.get(a.get(html.UnescapeString(m[1])).Header.Get("Location")); r.StatusCode >= 400 {
		t.Errorf("%s: %d", m[1], r.StatusCode)
	}
}

// While the database cannot be read, nothing is said to be missing or wrong.
func TestUnreadableDatabase(t *testing.T) {
	e := newEnv(t)
	bob, g := e.user("bob", rbac.RoleUser), e.group("team")
	admin, a := e.login("admin"), e.anon()
	a.get("/login")
	tok, _, err := e.svc.IssueAccountToken(t.Context(), bob, store.TokenReset, "", time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	signIn := func() result { return a.post("/login", url.Values{"username": {"bob"}, "password": {testPassword}}) }
	for _, x := range []struct {
		table string
		f     func() result
	}{
		{"account_tokens", func() result { return a.get("/account/" + tok) }},
		{"app_groups", func() result { return admin.get("/groups/" + g.ID) }},
		{"app_users", signIn},
	} {
		storetest.Exec(t, e.svc.Store, "ALTER TABLE "+x.table+" RENAME TO gone")
		r := x.f()
		storetest.Exec(t, e.svc.Store, "ALTER TABLE gone RENAME TO "+x.table)
		if r.StatusCode != http.StatusInternalServerError {
			t.Errorf("%s: %d", x.table, r.StatusCode)
		}
	}
	if n := e.auditCount("login.failed", ""); n != 0 {
		t.Errorf("%d failed sign-ins are recorded", n)
	}
	if r := a.get("/account/" + tok); r.StatusCode != http.StatusOK {
		t.Errorf("the link: %d", r.StatusCode)
	}
	if r := signIn(); r.StatusCode != http.StatusSeeOther {
		t.Errorf("a sign-in: %d", r.StatusCode)
	}
}

// What was deleted while its form was sent is not found.
func TestDeletedMeanwhile(t *testing.T) {
	e := newEnv(t)
	b := e.login("admin")
	for range 5 {
		c, g := e.client("laptop", "", ""), e.group("team")
		v := url.Values{"name": {"x"}, "enabled": {"on"}, "version": {versionRe.FindStringSubmatch(b.get("/clients/" + c.ID + "/edit").Body)[1]}}
		var wg sync.WaitGroup
		var codes sync.Map
		send := func(path string, form url.Values) {
			wg.Go(func() { codes.Store(b.post(path, form).StatusCode, path) })
		}
		for range 4 {
			send("/clients/"+c.ID, maps.Clone(v))
			send("/groups/"+g.ID+"/delete", nil)
		}
		send("/clients/"+c.ID+"/delete", nil)
		wg.Wait()
		if path, ok := codes.Load(http.StatusInternalServerError); ok {
			t.Fatalf("%s fails", path)
		}
		if e.reload(c) != nil {
			t.Fatal("the client is back")
		}
	}
}

// Wrong and refused confirmations of new recovery codes and passwords are
// recorded.
func TestUnconfirmedIsRecorded(t *testing.T) {
	e := newEnv(t)
	u := e.user("bob", rbac.RoleUser)
	b := e.login("bob")
	b.post("/profile/2fa/setup", nil)
	ss, err := e.svc.Store.ListSessions(t.Context(), u.ID, time.Now().Unix(), 0)
	if err != nil || len(ss) != 1 {
		t.Fatal(len(ss), err)
	}
	if _, err := e.svc.Store.EnableTOTP(t.Context(), u.ID, e.fresh("bob").TOTPSecret, 1, nil, ss[0].IDHash); err != nil {
		t.Fatal(err)
	}
	wrong := 0
	for range 12 {
		if r := b.post("/profile/2fa/recovery", url.Values{"password": {"wrong"}}); strings.HasSuffix(r.Header.Get("Location"), errReauth) {
			wrong++
		}
	}
	// The refused ones that follow are one entry.
	if n := e.auditCount("2fa.recovery_failed", "bob"); wrong == 0 || n != wrong+1 {
		t.Errorf("%d entries about recovery codes for %d wrong passwords", n, wrong)
	}
	b.post("/profile/password", url.Values{"current_password": {"wrong"}, "new_password": {"New-Passw0rd-12345"}, "confirm_password": {"New-Passw0rd-12345"}})
	if d := lastAudit(t, e, "password.change_failed").Details; d != "too many attempts" {
		t.Errorf("a refused change of the password: %q", d)
	}
}

// What a request composes for its page is in the language of the page.
func TestLanguageOfRequestTexts(t *testing.T) {
	e := newEnv(t)
	a := e.login("admin")
	if r := a.get("/lang?l=de&next=%2F"); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if r := a.post("/alerts/channels", channelValues("ops", "slack", hookURL)); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("%d", r.StatusCode)
	}
	limit := e.user("limit", rbac.RoleUser)
	storetest.Exec(t, e.svc.Store, "UPDATE app_users SET client_quota = 1 WHERE username = 'limit'")
	e.client("one", "", limit.ID)
	b := e.login("limit")
	b.get("/lang?l=de&next=%2F")
	for what, c := range map[string]struct {
		r    result
		want string
	}{
		"a form":           {a.post("/backup", url.Values{"passphrase": {"x"}, "passphrase_confirm": {"x"}, "password": {testPassword}}), "Die Passphrase muss "},
		"a list of a form": {a.get("/resources/new"), "Clients ohne Gruppe"},
		"what failed":      {a.post("/alerts/channels/"+e.channels()[0].ID+"/test", nil), "Die Testnachricht wurde nicht zugestellt: "},
		"a limit":          {b.post("/clients", url.Values{"name": {"two"}, "enabled": {"on"}}), "Sie haben Ihr Limit von 1 Clients erreicht."},
	} {
		if !strings.Contains(c.r.Body, `lang="de"`) || !strings.Contains(c.r.Body, c.want) {
			t.Errorf("%s: %d, without %q", what, c.r.StatusCode, c.want)
		}
	}
}

// The audit log is in English, whatever language the administrator uses.
func TestAuditLogInEnglish(t *testing.T) {
	e := mainEnv(t)
	a := e.login("admin")
	a.get("/lang?l=de&next=%2F")
	staff := e.group("staff")
	form := func(groups ...string) url.Values {
		return url.Values{"name": {"berlin"}, "enabled": {"on"}, "endpoint": {"b.example.com"}, "listen_port": {"51820"}, "firewall_backend": {"auto"}, "groups": groups}
	}
	if r := a.post("/locations", form("", staff.ID)); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	l := e.location("berlin")
	for what, r := range map[string]result{
		"a location":      a.saveLocation(l.ID, form(staff.ID)),
		"the main server": a.saveLocation("main", url.Values{"enabled": {"on"}, "worker_offline_hours": {"24"}, "groups": {staff.ID}}),
		"a resource":      a.post("/resources", url.Values{"name": {"web"}, "rules": {"10.1.2.3"}, "groups": {""}}),
	} {
		if r.StatusCode != http.StatusSeeOther {
			t.Errorf("%s: %d", what, r.StatusCode)
		}
	}
	log, _, err := e.svc.Store.ListAudit(t.Context(), store.AuditFilter{}, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	named := 0
	for _, x := range log {
		if strings.Contains(x.Details, e.srv.i18n.T("en", "location.no_group")) {
			named++
		}
		if strings.Contains(x.Target+x.Details, e.srv.i18n.T("de", "location.no_group")) || strings.Contains(x.Target+x.Details, "Hauptserver") {
			t.Errorf("German: %+v", x)
		}
	}
	if named < 3 {
		t.Errorf("only %d entries name the clients without a group", named)
	}
}

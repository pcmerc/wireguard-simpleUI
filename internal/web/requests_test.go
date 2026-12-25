package web

import (
	"net/http"
	"strings"
	"testing"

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
	// A session that is gone is not kept.
	storetest.Exec(t, e.svc.Store, "DELETE FROM sessions")
	if r := b.get("/profile"); r.StatusCode != http.StatusSeeOther || !strings.Contains(r.Header.Get("Set-Cookie"), "wgsui_session=;") {
		t.Errorf("%d %q", r.StatusCode, r.Header.Get("Set-Cookie"))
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

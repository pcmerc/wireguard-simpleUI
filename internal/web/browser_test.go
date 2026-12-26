package web

import (
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// A form that says which state it was opened with must not get the values of an
// earlier one from the browser, when its page is opened again with Back: it
// would be saved with these, as if they had been entered just now.
func TestFormsAreNotRestored(t *testing.T) {
	files, err := filepath.Glob("../../web/templates/*.html")
	if err != nil || len(files) == 0 {
		t.Fatal(len(files), err)
	}
	n := 0
	for _, file := range files {
		page, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, form := range regexp.MustCompile(`(?s)<form.*?</form>`).FindAllString(string(page), -1) {
			if !strings.Contains(form, `name="version"`) && !strings.Contains(form, `name="shown"`) {
				continue
			}
			n++
			if tag, _, _ := strings.Cut(form, "\n"); !strings.Contains(tag, `autocomplete="off"`) {
				t.Errorf("%s: %s", filepath.Base(file), tag)
			}
		}
	}
	if n < 10 {
		t.Errorf("only %d forms", n)
	}
	// The ones that are only so for something that exists.
	e := newEnv(t)
	a, c := e.login("admin"), e.client("laptop", "", "")
	for path, want := range map[string]bool{"/clients/" + c.ID + "/edit": true, "/clients/new": false, "/groups/new": false} {
		if has := regexp.MustCompile(`<form[^>]+class="form form-wide"[^>]* autocomplete="off"`).MatchString(a.get(path).Body); has != want {
			t.Errorf("%s: %v", path, has)
		}
	}
}

// What is sent after the session ended is not done, and the page to sign in
// says so and leads back.
func TestSentAfterTheSessionEnded(t *testing.T) {
	e := newEnv(t)
	msg := func(key string) string { return htmlText(e.srv.i18n.T("en", key)) }
	a, c := e.login("admin"), e.client("laptop", "", "")
	storetest.Exec(t, e.svc.Store, "DELETE FROM sessions")
	for path, back := range map[string]string{
		"/clients/" + c.ID + "/delete": "/clients/" + c.ID,
		"/clients/" + c.ID:             "/clients/" + c.ID,
		"/clients/bulk":                "/clients",
		"/settings":                    "/settings",
		"/unlock":                      "/unlock",
		"/reauth":                      "/users/new",
	} {
		r := a.post(path, url.Values{"next": {"/users/new"}})
		to := r.Header.Get("Location")
		if r.StatusCode != http.StatusSeeOther || to != "/login?error=login.err_not_saved&next="+url.QueryEscape(back) {
			t.Errorf("%s: %d %s", path, r.StatusCode, to)
			continue
		}
		page := a.get(to).Body
		if !strings.Contains(page, `role="alert"><ul><li>`+msg("login.err_not_saved")) || !strings.Contains(page, `name="next" value="`+back+`"`) {
			t.Errorf("%s: %s", path, page)
		}
	}
	// A page that was only opened says nothing of the kind.
	if to := a.get("/clients?q=x").Header.Get("Location"); to != "/login?next="+url.QueryEscape("/clients?q=x") {
		t.Error(to)
	}
	if e.reload(c) == nil {
		t.Error("the client is gone")
	}
}

// Enter in a field of a form presses its first button: not one that does
// something else with what the form has.
func TestEnterSaves(t *testing.T) {
	e := newEnv(t)
	e.enableMail()
	page := e.login("admin").get("/settings").Body
	for _, id := range []string{`action="/settings"`, `action="/settings/mail"`} {
		_, form, _ := strings.Cut(page, `<form method="post" `+id)
		form, _, _ = strings.Cut(form, "</form>")
		if b := regexp.MustCompile(`<button[^>]*>`).FindString(form); b == "" || strings.Contains(b, "formaction") || !strings.Contains(b, `tabindex="-1"`) {
			t.Errorf("%s: %q", id, b)
		}
	}
	if !strings.Contains(page, `formaction="/settings/mail/test"`) {
		t.Error("no test email")
	}
}

// A click on a column or page of the list goes through the form of the filters
// (app.js), which has the order. Without JavaScript the links have all of it.
func TestListLinksAndFilters(t *testing.T) {
	e := newEnv(t)
	for i := range 11 {
		e.client("phone-"+strconv.Itoa(i), "", "")
	}
	page := e.login("admin").get("/clients?q=phone&status=enabled&per_page=10&sort=status&dir=asc").Body
	links := regexp.MustCompile(`<a [^>]*id="(?:sort|page)-[^>]*>`).FindAllString(page, -1)
	if len(links) != 7+2 {
		t.Errorf("%d links", len(links))
	}
	for _, a := range links {
		a = html.UnescapeString(a)
		_, href, _ := strings.Cut(a, ` href="/clients?`)
		href, _, _ = strings.Cut(href, `"`)
		_, list, _ := strings.Cut(a, `data-list="`)
		list, _, _ = strings.Cut(list, `"`)
		all, err := url.ParseQuery(href)
		part, err2 := url.ParseQuery(list)
		if err != nil || err2 != nil || len(part) == 0 {
			t.Fatal(a)
		}
		if all.Get("q") != "phone" || all.Get("status") != "enabled" || all.Get("per_page") != "10" || all.Get("sort") == "" {
			t.Errorf("without JavaScript: %s", href)
		}
		for k := range part {
			if part.Get(k) != all.Get(k) || k != "sort" && k != "dir" && k != "page" {
				t.Errorf("%s: %q with JavaScript, %q without", k, part.Get(k), all.Get(k))
			}
		}
		if strings.Contains(a, "hx-get") {
			t.Errorf("asks by itself: %s", a)
		}
	}
	_, form, _ := strings.Cut(page, `id="client-filters"`)
	form, _, _ = strings.Cut(form, "</form>")
	for _, want := range []string{` autocomplete="off"`, `name="sort" value="status"`, `name="dir" value="asc"`, `name="page" disabled`} {
		if !strings.Contains(form, want) {
			t.Errorf("the form of the filters has no %s", want)
		}
	}
}

// Somebody who has to do something first is led there with the whole browser:
// htmx would put that page into the part that it asked for.
func TestGatesOfParts(t *testing.T) {
	e := newEnv(t)
	e.user("dave", rbac.RoleUser)
	b := e.login("dave")
	part := func(path string) result {
		req, _ := http.NewRequest(http.MethodGet, e.ts.URL+path, nil)
		req.Header.Set("HX-Request", "true")
		return b.do(req)
	}
	if r := part("/dashboard/live"); r.StatusCode != http.StatusOK || r.Header.Get("HX-Redirect") != "" {
		t.Fatalf("%d %q", r.StatusCode, r.Header.Get("HX-Redirect"))
	}
	storetest.Exec(t, e.svc.Store, "UPDATE app_users SET must_change_password = TRUE WHERE username = 'dave'")
	for _, path := range []string{"/dashboard/live", "/clients?q=x"} {
		if r := part(path); r.StatusCode != http.StatusForbidden || r.Header.Get("HX-Redirect") != "/profile/password" || r.Body != "" {
			t.Errorf("%s: %d %q %q", path, r.StatusCode, r.Header.Get("HX-Redirect"), r.Body)
		}
	}
	if r := b.get("/clients"); r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/profile/password" {
		t.Errorf("%d %q", r.StatusCode, r.Header.Get("Location"))
	}
	if r := b.get("/profile/password"); r.StatusCode != http.StatusOK {
		t.Errorf("the page itself: %d", r.StatusCode)
	}
}

// A form counts for the account that it was shown to, and not for the one that
// signed in since in the same browser.
func TestFormOfAnotherAccount(t *testing.T) {
	e := newEnv(t)
	e.user("dave", rbac.RoleUser)
	e.user("erin", rbac.RoleUser)
	token := func(page string) string {
		m := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(page)
		if m == nil {
			t.Fatal("no token")
		}
		return m[1]
	}
	signIn := func(b *browser, name string) {
		t.Helper()
		if r := b.post("/login", url.Values{"username": {name}, "password": {testPassword}, "csrf_token": {token(b.get("/login").Body)}}); r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/" {
			t.Fatalf("%s: %d %s", name, r.StatusCode, r.Header.Get("Location"))
		}
	}
	b := e.anon()
	signIn(b, "dave")
	page := b.get("/profile").Body
	meta := regexp.MustCompile(`name="csrf-token" content="([^"]+)"`).FindStringSubmatch(page)
	daves := token(page)
	if meta == nil || meta[1] != daves || !strings.HasPrefix(daves, b.csrf()+".") {
		t.Fatalf("%q %q", meta, daves)
	}
	save := func(tok, name string) result {
		return b.post("/profile", url.Values{"csrf_token": {tok}, "display_name": {name}, "shown": {b.shown("/profile")}})
	}
	if r := save(daves, "Dave"); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("his own: %d", r.StatusCode)
	}
	// Signed out and in again: his form still counts.
	storetest.Exec(t, e.svc.Store, "DELETE FROM sessions")
	signIn(b, "dave")
	if r := save(daves, "Dave D."); r.StatusCode != http.StatusSeeOther || e.fresh("dave").DisplayName != "Dave D." {
		t.Errorf("after signing in again: %d %q", r.StatusCode, e.fresh("dave").DisplayName)
	}
	storetest.Exec(t, e.svc.Store, "DELETE FROM sessions")
	signIn(b, "erin")
	was := e.fresh("erin").DisplayName
	if r := save(daves, "Dave E."); r.StatusCode != http.StatusForbidden || e.fresh("erin").DisplayName != was {
		t.Errorf("as somebody else: %d %q", r.StatusCode, e.fresh("erin").DisplayName)
	}
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/profile", nil)
	req.Header.Set("X-CSRF-Token", daves)
	if r := b.do(req); r.StatusCode != http.StatusForbidden {
		t.Errorf("in the header: %d", r.StatusCode)
	}
	if r := save(token(b.get("/profile").Body), "Erin"); r.StatusCode != http.StatusSeeOther || e.fresh("erin").DisplayName != "Erin" {
		t.Errorf("her own: %d", r.StatusCode)
	}
	// The token without the cookie's part, or with another's, is none.
	for _, bad := range []string{"." + strings.SplitN(daves, ".", 2)[1], strings.Repeat("a", 43) + "." + strings.SplitN(daves, ".", 2)[1], ".", ""} {
		if r := save(bad, "x"); r.StatusCode != http.StatusForbidden {
			t.Errorf("%q: %d", bad, r.StatusCode)
		}
	}
	// Signing out always works.
	if r := b.post("/logout", url.Values{"csrf_token": {daves}}); r.StatusCode != http.StatusSeeOther || b.get("/profile").StatusCode != http.StatusSeeOther {
		t.Errorf("signing out: %d", r.StatusCode)
	}
}

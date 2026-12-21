package web

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// A sign-out whose session cannot be ended says so, and leaves the cookie:
// it does not seem to sign out while the session still works. A sign-in
// over a session that cannot be ended creates no new one.
func TestSignOutFailsClosed(t *testing.T) {
	e := newEnv(t)
	b := e.login("admin")
	undo := storetest.RefuseDeletes(t, e.svc.Store, "sessions")
	r := b.post("/logout", url.Values{})
	if r.StatusCode != http.StatusInternalServerError {
		t.Fatalf("sign-out that could not end the session: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	for _, c := range r.Cookies() {
		if c.Name == e.srv.cookieName("wgsui_session") {
			t.Fatalf("the cookie was changed: %+v", c)
		}
	}
	if e.auditCount("logout", "admin") != 0 {
		t.Fatal("a sign-out that failed was recorded")
	}
	before := e.auditCount("login.success", "admin")
	if r := b.post("/login", url.Values{"username": {"admin"}, "password": {testPassword}}); r.StatusCode != http.StatusInternalServerError {
		t.Fatalf("sign-in over a session that could not be ended: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if e.auditCount("login.success", "admin") != before {
		t.Fatal("a sign-in that kept the old session was recorded")
	}
	undo()
	if r := b.get("/profile"); r.StatusCode != http.StatusOK {
		t.Fatalf("the session ended after all: %d", r.StatusCode)
	}
	if r := b.post("/logout", url.Values{}); r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/login" {
		t.Fatalf("sign-out: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if r := b.get("/profile"); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("signed in after the sign-out: %d", r.StatusCode)
	}
}

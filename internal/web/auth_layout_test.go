package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The login and error pages center the brand and heading on the sign-in card.
func TestAuthCardCentering(t *testing.T) {
	e := newEnv(t)
	b := e.anon()

	r := b.get("/login")
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Body, `class="auth-card auth-centered"`) {
		t.Fatalf("login page not centered: %d", r.StatusCode)
	}
	r = b.post("/login", url.Values{"username": {"admin"}, "password": {"wrong-password"}})
	if !strings.Contains(r.Body, `class="auth-card auth-centered"`) {
		t.Fatalf("login page with an error not centered: %d", r.StatusCode)
	}
	r = b.get("/l/not-a-real-link")
	if r.StatusCode != http.StatusNotFound || !strings.Contains(r.Body, `class="auth-card auth-centered"`) {
		t.Fatalf("error page not centered: %d", r.StatusCode)
	}

	// Signed in, the error page uses the app layout, not the card.
	a := e.login("admin")
	r = a.get("/clients/does-not-exist")
	if r.StatusCode != http.StatusNotFound || strings.Contains(r.Body, "auth-card") {
		t.Fatalf("signed-in error page: %d", r.StatusCode)
	}
}

package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
)

// later moves the server clock past the re-authentication window, so the
// sessions created so far are no longer recent.
func (e *env) later() {
	e.srv.now = func() time.Time { return time.Now().Add(time.Hour) }
}

func TestSensitiveAdminActionsNeedRecentAuth(t *testing.T) {
	e := newEnv(t)
	bob := e.user("bob", rbac.RoleUser)
	admin := e.login("admin")
	e.later()

	r := admin.post("/users/"+bob.ID+"/action", url.Values{"action": {"delete"}})
	if r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), "/reauth?next=%2Fusers%2F"+bob.ID) {
		t.Fatalf("delete without recent auth: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if _, err := e.svc.Store.GetUser(context.Background(), bob.ID); err != nil {
		t.Fatal("user deleted without re-authentication")
	}
	for path, form := range map[string]url.Values{
		"/settings":        {"endpoint": {"vpn.example.com"}},
		"/users/" + bob.ID: {"username": {"bob"}, "role": {rbac.RoleAdmin}},
		"/users":           {"username": {"eve"}, "role": {rbac.RoleAdmin}, "password": {"Eve-Passw0rd-12345"}},
	} {
		if r := admin.post(path, form); !strings.HasPrefix(r.Header.Get("Location"), "/reauth") {
			t.Errorf("%s without recent auth: %d %s", path, r.StatusCode, r.Header.Get("Location"))
		}
	}
	if u, _ := e.svc.Store.GetUser(context.Background(), bob.ID); u.Role != rbac.RoleUser {
		t.Fatal("promoted without re-authentication")
	}
	// Harmless actions still work.
	if r := admin.post("/users/"+bob.ID+"/action", url.Values{"action": {"revoke_sessions"}}); strings.HasPrefix(r.Header.Get("Location"), "/reauth") {
		t.Fatal("ending the sessions asked for re-authentication")
	}

	if r := admin.get("/reauth?next=/users/" + bob.ID); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, `name="password"`) {
		t.Fatalf("reauth page: %d", r.StatusCode)
	}
	if r := admin.post("/reauth", url.Values{"next": {"/users/" + bob.ID}, "password": {"wrong"}}); r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("wrong password: %d", r.StatusCode)
	}
	r = admin.post("/reauth", url.Values{"next": {"/users/" + bob.ID}, "password": {testPassword}})
	if r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), "/users/"+bob.ID+"?flash=flash.reauth_done") {
		t.Fatalf("reauth: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if r := admin.post("/users/"+bob.ID+"/action", url.Values{"action": {"delete"}}); r.Header.Get("Location") != "/users?flash=flash.user_deleted" {
		t.Fatalf("delete after re-authentication: %s", r.Header.Get("Location"))
	}
	// The open redirect protection applies to next.
	if r := admin.post("/reauth", url.Values{"next": {"https://evil.example/"}, "password": {testPassword}}); strings.Contains(r.Header.Get("Location"), "evil") {
		t.Fatal("open redirect")
	}
}

// A stolen session of an SSO-only account must not be able to add a local
// password (a lasting credential) or change the email address.
func TestSSOOnlyAccountNeedsRecentSignIn(t *testing.T) {
	e := newEnv(t)
	carol := e.user("carol", rbac.RoleUser)
	b := e.login("carol")
	carol.PasswordHash = ""
	if err := e.svc.Store.UpdateUser(context.Background(), carol); err != nil {
		t.Fatal(err)
	}
	e.later()
	pw := "Another-Passw0rd-1"
	r := b.post("/profile/password", url.Values{"new_password": {pw}, "confirm_password": {pw}})
	if !strings.HasPrefix(r.Header.Get("Location"), "/reauth") {
		t.Fatalf("password set without recent sign-in: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	r = b.post("/profile", url.Values{"display_name": {"C"}, "email": {"attacker@example.test"}})
	if !strings.HasPrefix(r.Header.Get("Location"), "/reauth") {
		t.Fatalf("email change without recent sign-in: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if u, _ := e.svc.Store.GetUser(context.Background(), carol.ID); u.PasswordHash != "" || u.Email != "" {
		t.Fatal("account changed")
	}
	if r := b.get("/reauth?next=/profile"); !strings.Contains(r.Body, "Sign out and sign in again") || strings.Contains(r.Body, `name="password"`) {
		t.Fatalf("reauth page for SSO-only account: %d", r.StatusCode)
	}
	// Right after signing in, the same changes are allowed.
	e.srv.now = time.Now
	if r := b.post("/profile/password", url.Values{"new_password": {pw}, "confirm_password": {pw}}); !strings.HasPrefix(r.Header.Get("Location"), "/profile?") || e.fresh("carol").PasswordHash == "" {
		t.Fatalf("recent sign-in not accepted: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
}

func TestIPKey(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7":                 "203.0.113.7",
		"::ffff:203.0.113.7":          "::ffff:203.0.113.7",
		"2001:db8:1:2:aaaa::1":        "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff:ffff::abc": "2001:db8:1:2::/64",
		"fe80::1%eth0":                "fe80::/64",
		"garbage":                     "garbage",
	} {
		if got := ipKey(in); got != want {
			t.Errorf("ipKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// Second-factor guesses are limited per account, not only per session and
// address, so they cannot be spread over many sign-ins.
func TestMFAAttemptsLimitedPerAccount(t *testing.T) {
	e := newEnv(t)
	dave := e.user("dave", rbac.RoleUser)
	sealed, err := e.svc.Box.SealString("JBSWY3DPEHPK3PXP", totpAAD(dave.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Store.SetTOTP(context.Background(), dave.ID, sealed, true); err != nil {
		t.Fatal(err)
	}
	// Isolate the per-account limit from the per-address ones (all test
	// requests come from one address).
	e.srv.mfa, e.srv.loginIP, e.srv.loginUser = auth.NewRateLimiter(1000), auth.NewRateLimiter(1000), auth.NewRateLimiter(1000)
	limited := 0
	for range mfaAttemptsPerHour + 2 {
		b := e.anon()
		b.get("/login")
		if r := b.post("/login", url.Values{"username": {"dave"}, "password": {testPassword}}); !strings.HasPrefix(r.Header.Get("Location"), "/login/2fa") {
			t.Fatalf("login: %d %s", r.StatusCode, r.Header.Get("Location"))
		}
		if r := b.post("/login/2fa", url.Values{"code": {"000000"}}); strings.Contains(r.Header.Get("Location"), "err_rate_limited") {
			limited++
		}
	}
	if limited != 2 {
		t.Fatalf("%d of %d attempts rate limited, want 2", limited, mfaAttemptsPerHour+2)
	}
}

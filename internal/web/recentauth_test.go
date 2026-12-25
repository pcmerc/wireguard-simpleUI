package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// sessionWithoutProof signs username in the way an ordinary SSO sign-in does:
// a new session, but no password, second factor or forced re-authentication.
func (e *env) sessionWithoutProof(username string) *browser {
	e.t.Helper()
	b := e.anon()
	b.get("/login") // CSRF cookie
	u, err := e.svc.Store.GetUserByUsername(context.Background(), username)
	if err != nil {
		e.t.Fatal(err)
	}
	token, now := secure.RandomToken(32), time.Now()
	// Through a pending session, as a sign-in with 2FA makes it.
	pending := secure.HashToken(secure.RandomToken(32))
	if err := e.svc.Store.CreateSession(context.Background(), &store.Session{
		IDHash: pending, UserID: u.ID, MFAPending: true, CreatedAt: now.Unix(), LastSeen: now.Unix(),
		ExpiresAt: now.Add(5 * time.Minute).Unix(),
	}, store.SessionFor{}); err != nil {
		e.t.Fatal(err)
	}
	if err := e.svc.Store.CreateSession(context.Background(), &store.Session{
		IDHash: secure.HashToken(token), UserID: u.ID, CreatedAt: now.Unix(), LastSeen: now.Unix(),
		ExpiresAt: now.Add(time.Hour).Unix(),
	}, store.SessionFor{Replaces: pending}); err != nil {
		e.t.Fatal(err)
	}
	ts, _ := url.Parse(e.ts.URL)
	b.c.Jar.SetCookies(ts, []*http.Cookie{{Name: "wgsui_session", Value: token, Path: "/"}})
	return b
}

// A brand-new session is not proof of identity: an SSO provider may have
// signed the user in silently from an existing browser session.
func TestNewSessionAloneIsNotRecentAuth(t *testing.T) {
	e := newEnv(t)
	bob := e.user("bob", rbac.RoleUser)
	b := e.sessionWithoutProof("admin")
	if r := b.get("/"); r.StatusCode != http.StatusOK {
		t.Fatalf("session not accepted: %d", r.StatusCode)
	}
	r := b.post("/users/"+bob.ID+"/action", url.Values{"action": {"delete"}})
	if !strings.HasPrefix(r.Header.Get("Location"), "/reauth") {
		t.Fatalf("delete with an unproven session: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	// A password sign-in counts right away.
	if r := e.login("admin").post("/users/"+bob.ID+"/action", url.Values{"action": {"delete"}}); strings.HasPrefix(r.Header.Get("Location"), "/reauth") {
		t.Fatal("password sign-in not accepted as recent")
	}
}

// With only a session, a second factor cannot be enrolled: it would let the
// holder of a stolen session pass every identity confirmation.
func TestTOTPEnrolmentNeedsRecentAuth(t *testing.T) {
	e := newEnv(t)
	e.user("dave", rbac.RoleUser)
	b := e.login("dave")
	e.later()
	if r := b.post("/profile/2fa/setup", nil); !strings.HasPrefix(r.Header.Get("Location"), "/reauth?next=%2Fprofile%2F2fa") || e.fresh("dave").TOTPSecret != "" {
		t.Fatalf("set-up without recent auth: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if r := b.post("/profile/2fa/enable", url.Values{"code": {"123456"}}); !strings.HasPrefix(r.Header.Get("Location"), "/reauth") {
		t.Fatalf("enable without recent auth: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if r := b.post("/reauth", url.Values{"next": {"/profile/2fa"}, "password": {testPassword}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("reauth: %d", r.StatusCode)
	}
	if r := b.post("/profile/2fa/setup", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("set-up after reauth: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
}

// While 2FA enrolment is mandatory, the confirmation page must stay
// reachable, or users could never enrol.
func TestReauthReachableDuringMandatory2FA(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	set, _ := e.svc.Settings(ctx)
	set.Require2FARoles = []string{rbac.RoleUser}
	if err := e.svc.SaveSettingsRaw(ctx, set); err != nil {
		t.Fatal(err)
	}
	e.user("erin", rbac.RoleUser)
	b := e.login("erin")
	e.later()
	if r := b.get("/"); r.Header.Get("Location") != "/profile/2fa" {
		t.Fatalf("2FA gate: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if r := b.get("/reauth?next=/profile/2fa"); r.StatusCode != http.StatusOK {
		t.Fatalf("reauth during the 2FA gate: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
}

func TestSSOProvesIdentity(t *testing.T) {
	oidc := &auth.Provider{Cfg: config.ProviderConfig{ID: "corp", Type: "oidc"}}
	gh := &auth.Provider{Cfg: config.ProviderConfig{ID: "gh", Type: "github"}}
	ssoOnly := &store.User{}
	withPassword := &store.User{PasswordHash: "x"}
	with2FA := &store.User{TOTPEnabled: true}
	for _, c := range []struct {
		p    *auth.Provider
		u    *store.User
		want bool
	}{
		{oidc, ssoOnly, true}, {oidc, withPassword, true},
		{gh, ssoOnly, true}, {gh, withPassword, false}, {gh, with2FA, false},
	} {
		if got := ssoProvesIdentity(c.p, c.u); got != c.want {
			t.Errorf("%s, password=%t 2fa=%t: got %t", c.p.Cfg.Type, c.u.PasswordHash != "", c.u.TOTPEnabled, got)
		}
	}
}

// A hijacked administrator session must not be able to add an account or
// redirect another account's password resets without a recent sign-in.
func TestAccountChangesNeedRecentAuth(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	bob := e.user("bob", rbac.RoleOperator)
	bob.Email = "bob@corp.test"
	if err := e.svc.Store.UpdateUser(ctx, bob); err != nil {
		t.Fatal(err)
	}
	admin := e.login("admin")
	e.later()

	r := admin.post("/users", url.Values{"username": {"mallory"}, "role": {rbac.RoleUser}, "email": {"m@evil.test"},
		"password": {"Mallory-Passw0rd-1"}})
	if !strings.HasPrefix(r.Header.Get("Location"), "/reauth?next=%2Fusers%2Fnew") {
		t.Fatalf("create without recent auth: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if _, err := e.svc.Store.GetUserByUsername(ctx, "mallory"); err == nil {
		t.Fatal("user created")
	}

	for name, form := range map[string]url.Values{
		"email":     {"username": {"bob"}, "role": {rbac.RoleOperator}, "email": {"bob@evil.test"}},
		"confirmed": {"username": {"bob"}, "role": {rbac.RoleOperator}, "email": {"bob@corp.test"}, "email_verified": {"on"}},
	} {
		if r := admin.post("/users/"+bob.ID, form); !strings.HasPrefix(r.Header.Get("Location"), "/reauth") {
			t.Errorf("%s change without recent auth: %d %s", name, r.StatusCode, r.Header.Get("Location"))
		}
	}
	if u, _ := e.svc.Store.GetUser(ctx, bob.ID); u.Email != "bob@corp.test" || u.EmailVerified {
		t.Fatalf("email changed: %q %t", u.Email, u.EmailVerified)
	}
	// Other changes to non-admin accounts don't ask.
	if r := admin.saveUser(bob.ID, url.Values{"username": {"bob"}, "role": {rbac.RoleOperator}, "email": {"bob@corp.test"}, "display_name": {"Bob"}}); r.StatusCode != http.StatusSeeOther || strings.HasPrefix(r.Header.Get("Location"), "/reauth") {
		t.Fatalf("display name change: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
}

// Starting to set up an app changes the account: it counts like the other
// changes to it. A session that is asked to confirm who has it can bring that
// about without an end, and does not fill the audit log.
func TestEnrolmentLimited(t *testing.T) {
	e := newEnv(t)
	e.user("us", rbac.RoleUser)
	recent := e.srv.now
	for _, later := range []time.Duration{0, time.Hour} { // with a recent sign-in, and without
		b, other := e.login("us"), e.login("us")
		e.srv.now = func() time.Time { return recent().Add(later) }
		done := 0
		for range ownWritesPerHour + 20 {
			switch r := b.post("/profile/2fa/setup", nil); r.StatusCode {
			case http.StatusOK, http.StatusSeeOther:
				done++
			case http.StatusTooManyRequests:
			default:
				t.Fatal(r.StatusCode)
			}
		}
		if done > ownWritesPerHour+1 {
			t.Errorf("%d times", done)
		}
		if n := e.auditCount("reauth.required", "/profile/2fa/setup"); later == 0 && n != 0 || later != 0 && n != 1 {
			t.Errorf("%d entries", n)
		}
		if r := other.post("/profile/2fa/setup", nil); r.StatusCode == http.StatusTooManyRequests {
			t.Error("the limit of one session is that of another")
		}
		e.srv.now = recent
	}
	admin := e.login("admin")
	for range ownWritesPerHour + 5 {
		if r := admin.post("/profile/2fa/setup", nil); r.StatusCode != http.StatusOK {
			t.Fatal("administrators are not limited", r.StatusCode)
		}
	}
}

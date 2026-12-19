package web

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
)

func ssoProvider() *auth.Provider {
	return &auth.Provider{Cfg: config.ProviderConfig{ID: "corp", DisplayName: "Corp", SyncOnLogin: true}}
}

func ssoIdentity(email string) *auth.Identity {
	return &auth.Identity{Subject: "sub-" + email, Email: email, EmailVerified: true}
}

// A user who types someone else's address into their profile must not
// receive that person's SSO identity (and role) on the person's first login.
func TestSSONeverLinksSelfEnteredEmail(t *testing.T) {
	e := newEnv(t)
	attacker := e.user("mallory", rbac.RoleUser)
	b := e.login("mallory")
	form := url.Values{"display_name": {"M"}, "email": {"cto@example.test"}, "password": {testPassword}}
	if r := b.post("/profile", form); r.StatusCode != 303 {
		t.Fatalf("profile save: %d", r.StatusCode)
	}
	ctx := context.Background()
	got, _ := e.svc.Store.GetUser(ctx, attacker.ID)
	if got.Email != "cto@example.test" || got.EmailVerified {
		t.Fatalf("email %q verified=%t", got.Email, got.EmailVerified)
	}
	r := httptest.NewRequest("GET", "/auth/corp/callback", nil)
	u, err := e.srv.resolveSSOUser(r, ssoProvider(), ssoIdentity("cto@example.test"), auth.Decision{Allowed: true, Role: rbac.RoleAdmin})
	if err == nil {
		t.Fatalf("linked to %s", u.Username)
	}
	// The refusal is recorded against the account.
	if ae, ok := errors.AsType[*ssoAccountError](err); !ok || ae.user.ID != attacker.ID {
		t.Fatalf("refusal not for the account: %v", err)
	}
	got, _ = e.svc.Store.GetUser(ctx, attacker.ID)
	if got.Role != rbac.RoleUser {
		t.Fatalf("attacker role changed to %s", got.Role)
	}
	if _, err := e.svc.Store.GetSSOIdentity(ctx, "corp", "sub-cto@example.test"); err == nil {
		t.Fatal("identity linked")
	}
}

func TestSSOLinksAdminConfirmedEmail(t *testing.T) {
	e := newEnv(t)
	alice := e.user("alice", rbac.RoleUser)
	admin := e.login("admin")
	form := url.Values{"username": {"alice"}, "email": {"alice@example.test"}, "role": {rbac.RoleUser}, "email_verified": {"on"}}
	if r := admin.post("/users/"+alice.ID, form); r.StatusCode != 303 {
		t.Fatalf("user update: %d", r.StatusCode)
	}
	r := httptest.NewRequest("GET", "/auth/corp/callback", nil)
	u, err := e.srv.resolveSSOUser(r, ssoProvider(), ssoIdentity("alice@example.test"), auth.Decision{Allowed: true, Role: rbac.RoleUser})
	if err != nil || u.ID != alice.ID {
		t.Fatalf("not linked: %v", err)
	}
}

func TestEmailAddressesAreUnique(t *testing.T) {
	e := newEnv(t)
	alice := e.user("alice", rbac.RoleUser)
	e.user("bob", rbac.RoleUser)
	e.setEmail(alice, "alice@example.test")
	b := e.login("bob")
	form := url.Values{"display_name": {"B"}, "email": {"ALICE@example.test"}, "password": {testPassword}}
	if r := b.post("/profile", form); r.StatusCode != 422 {
		t.Fatalf("profile took another account's address: %d", r.StatusCode)
	}
	admin := e.login("admin")
	form = url.Values{"username": {"carol"}, "email": {"alice@example.test"}, "role": {rbac.RoleUser}, "password": {"Carol-Passw0rd-123"}}
	if r := admin.post("/users", form); r.StatusCode != 422 {
		t.Fatalf("admin created a duplicate address: %d", r.StatusCode)
	}
}

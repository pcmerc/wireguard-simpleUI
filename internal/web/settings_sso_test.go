package web

import (
	"net/http"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
)

func TestSettingsShowsSSOProvidersReadOnly(t *testing.T) {
	e := newEnv(t)
	// http, not https: Secure cookies would not be sent to the test server.
	e.svc.Cfg.BaseURL = "http://vpn.example.com"
	e.svc.Cfg.Auth.Providers = []config.ProviderConfig{{
		ID: "corp", Type: "oidc", DisplayName: "Corp SSO", IssuerURL: "https://idp.example.com",
		ClientID: "client-id-visible-nowhere", ClientSecret: "super-secret-value",
		AllowedEmails: []string{"a@example.com", "b@example.com"}, AllowedDomains: []string{"example.com"},
		AutoCreate: true, DefaultRole: "user",
		RoleMappings: []config.ClaimMapping{{Claim: "vpn-admins", Value: "admin"}},
	}}

	b := e.login("admin")
	r := b.get("/settings")
	if r.StatusCode != http.StatusOK {
		t.Fatalf("settings: %d", r.StatusCode)
	}
	for _, want := range []string{
		"Single sign-on", "Corp SSO", "https://idp.example.com",
		"http://vpn.example.com/auth/corp/callback", "example.com",
		"2 email address(es)", "1 claim mapping(s)", "Created as",
	} {
		if !strings.Contains(r.Body, want) {
			t.Errorf("settings page lacks %q", want)
		}
	}
	for _, secret := range []string{"super-secret-value", "client-id-visible-nowhere", "a@example.com"} {
		if strings.Contains(r.Body, secret) {
			t.Errorf("settings page shows %q", secret)
		}
	}
	// Read-only: there is no route that changes providers.
	if r := b.post("/settings/sso", nil); r.StatusCode != http.StatusNotFound && r.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /settings/sso: %d", r.StatusCode)
	}
}

func TestSettingsWithoutSSOProviders(t *testing.T) {
	e := newEnv(t)
	r := e.login("admin").get("/settings")
	if !strings.Contains(r.Body, "No single sign-on providers are configured.") {
		t.Error("settings page lacks the no-providers note")
	}
}

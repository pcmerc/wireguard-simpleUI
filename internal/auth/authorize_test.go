package auth

import (
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
)

func TestAuthorizeGoogleDomainNeedsHostedDomain(t *testing.T) {
	google := config.ProviderConfig{
		ID: "google", Type: "google", DefaultRole: "user",
		AllowedDomains: []string{"corp.example", "corp-alias.example"},
		AllowedEmails:  []string{"friend@gmail.com"},
	}
	// Google configured as a generic OIDC provider gets the same check.
	generic := google
	generic.ID, generic.Type, generic.IssuerURL = "google-oidc", "oidc", "https://accounts.google.com/"
	cases := []struct {
		name  string
		id    Identity
		allow bool
	}{
		{"workspace account", Identity{Email: "a@corp.example", HostedDomain: "corp.example"}, true},
		{"secondary domain of an allowed workspace", Identity{Email: "a@corp-alias.example", HostedDomain: "corp.example"}, true},
		{"personal account with a corp address", Identity{Email: "a@corp.example"}, false},
		{"other workspace with a corp address", Identity{Email: "a@corp.example", HostedDomain: "evil.example"}, false},
		{"allowlisted personal address", Identity{Email: "friend@gmail.com"}, true},
		{"unlisted address", Identity{Email: "b@gmail.com"}, false},
	}
	for _, cfg := range []config.ProviderConfig{google, generic} {
		p := &Provider{Cfg: cfg}
		for _, c := range cases {
			if got := p.Authorize(&c.id).Allowed; got != c.allow {
				t.Errorf("%s (%s): allowed = %v, want %v", c.name, cfg.ID, got, c.allow)
			}
		}
	}

	// Other providers match the email domain alone.
	o := &Provider{Cfg: config.ProviderConfig{ID: "corp", Type: "oidc", IssuerURL: "https://sso.corp.example", DefaultRole: "user", AllowedDomains: []string{"corp.example"}}}
	if !o.Authorize(&Identity{Email: "a@corp.example"}).Allowed {
		t.Error("oidc: domain match refused")
	}
}

// Internationalized domains match the allowlist in either spelling, as the
// accounts' addresses do; nothing else is folded together.
func TestAuthorizeMatchesDomainSpellings(t *testing.T) {
	p := &Provider{Cfg: config.ProviderConfig{ID: "corp", Type: "oidc", IssuerURL: "https://sso.corp.example", DefaultRole: "user",
		AllowedDomains: []string{"bücher.example"}, AllowedEmails: []string{"jo@xn--mller-kva.example"}}}
	for _, c := range []struct {
		email string
		allow bool
	}{
		{"a@bücher.example", true},
		{"a@xn--bcher-kva.example", true},
		{"a@bucher.example", false},
		{"a@sub.bücher.example", false},
		{"jo@müller.example", true},
		{"jo@xn--mller-kva.example", true},
		{"jo@muller.example", false},
		{"other@müller.example", false},
	} {
		if got := p.Authorize(&Identity{Email: c.email}).Allowed; got != c.allow {
			t.Errorf("%s: allowed = %v, want %v", c.email, got, c.allow)
		}
	}
	// Google's hosted domain too.
	g := &Provider{Cfg: config.ProviderConfig{ID: "google", Type: "google", DefaultRole: "user", AllowedDomains: []string{"xn--bcher-kva.example"}}}
	if !g.Authorize(&Identity{Email: "a@bücher.example", HostedDomain: "bücher.example"}).Allowed {
		t.Error("google: hosted domain in the other spelling refused")
	}
}

// An allowlist entry that does not compare safely matches nothing, also if
// it reached Authorize without the check at start.
func TestAuthorizeUnsafeEntriesMatchNothing(t *testing.T) {
	p := &Provider{Cfg: config.ProviderConfig{ID: "corp", Type: "oidc", IssuerURL: "https://sso.corp.example", DefaultRole: "user",
		AllowedDomains: []string{"f\u0130ntech.example"}, AllowedEmails: []string{"\u212Aate@corp.example"}}}
	for _, email := range []string{"mallory@fintech.example", "kate@corp.example", "x@xn--fintech-7he.example"} {
		if p.Authorize(&Identity{Email: email}).Allowed {
			t.Errorf("%s allowed", email)
		}
	}
}

package web

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/coreos/go-oidc/v3/oidc/oidctest"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
)

// oidcProvider is an OpenID Connect provider at which jo signs in.
type oidcProvider struct {
	e        *env
	issuer   string
	claims   map[string]any // more claims of the ID token
	userinfo map[string]any // nil: the request fails
	nonce    string
}

func newOIDCProvider(t *testing.T, e *env, cfg config.ProviderConfig) *oidcProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &oidcProvider{e: e}
	mux := http.NewServeMux()
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	p.issuer = ts.URL
	answer := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, map[string]any{"issuer": ts.URL, "authorization_endpoint": ts.URL + "/authorize", "token_endpoint": ts.URL + "/token",
			"jwks_uri": ts.URL + "/keys", "userinfo_endpoint": ts.URL + "/userinfo", "id_token_signing_alg_values_supported": []string{oidc.RS256}})
	})
	keys := &oidctest.Server{PublicKeys: []oidctest.PublicKey{{PublicKey: key.Public(), KeyID: "k1", Algorithm: oidc.RS256}}}
	keys.SetIssuer(ts.URL)
	mux.Handle("GET /keys", keys)
	mux.HandleFunc("GET /userinfo", func(w http.ResponseWriter, _ *http.Request) {
		if p.userinfo == nil {
			http.Error(w, "try again", http.StatusServiceUnavailable)
			return
		}
		answer(w, p.userinfo)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, _ *http.Request) {
		claims := map[string]any{"iss": ts.URL, "aud": "wgsui", "sub": "s1", "exp": time.Now().Add(time.Hour).Unix(), "nonce": p.nonce,
			"email": "jo@corp.example", "email_verified": true}
		for k, v := range p.claims {
			claims[k] = v
		}
		b, _ := json.Marshal(claims)
		answer(w, map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 60, "id_token": oidctest.SignIDToken(key, "k1", oidc.RS256, string(b))})
	})
	cfg.ID, cfg.Type, cfg.IssuerURL, cfg.ClientID, cfg.ClientSecret, cfg.GroupsClaim = "corp", "oidc", ts.URL, "wgsui", "secret", "groups"
	cfg.AllowedDomains, cfg.DefaultRole, cfg.AutoCreate, cfg.SyncOnLogin = []string{"corp.example"}, rbac.RoleUser, true, true
	e.srv.providers["corp"] = auth.NewProviders([]config.ProviderConfig{cfg}, e.ts.URL)[0]
	return p
}

// signIn signs jo in, and returns whether that worked.
func (p *oidcProvider) signIn() bool {
	p.e.t.Helper()
	b := p.e.anon()
	u, err := url.Parse(b.get("/auth/corp/start").Header.Get("Location"))
	if err != nil {
		p.e.t.Fatal(err)
	}
	p.nonce = u.Query().Get("nonce")
	to := b.get("/auth/corp/callback?state=" + url.QueryEscape(u.Query().Get("state")) + "&code=c").Header.Get("Location")
	if to != "/" && to != "/login?error=login.err_sso" {
		p.e.t.Fatalf("sent to %q", to)
	}
	return to == "/"
}

// jo returns the role of jo and in how many groups they are.
func (p *oidcProvider) jo() (role string, groups int) {
	p.e.t.Helper()
	u, err := p.e.svc.Store.GetUserByUsername(p.e.t.Context(), "jo")
	if err != nil {
		p.e.t.Fatal(err)
	}
	ids, err := p.e.svc.Store.UserGroupIDs(p.e.t.Context(), u.ID)
	if err != nil {
		p.e.t.Fatal(err)
	}
	return u.Role, len(ids)
}

// Without role mappings there is no role to apply: the one an administrator
// gave stays.
func TestSSOSyncWithoutRoleMappings(t *testing.T) {
	e := newEnv(t)
	p := newOIDCProvider(t, e, config.ProviderConfig{GroupMappings: []config.ClaimMapping{{Claim: "sales", Value: "Sales"}}})
	p.claims = map[string]any{"groups": []string{"sales"}}
	if !p.signIn() {
		t.Fatal("not signed in")
	}
	if role, groups := p.jo(); role != rbac.RoleUser || groups != 1 {
		t.Fatalf("%s, %d groups", role, groups)
	}
	u, err := e.svc.Store.GetUserByUsername(t.Context(), "jo")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Store.SetUserRole(t.Context(), u.ID, u.Role, rbac.RoleViewer); err != nil {
		t.Fatal(err)
	}
	p.claims = nil
	p.userinfo = map[string]any{"sub": "s1"} // no groups any more, as far as the provider says
	if !p.signIn() {
		t.Fatal("not signed in")
	}
	if role, groups := p.jo(); role != rbac.RoleViewer || groups != 0 {
		t.Errorf("%s, %d groups", role, groups)
	}
}

// When the provider does not answer about the groups, nobody loses or gets a
// role or a group because of that.
func TestSSOGroupsUnknown(t *testing.T) {
	e := newEnv(t)
	p := newOIDCProvider(t, e, config.ProviderConfig{
		RoleMappings:  []config.ClaimMapping{{Claim: "guests", Value: rbac.RoleViewer}},
		GroupMappings: []config.ClaimMapping{{Claim: "sales", Value: "Sales"}},
	})
	if p.signIn() {
		t.Fatal("an account was made although its role is not known")
	}
	p.userinfo = map[string]any{"sub": "s1", "groups": []string{"guests", "sales"}}
	if !p.signIn() {
		t.Fatal("not signed in")
	}
	check := func(step, wantRole string, wantGroups int) {
		t.Helper()
		if role, groups := p.jo(); role != wantRole || groups != wantGroups {
			t.Errorf("%s: %s, %d groups", step, role, groups)
		}
	}
	check("at first", rbac.RoleViewer, 1)
	for step, answer := range map[string]map[string]any{"no answer": nil, "about another": {"sub": "s2", "groups": []string{"sales"}}} {
		p.userinfo = answer
		if p.signIn() {
			t.Errorf("%s: signed in", step)
		}
		check(step, rbac.RoleViewer, 1)
	}
	// The ID token says that there are none: that is an answer.
	p.claims = map[string]any{"groups": []string{}}
	if !p.signIn() {
		t.Error("not signed in without groups")
	}
	check("without groups", rbac.RoleUser, 0)
	// And someone who has nothing to lose is not kept out.
	p.claims = nil
	if !p.signIn() {
		t.Error("not signed in with nothing mapped")
	}
	check("nothing mapped", rbac.RoleUser, 0)
}

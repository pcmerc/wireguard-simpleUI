package web

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/coreos/go-oidc/v3/oidc/oidctest"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// oidcProvider is an OpenID Connect provider at which jo signs in.
type oidcProvider struct {
	e        *env
	issuer   string
	claims   map[string]any // more claims of the ID token
	userinfo map[string]any // nil: the request fails
	nonce    string
	endless  atomic.Bool  // the userinfo has no end
	sent     atomic.Int64 // how much of it was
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
		if p.endless.Load() {
			w.Header().Set("Content-Type", "application/json")
			for block := []byte(strings.Repeat(" ", 1<<20)); p.sent.Load() < 100<<20; p.sent.Add(1 << 20) {
				if _, err := w.Write(block); err != nil {
					break
				}
			}
			return
		}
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
	if cfg.AllowedDomains == nil {
		cfg.AllowedDomains = []string{"corp.example"}
	}
	cfg.DefaultRole, cfg.AutoCreate, cfg.SyncOnLogin = rbac.RoleUser, true, true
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

// Whom only a mapping allows is not let in without the groups either, and the
// audit log says that they are missing, not that nobody allowed the person.
func TestSSOAllowedByGroupsUnknown(t *testing.T) {
	e := newEnv(t)
	p := newOIDCProvider(t, e, config.ProviderConfig{AllowedDomains: []string{}, RoleMappings: []config.ClaimMapping{{Claim: "guests", Value: rbac.RoleViewer}}})
	refused := func(step, why string) {
		t.Helper()
		if p.signIn() {
			t.Fatalf("%s: signed in", step)
		}
		entries, _, err := e.svc.Store.ListAudit(t.Context(), store.AuditFilter{Actions: []string{"login.sso_failed"}}, 1, 0)
		if err != nil || len(entries) != 1 || !strings.Contains(entries[0].Details, why) {
			t.Errorf("%s: %v %+v", step, err, entries)
		}
	}
	refused("no answer", "did not tell the groups of jo@corp.example")
	p.endless.Store(true)
	refused("an answer without an end", "did not tell the groups of jo@corp.example")
	if n := p.sent.Load(); n > 32<<20 {
		t.Errorf("%d MiB of it were read", n>>20)
	}
	p.endless.Store(false)
	p.userinfo = map[string]any{"sub": "s1", "groups": []string{"others"}}
	refused("no such group", "not on allowlist")
	p.userinfo = map[string]any{"sub": "s1", "groups": []string{"guests"}}
	if !p.signIn() {
		t.Error("not signed in")
	}
}

// A provider can say that there are groups without telling them: that is not
// an answer. The groups that the userinfo has then are.
func TestSSOGroupsElsewhere(t *testing.T) {
	type m = map[string]any
	none := m{"sub": "s1"}
	elsewhere := func(claim string) m {
		return m{"_claim_names": m{claim: "src1"}, "_claim_sources": m{"src1": m{"endpoint": "https://graph.example/groups"}}}
	}
	for step, c := range map[string]struct {
		claims, userinfo m
		in               bool
		groups           int
	}{
		"too many":                  {elsewhere("groups"), none, false, 1},
		"too many, short":           {m{"hasgroups": true}, none, false, 1},
		"too many in the userinfo":  {nil, m{"sub": "s1", "_claim_names": m{"groups": "src1"}}, false, 1},
		"not a list":                {m{"groups": m{"guests": true}}, none, false, 1},
		"a list of something else":  {m{"groups": []any{m{"name": "guests"}}}, none, false, 1},
		"too many, but in userinfo": {m{"hasgroups": true}, m{"sub": "s1", "groups": []string{"guests", "sales"}}, true, 1},
		"others are elsewhere":      {elsewhere("roles"), none, true, 0},
		"null":                      {m{"groups": nil}, none, true, 0},
	} {
		p := newOIDCProvider(t, newEnv(t), config.ProviderConfig{
			RoleMappings:  []config.ClaimMapping{{Claim: "guests", Value: rbac.RoleViewer}},
			GroupMappings: []config.ClaimMapping{{Claim: "sales", Value: "Sales"}},
		})
		p.claims, p.userinfo = m{"groups": []string{"guests", "sales"}}, none
		if !p.signIn() {
			t.Fatal("not signed in")
		}
		p.claims, p.userinfo = c.claims, c.userinfo
		in := p.signIn()
		role, groups := p.jo()
		if in != c.in || groups != c.groups || (role == rbac.RoleViewer) != (c.groups > 0) {
			t.Errorf("%s: signed in %v, %s, %d groups", step, in, role, groups)
		}
	}
}

// The last administrator gets in without an answer, and stays one.
func TestSSOLastAdminGroupsUnknown(t *testing.T) {
	e := newEnv(t)
	p := newOIDCProvider(t, e, config.ProviderConfig{RoleMappings: []config.ClaimMapping{{Claim: "guests", Value: rbac.RoleViewer}}})
	p.claims = map[string]any{"groups": []string{}}
	if !p.signIn() {
		t.Fatal("not signed in")
	}
	jo, err := e.svc.Store.GetUserByUsername(t.Context(), "jo")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Store.SetUserRole(t.Context(), jo.ID, jo.Role, rbac.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	p.claims = nil
	if p.signIn() {
		t.Error("signed in as one of two administrators")
	}
	storetest.Exec(t, e.svc.Store, "UPDATE app_users SET disabled = (1=1) WHERE role = 'admin' AND username <> 'jo'")
	if !p.signIn() {
		t.Error("the last administrator is locked out")
	}
	if role, _ := p.jo(); role != rbac.RoleAdmin {
		t.Error(role)
	}
}

// A group from before 0.14.4 can have a name that new ones cannot have.
func TestSSOGroupWithHiddenCharacters(t *testing.T) {
	const name = "\u202bمبيعات\u200f"
	e := newEnv(t)
	g := &store.Group{Name: name, ClientQuota: -1}
	if err := e.svc.Store.CreateGroup(t.Context(), g); err != nil {
		t.Fatal(err)
	}
	p := newOIDCProvider(t, e, config.ProviderConfig{GroupMappings: []config.ClaimMapping{{Claim: "sales", Value: name}}})
	p.claims = map[string]any{"groups": []string{"sales"}, "name": "Ali\u200f"}
	in := func(step string) {
		t.Helper()
		if !p.signIn() {
			t.Fatalf("%s: not signed in", step)
		}
		jo, err := e.svc.Store.GetUserByUsername(t.Context(), "jo")
		if err != nil {
			t.Fatal(err)
		}
		if ids, err := e.svc.Store.UserGroupIDs(t.Context(), jo.ID); err != nil || len(ids) != 1 || ids[0] != g.ID || jo.DisplayName != "Ali" {
			t.Errorf("%s: groups %v, %v, name %q", step, ids, err, jo.DisplayName)
		}
	}
	in("as it was")
	storetest.Exec(t, e.svc.Store, "UPDATE app_groups SET name = 'مبيعات'") // saved since
	in("saved since")
}

// The audit log calls the server "system", so no account gets that name.
func TestSSOUserCalledSystem(t *testing.T) {
	e := newEnv(t)
	p := newOIDCProvider(t, e, config.ProviderConfig{})
	p.claims = map[string]any{"preferred_username": "system"}
	if !p.signIn() {
		t.Fatal("not signed in")
	}
	if _, err := e.svc.Store.GetUserByUsername(t.Context(), "system2"); err != nil {
		t.Error(err)
	}
}

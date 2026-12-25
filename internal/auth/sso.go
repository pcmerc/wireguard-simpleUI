package auth

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/endpoints"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

// Identity is the verified result of an external login.
type Identity struct {
	Provider      string
	Subject       string
	Email         string
	EmailVerified bool
	Name          string
	Username      string
	Groups        []string
	Orgs          []string
	// GroupsErr is why the provider did not tell the groups: Groups is then
	// empty although there may be some.
	GroupsErr error
	// HostedDomain is Google's "hd" claim: the Google Workspace domain that
	// manages the account. It is empty for personal Google accounts.
	HostedDomain string
}

// Decision is the outcome of matching an identity against a provider's
// allowlist and mappings.
type Decision struct {
	Allowed    bool
	Role       string   // role derived from mappings (or default role)
	GroupNames []string // groups derived from mappings
}

// Provider is a configured OAuth2/OIDC provider.
type Provider struct {
	Cfg    config.ProviderConfig
	oauth  oauth2.Config
	client *http.Client

	mu       sync.Mutex
	verifier *oidc.IDTokenVerifier
	lastErr  time.Time
}

// ErrSSO is returned for any external login failure. Details are logged, not
// shown to the user.
var ErrSSO = errors.New("sso: login failed")

const githubAPI = "https://api.github.com"

// NewProviders builds providers from configuration. Discovery for OIDC
// providers happens lazily so an unreachable IdP does not prevent startup.
func NewProviders(cfgs []config.ProviderConfig, baseURL string) []*Provider {
	var out []*Provider
	for _, c := range cfgs {
		p := &Provider{
			Cfg:    c,
			client: &http.Client{Timeout: 15 * time.Second, Transport: limitAnswers{http.DefaultTransport}},
			oauth: oauth2.Config{
				ClientID:     c.ClientID,
				ClientSecret: c.ClientSecret,
				RedirectURL:  baseURL + "/auth/" + c.ID + "/callback",
				Scopes:       c.Scopes,
			},
		}
		switch c.Type {
		case "github":
			p.oauth.Endpoint = endpoints.GitHub
			if len(p.oauth.Scopes) == 0 {
				p.oauth.Scopes = []string{"read:user", "user:email"}
				if len(c.AllowedOrgs) > 0 {
					p.oauth.Scopes = append(p.oauth.Scopes, "read:org")
				}
			}
		case "google":
			p.Cfg.IssuerURL = googleIssuer
			if len(p.oauth.Scopes) == 0 {
				p.oauth.Scopes = []string{oidc.ScopeOpenID, "email", "profile"}
			}
		case "oidc":
			if len(p.oauth.Scopes) == 0 {
				p.oauth.Scopes = []string{oidc.ScopeOpenID, "email", "profile", "groups"}
			}
		}
		out = append(out, p)
	}
	return out
}

func (p *Provider) isOIDC() bool { return p.Cfg.Type == "google" || p.Cfg.Type == "oidc" }

// isGoogle reports whether the provider signs in with Google: type google,
// or a generic OIDC provider whose issuer is Google's.
func (p *Provider) isGoogle() bool {
	if p.Cfg.Type == "google" {
		return true
	}
	return p.Cfg.Type == "oidc" && strings.EqualFold(strings.TrimRight(strings.TrimSpace(p.Cfg.IssuerURL), "/"), googleIssuer)
}

const googleIssuer = "https://accounts.google.com"

// ForcesReauth reports whether the provider can be asked to authenticate the
// user again and prove it (OIDC prompt=login, max_age=0 and auth_time).
// GitHub cannot: signing in there only confirms the browser's GitHub session.
func (p *Provider) ForcesReauth() bool { return p.isOIDC() }

func (p *Provider) ensureOIDC(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.verifier != nil {
		return nil
	}
	if time.Since(p.lastErr) < 10*time.Second {
		return fmt.Errorf("sso: provider %s discovery recently failed", p.Cfg.ID)
	}
	ctx = oidc.ClientContext(ctx, p.client)
	op, err := oidc.NewProvider(ctx, p.Cfg.IssuerURL)
	if err != nil {
		p.lastErr = time.Now()
		return fmt.Errorf("sso: discovery for %s: %w", p.Cfg.ID, err)
	}
	p.oauth.Endpoint = op.Endpoint()
	p.verifier = op.Verifier(&oidc.Config{ClientID: p.Cfg.ClientID})
	return nil
}

// LoginState is persisted (sealed, in a short-lived cookie) between the
// redirect to the provider and the callback.
type LoginState struct {
	Provider string `json:"p"`
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Expires  int64  `json:"e"`
	// Reauth asks an OIDC provider to authenticate the user again rather
	// than reuse its session; Started is when the request was made.
	Reauth  bool  `json:"r,omitempty"`
	Started int64 `json:"t,omitempty"`
}

// StateTTL bounds how long a login may take at the provider.
const StateTTL = 10 * time.Minute

// AuthURL starts a login. It returns the provider URL and the state to seal.
//
// With reauth, OIDC providers are asked to authenticate the user again
// (prompt=login, max_age=0), and Exchange checks that they did. GitHub has no
// such option, so it only confirms the user's GitHub session.
func (p *Provider) AuthURL(ctx context.Context, reauth bool) (string, *LoginState, error) {
	if p.isOIDC() {
		if err := p.ensureOIDC(ctx); err != nil {
			return "", nil, err
		}
	}
	st := &LoginState{
		Provider: p.Cfg.ID,
		State:    secure.RandomToken(32),
		Nonce:    secure.RandomToken(32),
		Verifier: oauth2.GenerateVerifier(),
		Expires:  time.Now().Add(StateTTL).Unix(),
		Reauth:   reauth && p.isOIDC(),
		Started:  time.Now().Unix(),
	}
	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(st.Verifier)}
	if p.isOIDC() {
		opts = append(opts, oidc.Nonce(st.Nonce))
	}
	switch {
	case st.Reauth:
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	case p.Cfg.Type == "google":
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "select_account"))
	}
	if p.isGoogle() && len(p.Cfg.AllowedDomains) == 1 {
		// Only a hint for Google's account chooser; Authorize enforces it.
		opts = append(opts, oauth2.SetAuthURLParam("hd", p.Cfg.AllowedDomains[0]))
	}
	return p.oauth.AuthCodeURL(st.State, opts...), st, nil
}

// Exchange completes a login: it validates state, exchanges the code (with
// PKCE) and returns the verified identity.
func (p *Provider) Exchange(ctx context.Context, st *LoginState, gotState, code string) (*Identity, error) {
	if st == nil || st.Provider != p.Cfg.ID || time.Now().Unix() > st.Expires {
		return nil, fmt.Errorf("%w: state expired or for another provider", ErrSSO)
	}
	if gotState == "" || !secure.Equal(gotState, st.State) {
		return nil, fmt.Errorf("%w: state mismatch", ErrSSO)
	}
	if code == "" || len(code) > 2048 {
		return nil, fmt.Errorf("%w: missing code", ErrSSO)
	}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, p.client)
	if p.isOIDC() {
		if err := p.ensureOIDC(ctx); err != nil {
			return nil, err
		}
	}
	tok, err := p.oauth.Exchange(ctx, code, oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return nil, fmt.Errorf("%w: token exchange: %v", ErrSSO, err)
	}
	if p.isOIDC() {
		return p.oidcIdentity(ctx, tok, st)
	}
	return p.githubIdentity(ctx, tok)
}

func (p *Provider) oidcIdentity(ctx context.Context, tok *oauth2.Token, st *LoginState) (*Identity, error) {
	nonce := st.Nonce
	raw, ok := tok.Extra("id_token").(string)
	if !ok || raw == "" {
		return nil, fmt.Errorf("%w: no id_token", ErrSSO)
	}
	idt, err := p.verifier.Verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("%w: id_token: %v", ErrSSO, err)
	}
	if !secure.Equal(idt.Nonce, nonce) {
		return nil, fmt.Errorf("%w: nonce mismatch", ErrSSO)
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		return nil, fmt.Errorf("%w: claims: %v", ErrSSO, err)
	}
	if st.Reauth && !freshAuthTime(claims["auth_time"], st.Started) {
		return nil, fmt.Errorf("%w: provider did not authenticate the user again", ErrSSO)
	}
	id := &Identity{Provider: p.Cfg.ID, Subject: idt.Subject}
	id.Email, _ = claims["email"].(string)
	id.EmailVerified = claimBool(claims["email_verified"])
	id.Name, _ = claims["name"].(string)
	id.Username, _ = claims["preferred_username"].(string)
	unread := id.readGroups(claims, p.Cfg.GroupsClaim)
	if hd, ok := claims["hd"].(string); ok {
		// A domain that lower-cases to another domain's spelling stays
		// empty, so it matches no allowed domain.
		if d, ok := mail.NormalizeDomain(hd); ok {
			id.HostedDomain = d
		}
	}

	// Some IdPs (e.g. Authelia, Authentik) only release email/groups from the
	// userinfo endpoint; merge it in when the ID token lacks them.
	if id.Email == "" || len(id.Groups) == 0 {
		ui, uc, err := p.userInfo(ctx, tok, id.Subject)
		if err == nil && ui != nil {
			if id.Email == "" {
				id.Email = ui.Email
				id.EmailVerified = ui.EmailVerified
			}
			if len(id.Groups) == 0 {
				unread = cmp.Or(id.readGroups(uc, p.Cfg.GroupsClaim), unread)
			}
		}
		if _, told := claims[p.Cfg.GroupsClaim]; len(id.Groups) == 0 {
			if id.GroupsErr = unread; !told && unread == nil {
				id.GroupsErr = err
			}
		}
	}
	return finishIdentity(id)
}

// userInfo asks the provider's userinfo endpoint about subject. All it returns
// is nil when the provider has none.
func (p *Provider) userInfo(ctx context.Context, tok *oauth2.Token, subject string) (*oidc.UserInfo, map[string]any, error) {
	ctx = oidc.ClientContext(ctx, p.client)
	op, err := oidc.NewProvider(ctx, p.Cfg.IssuerURL)
	if err != nil {
		return nil, nil, err
	}
	if op.UserInfoEndpoint() == "" {
		return nil, nil, nil
	}
	ui, err := op.UserInfo(ctx, oauth2.StaticTokenSource(tok))
	if err != nil {
		return nil, nil, err
	}
	if ui.Subject != subject {
		return nil, nil, errors.New("userinfo is about another subject")
	}
	var claims map[string]any
	if err := ui.Claims(&claims); err != nil {
		return nil, nil, err
	}
	return ui, claims, nil
}

func (p *Provider) githubIdentity(ctx context.Context, tok *oauth2.Token) (*Identity, error) {
	client := p.oauth.Client(ctx, tok)
	var user struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
		Name  string `json:"name"`
	}
	if err := getJSON(ctx, client, githubAPI+"/user", &user); err != nil || user.ID == 0 {
		return nil, fmt.Errorf("%w: github user: %v", ErrSSO, err)
	}
	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := getJSON(ctx, client, githubAPI+"/user/emails", &emails); err != nil {
		return nil, fmt.Errorf("%w: github emails: %v", ErrSSO, err)
	}
	id := &Identity{Provider: p.Cfg.ID, Subject: fmt.Sprint(user.ID), Name: user.Name, Username: user.Login}
	for _, e := range emails {
		if e.Primary && e.Verified {
			id.Email, id.EmailVerified = e.Email, true
		}
	}
	if len(p.Cfg.AllowedOrgs) > 0 {
		var orgs []struct {
			Login string `json:"login"`
		}
		if err := getJSON(ctx, client, githubAPI+"/user/orgs?per_page=100", &orgs); err != nil {
			return nil, fmt.Errorf("%w: github orgs: %v", ErrSSO, err)
		}
		for _, o := range orgs {
			id.Orgs = append(id.Orgs, strings.ToLower(o.Login))
		}
	}
	return finishIdentity(id)
}

// maxSSOSubject and maxSSOEmail bound what a provider returns, as every
// database keeps it: OpenID Connect allows at most 255 characters for a
// subject, and an email address has at most 254 (RFC 5321).
const (
	maxSSOSubject = 255
	maxSSOEmail   = 254
)

func finishIdentity(id *Identity) (*Identity, error) {
	raw := id.Email
	email, emailOK := mail.NormalizeAddress(id.Email)
	id.Email = email
	if id.Subject == "" {
		return nil, fmt.Errorf("%w: missing subject", ErrSSO)
	}
	if len(id.Subject) > maxSSOSubject {
		return nil, fmt.Errorf("%w: subject longer than %d bytes", ErrSSO, maxSSOSubject)
	}
	// Subjects are compared exactly, except on MySQL, which ignores
	// trailing spaces: "jdoe " would find the link of "jdoe".
	if !plainSubject(id.Subject) {
		return nil, fmt.Errorf("%w: subject has surrounding white space or control characters", ErrSSO)
	}
	if id.Email == "" || !id.EmailVerified {
		return nil, fmt.Errorf("%w: provider did not return a verified email address", ErrSSO)
	}
	if len(id.Email) > maxSSOEmail {
		return nil, fmt.Errorf("%w: email address longer than %d bytes", ErrSSO, maxSSOEmail)
	}
	// Accounts link by email address, so an address that lower-cases to
	// another mailbox's spelling ("İ" to "i") must not reach the lookup.
	if !emailOK {
		return nil, fmt.Errorf("%w: email address %q does not compare safely", ErrSSO, raw)
	}
	// The allowlist matches the part after the last "@": "a@b@corp.example"
	// is no address at corp.example, and no address at all.
	if !mail.ValidAddress(id.Email) {
		return nil, fmt.Errorf("%w: email address %q is not a valid address", ErrSSO, raw)
	}
	return id, nil
}

// plainSubject reports whether a subject is valid UTF-8 without control
// characters or surrounding white space.
func plainSubject(s string) bool {
	if !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// Authorize applies the provider's allowlist and claim mappings.
func (p *Provider) Authorize(id *Identity) Decision {
	c := p.Cfg
	d := Decision{Role: c.DefaultRole}
	domain := ""
	if at := strings.LastIndexByte(id.Email, '@'); at >= 0 {
		domain = id.Email[at+1:]
	}
	// Internationalized domains match in either spelling, as the accounts'
	// addresses do.
	allowedDomain := func(d string) bool {
		return d != "" && slices.ContainsFunc(c.AllowedDomains, func(a string) bool { return mail.SameDomain(a, d) })
	}
	domainOK := allowedDomain(domain)
	if p.isGoogle() && domainOK {
		// Anyone can create a personal Google account for an address they
		// receive mail at. Only accounts managed by an allowed Google
		// Workspace domain ("hd" claim) match by domain.
		domainOK = allowedDomain(id.HostedDomain)
	}
	if slices.ContainsFunc(c.AllowedEmails, func(a string) bool { return mail.SameAddress(a, id.Email) }) || domainOK {
		d.Allowed = true
	}
	for _, o := range c.AllowedOrgs {
		if slices.Contains(id.Orgs, strings.ToLower(o)) {
			d.Allowed = true
		}
	}
	// Role mappings: the most privileged matching mapping wins.
	best := ""
	for _, m := range c.RoleMappings {
		if slices.Contains(id.Groups, m.Claim) {
			d.Allowed = true
			if roleRank(m.Value) > roleRank(best) {
				best = m.Value
			}
		}
	}
	if best != "" {
		d.Role = best
	}
	for _, m := range c.GroupMappings {
		if slices.Contains(id.Groups, m.Claim) {
			d.Allowed = true
			if !slices.Contains(d.GroupNames, m.Value) {
				d.GroupNames = append(d.GroupNames, m.Value)
			}
		}
	}
	return d
}

func roleRank(r string) int {
	switch r {
	case "admin":
		return 4
	case "operator":
		return 3
	case "viewer":
		return 2
	case "user":
		return 1
	}
	return 0
}

func getJSON(ctx context.Context, c *http.Client, url string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

// readGroups takes the groups from claims. It returns an error when these say
// that there are some, but not which: Entra ID leaves them out when there are
// too many, and says where to ask instead.
func (id *Identity) readGroups(claims map[string]any, name string) error {
	v := claims[name]
	id.Groups = claimStrings(v)
	elsewhere, _ := claims["_claim_names"].(map[string]any)
	if _, ok := elsewhere[name]; ok || name == "groups" && claimBool(claims["hasgroups"]) {
		return errors.New("the user has too many groups for the provider to list them; let it send only those that are assigned to the application")
	}
	if list, ok := v.([]any); len(id.Groups) == 0 && v != nil && v != "" && !(ok && len(list) == 0) {
		return fmt.Errorf("the claim %q is not a list of names", name)
	}
	return nil
}

func claimBool(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return t == "true"
	}
	return false
}

func claimStrings(v any) []string {
	switch t := v.(type) {
	case string:
		if t == "" {
			return nil
		}
		return []string{t}
	case []any:
		var out []string
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// freshAuthTime reports whether the auth_time claim is no earlier than the
// start of the request (with a minute of clock skew).
func freshAuthTime(v any, started int64) bool {
	var t int64
	switch n := v.(type) {
	case float64:
		t = int64(n)
	case json.Number:
		t, _ = n.Int64()
	default:
		return false
	}
	return t >= started-60
}

// maxAnswer is the most that is read of one answer of a provider.
const maxAnswer = 4 << 20

// limitAnswers ends answers after maxAnswer: they are read into memory whole.
type limitAnswers struct{ http.RoundTripper }

func (l limitAnswers) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := l.RoundTripper.RoundTrip(r)
	if err == nil {
		resp.Body = http.MaxBytesReader(nil, resp.Body, maxAnswer)
	}
	return resp, err
}

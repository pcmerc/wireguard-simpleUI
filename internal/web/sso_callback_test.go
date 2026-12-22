package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
)

// tokenCounter is an OIDC provider that knows no code and counts the
// requests for a token.
func tokenCounter(t *testing.T, e *env) *atomic.Int64 {
	t.Helper()
	var asked atomic.Int64
	mux := http.NewServeMux()
	idp := httptest.NewServer(mux)
	t.Cleanup(idp.Close)
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": idp.URL, "authorization_endpoint": idp.URL + "/authorize", "token_endpoint": idp.URL + "/token",
			"jwks_uri": idp.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
	})
	e.srv.providers["corp"] = auth.NewProviders([]config.ProviderConfig{{ID: "corp", Type: "oidc", DisplayName: "Corp",
		IssuerURL: idp.URL, ClientID: "wgsui", ClientSecret: "secret"}}, e.ts.URL)[0]
	return &asked
}

// startSSO starts a single sign-on and returns its state and its cookie.
func (e *env) startSSO() (state string, cookie *http.Cookie) {
	e.t.Helper()
	r := e.anon().get("/auth/corp/start")
	if r.StatusCode != http.StatusFound {
		e.t.Fatalf("start: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	u, err := url.Parse(r.Header.Get("Location"))
	if err != nil {
		e.t.Fatal(err)
	}
	for _, c := range r.Cookies() {
		if c.Name == e.srv.cookieName("wgsui_sso") {
			return u.Query().Get("state"), c
		}
	}
	e.t.Fatal("no state cookie")
	return "", nil
}

func (e *env) ssoCallback(state, code string, cookie *http.Cookie) string {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.ts.URL+"/auth/corp/callback?state="+url.QueryEscape(state)+"&code="+code, nil)
	req.AddCookie(cookie)
	return e.anon().do(req).Header.Get("Location")
}

// Each single sign-on is answered once, whatever the browser does with its
// cookie: an answer makes the server ask the provider for tokens.
func TestSSOCallbackAnsweredOnce(t *testing.T) {
	e := newEnv(t)
	asked := tokenCounter(t, e)
	e.srv.ssoCallback = auth.NewRateLimiter(1000)
	state, cookie := e.startSSO()
	first := int64(0)
	for i := range 5 {
		if to := e.ssoCallback(state, "code"+strconv.Itoa(i), cookie); to != "/login?error=login.err_sso" {
			t.Fatalf("callback %d: %s", i, to)
		}
		if i == 0 {
			first = asked.Load() // a request may be made in two ways
		}
	}
	if first == 0 || asked.Load() != first {
		t.Fatalf("%d token requests for the first answer, %d for five", first, asked.Load())
	}
	// Another sign-on is not affected.
	state, cookie = e.startSSO()
	e.ssoCallback(state, "code", cookie)
	if asked.Load() == first {
		t.Fatal("another sign-on was not answered")
	}
}

// Answers are limited per address, apart from the sign-ins started.
func TestSSOCallbackLimited(t *testing.T) {
	e := newEnv(t)
	asked := tokenCounter(t, e)
	e.srv.loginIP = auth.NewRateLimiter(100)
	_, cookie := e.startSSO()
	limited := 0
	for range 30 {
		if e.ssoCallback("wrong", "code", cookie) == "/login?error=login.err_rate_limited" {
			limited++
		}
	}
	if limited < 5 || limited > 10 { // the limit refills by one in 3 seconds
		t.Errorf("%d of 30 callbacks limited", limited)
	}
	if asked.Load() != 0 {
		t.Errorf("%d token requests for a wrong state", asked.Load())
	}
	e.srv.loginIP = auth.NewRateLimiter(1)
	e.srv.ssoCallback = auth.NewRateLimiter(5)
	state, cookie := e.startSSO()
	if to := e.ssoCallback(state, "code", cookie); to != "/login?error=login.err_sso" || asked.Load() == 0 {
		t.Errorf("the answer to the last sign-in the address may start: %s", to)
	}
}

func TestAnsweredSSOBounded(t *testing.T) {
	var a answeredSSO
	t0 := time.Now()
	for i := range maxAnswered + 5 {
		if !a.first(strconv.Itoa(i), t0) {
			t.Fatalf("state %d was answered", i)
		}
	}
	if len(a.seen) != maxAnswered || len(a.order) != maxAnswered {
		t.Fatalf("%d states remembered, %d in order", len(a.seen), len(a.order))
	}
	if a.first(strconv.Itoa(maxAnswered+4), t0) {
		t.Fatal("answered twice")
	}
	if a.first("6", t0.Add(auth.StateTTL)) {
		t.Fatal("answered twice while its state is valid")
	}
	// Forgotten once no state can be valid any more.
	if !a.first("new", t0.Add(3*auth.StateTTL)) || len(a.seen) != 1 || len(a.order) != 1 {
		t.Fatalf("%d states remembered, %d in order", len(a.seen), len(a.order))
	}
}

// The sign-in page shows errors it has a text for, and nothing else a link
// says.
func TestLoginErrorShowsKnownTextOnly(t *testing.T) {
	e := newEnv(t)
	text := "login.err_Your account is locked. Call 555 0100"
	if r := e.anon().get("/login?error=" + url.QueryEscape(text)); r.StatusCode != http.StatusOK || strings.Contains(r.Body, "555 0100") {
		t.Errorf("text of a link shown (%d)", r.StatusCode)
	}
	if r := e.anon().get("/login?error=login.err_sso"); !strings.Contains(r.Body, e.srv.i18n.T("en", "login.err_sso")) {
		t.Error("a known error is not shown")
	}
}

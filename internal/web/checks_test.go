package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/auth/webauthntest"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// Sessions end: at their end, when idle, dated ahead, with the account.
func TestSessionEnds(t *testing.T) {
	now := time.Now().Unix()
	for name, sql := range map[string]string{
		"expired":  fmt.Sprintf("UPDATE sessions SET expires_at = %d", now),
		"idle":     fmt.Sprintf("UPDATE sessions SET last_seen = %d", now-8*3600*24*30),
		"ahead":    fmt.Sprintf("UPDATE sessions SET created_at = %d, last_seen = %d", now+7200, now+7200),
		"disabled": "UPDATE app_users SET disabled = TRUE WHERE username = 'dave'",
		"deleted":  "DELETE FROM app_users WHERE username = 'dave'",
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.user("dave", rbac.RoleUser)
			b := e.login("dave")
			if b.get("/clients").StatusCode != http.StatusOK {
				t.Fatal("not signed in")
			}
			storetest.Exec(t, e.svc.Store, sql)
			csrf := b.csrf()
			if r := b.get("/clients"); r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), "/login") {
				t.Errorf("GET: %d %s", r.StatusCode, r.Header.Get("Location"))
			}
			if r := b.post("/profile", url.Values{"display_name": {"x"}, "csrf_token": {csrf}}); !strings.HasPrefix(r.Header.Get("Location"), "/login") {
				t.Errorf("POST: %d %s", r.StatusCode, r.Header.Get("Location"))
			}
			ss, err := e.svc.Store.ListSessions(context.Background(), e.users["dave"].ID, now, 0)
			if err != nil || len(ss) != 0 {
				t.Errorf("sessions left: %d %v", len(ss), err)
			}
		})
	}
}

// A cookie that the server did not give is no token.
func TestShortFormToken(t *testing.T) {
	e := newEnv(t)
	b := e.login("admin")
	form := url.Values{"name": {"x"}, "csrf_token": {"x"}}
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/clients", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	u, _ := url.Parse(e.ts.URL)
	for _, c := range b.c.Jar.Cookies(u) {
		if c.Name == "wgsui_csrf" {
			c.Value = "x"
		}
		req.AddCookie(c)
	}
	if r := e.anon().do(req); r.StatusCode != http.StatusForbidden {
		t.Fatalf("%d", r.StatusCode)
	}
}

// Without sign-in by password, neither a password nor a passkey signs in.
func TestWithoutLocalLogin(t *testing.T) {
	e := passkeyEnv(t)
	e.user("dave", rbac.RoleUser)
	a := webauthntest.New(pkOrigin)
	e.login("dave").addPasskey(a, "Key")
	b := e.anon()
	b.get("/login")
	reply, _ := b.begin("/login/passkey/begin")
	body, err := a.Get(reply.Options, nil)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.cfg.Auth.LocalLogin = false
	if r := b.post("/login/passkey", url.Values{"credential": {string(body)}}); r.StatusCode != http.StatusForbidden {
		t.Errorf("passkey: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if r := b.post("/login", url.Values{"username": {"admin"}, "password": {testPassword}}); r.StatusCode != http.StatusForbidden {
		t.Errorf("password: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if b.get("/clients").StatusCode == http.StatusOK {
		t.Error("signed in")
	}
}

// Each limit of its own: sign-ins by address, second steps by session and
// address, with a code and with a passkey.
func TestSignInLimitsAlone(t *testing.T) {
	setup := func(t *testing.T) *env {
		e := passkeyEnv(t)
		e.user("dave", rbac.RoleUser)
		a := webauthntest.New(pkOrigin)
		e.login("dave").addPasskey(a, "Key")
		e.enableApp(e.users["dave"].ID)
		big := func() *auth.RateLimiter { return auth.NewRateLimiter(100000) }
		e.srv.loginIP, e.srv.loginNet, e.srv.loginUser, e.srv.mfa, e.srv.mfaSignIn = big(), big(), big(), big(), big()
		return e
	}
	t.Run("password by address", func(t *testing.T) {
		e := setup(t)
		e.srv.loginIP = auth.NewRateLimiter(3)
		b := e.anon()
		b.get("/login")
		n := 0
		for i := range 6 {
			if r := b.post("/login", url.Values{"username": {fmt.Sprint("nobody", i)}, "password": {"x"}}); r.StatusCode == http.StatusTooManyRequests {
				n++
			}
		}
		if n != 3 {
			t.Errorf("%d limited", n)
		}
		// The right password does not get through either.
		if r := b.post("/login", url.Values{"username": {"admin"}, "password": {testPassword}}); r.StatusCode != http.StatusTooManyRequests {
			t.Errorf("right password: %d", r.StatusCode)
		}
		if _, status := b.begin("/login/passkey/begin"); status != http.StatusTooManyRequests {
			t.Errorf("passkey begin: %d", status)
		}
	})
	for _, how := range []string{"code", "passkey"} {
		for _, by := range []string{"session", "address", "account"} {
			t.Run(how+" by "+by, func(t *testing.T) {
				e := setup(t)
				b := e.passwordStep("dave")
				var sess string
				u, _ := url.Parse(e.ts.URL)
				for _, c := range b.c.Jar.Cookies(u) {
					if c.Name == "wgsui_session" {
						sess = secure.HashToken(c.Value)
					}
				}
				key := map[string]string{"session": sess, "address": "ip:127.0.0.1", "account": e.users["dave"].ID}[by]
				lim := auth.NewRateLimiterPer(5, time.Hour)
				if by == "account" {
					e.srv.mfaSignIn = lim
				} else {
					e.srv.mfa = lim
				}
				for lim.Allow(key) {
				}
				path, v := "/login/2fa", url.Values{"code": {"000000"}}
				if how == "passkey" {
					path, v = "/login/2fa/passkey", url.Values{"credential": {"{}"}}
				}
				r := b.post(path, v)
				if !strings.Contains(r.Header.Get("Location"), "err_rate_limited") {
					t.Fatalf("%d %s", r.StatusCode, r.Header.Get("Location"))
				}
				if _, err := e.svc.Store.GetSession(context.Background(), sess); err == nil {
					t.Error("the pending session is still there")
				}
			})
		}
	}
}

// The user handle must name the account whose passkey it is.
func TestPasskeyOfAnother(t *testing.T) {
	e := passkeyEnv(t)
	e.user("dave", rbac.RoleUser)
	eve := e.user("eve", rbac.RoleUser)
	a := webauthntest.New(pkOrigin)
	e.login("dave").addPasskey(a, "Key")
	b := e.anon()
	b.get("/login")
	reply, _ := b.begin("/login/passkey/begin")
	a.Credentials[0].UserHandle = []byte(eve.ID)
	body, err := a.Get(reply.Options, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r := b.post("/login/passkey", url.Values{"credential": {string(body)}}); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("%d %s", r.StatusCode, r.Header.Get("Location"))
	}
}

// Adding a passkey needs a recent sign-in at its end too, and is limited.
func TestAddPasskeyChecks(t *testing.T) {
	e := passkeyEnv(t)
	dave := e.user("dave", rbac.RoleUser)
	a := webauthntest.New(pkOrigin)
	b := e.login("dave")
	reply, _ := b.begin("/profile/passkeys/begin")
	body, _, err := a.Create(reply.Options)
	if err != nil {
		t.Fatal(err)
	}
	e.later()
	if r := b.post("/profile/passkeys", url.Values{"credential": {string(body)}, "name": {"x"}}); !strings.Contains(r.Header.Get("Location"), "/reauth") {
		t.Errorf("without a recent sign-in: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if n, _ := e.svc.Store.ListPasskeys(context.Background(), dave.ID); len(n) != 0 {
		t.Error("added")
	}
	b = e.login("dave")
	for e.srv.mfa.Allow("enrol:" + dave.ID) {
	}
	r := b.addPasskey(a, "y")
	if n, _ := e.svc.Store.ListPasskeys(context.Background(), dave.ID); len(n) != 0 {
		t.Errorf("added over the limit: %d", r.StatusCode)
	}
	// Nor more than MaxPasskeys.
	e.srv.mfa = auth.NewRateLimiter(1000)
	b = e.login("dave")
	for i := range store.MaxPasskeys + 2 {
		reply, st := b.begin("/profile/passkeys/begin")
		if reply.Options == nil {
			if i < store.MaxPasskeys {
				t.Fatal(i, st, reply)
			}
			continue
		}
		body, _, err := webauthntest.New(pkOrigin).Create(reply.Options)
		if err != nil {
			t.Fatal(err)
		}
		b.post("/profile/passkeys", url.Values{"credential": {string(body)}, "name": {fmt.Sprint(i)}})
	}
	if n, _ := e.svc.Store.ListPasskeys(context.Background(), dave.ID); len(n) != store.MaxPasskeys {
		t.Errorf("%d passkeys", len(n))
	}
}

// Metrics need the token when there is one, and there are none when they are off.
func TestMetricsOff(t *testing.T) {
	e := newEnv(t)
	req := func(tok string) int {
		r, _ := http.NewRequest(http.MethodGet, e.ts.URL+"/metrics", nil)
		if tok != "" {
			r.Header.Set("Authorization", "Bearer "+tok)
		}
		return e.anon().do(r).StatusCode
	}
	tok := e.srv.cfg.Metrics.Token
	e.srv.cfg.Metrics.AllowUnauthenticated = true
	if n := req(""); n != http.StatusUnauthorized { // a token wins
		t.Errorf("with a token: %d", n)
	}
	e.srv.cfg.Metrics.AllowUnauthenticated, e.srv.cfg.Metrics.Token = false, ""
	if n := req(""); n != http.StatusUnauthorized {
		t.Errorf("no token: %d", n)
	}
	e.srv.cfg.Metrics.Token, e.srv.cfg.Metrics.Enabled = tok, false
	if n := req(tok); n != http.StatusNotFound {
		t.Errorf("off: %d", n)
	}
}

// What a form of an account or group may not hold.
func TestAccountFields(t *testing.T) {
	e := newEnv(t)
	a := e.login("admin")
	for name, v := range map[string]url.Values{
		"role":     {"role": {"root"}},
		"no role":  {"role": {""}},
		"quota":    {"client_quota": {"-5"}},
		"quota2":   {"client_quota": {"10001"}},
		"username": {"username": {"A B"}},
		"display":  {"display_name": {strings.Repeat("x", 200)}},
	} {
		form := url.Values{"username": {"mallory"}, "role": {"user"}, "password": {testPassword}}
		for k, x := range v {
			form[k] = x
		}
		if r := a.post("/users", form); r.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d", name, r.StatusCode)
		}
	}
	if n, _ := e.svc.Store.CountUsers(context.Background()); n != 1 {
		t.Errorf("%d accounts", n)
	}
	for _, q := range []string{"-5", "10001", "x"} {
		if r := a.post("/groups", url.Values{"name": {"G"}, "client_quota": {q}}); r.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("group quota %s: %d", q, r.StatusCode)
		}
	}
	e.user("dave", rbac.RoleUser)
	if r := a.post("/users", url.Values{"username": {"dave"}, "role": {"user"}, "password": {testPassword}}); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "already exists") {
		t.Errorf("same name: %d", r.StatusCode)
	}
}

// Every one-time link action, and what stops a link from working.
func TestLinkStopsWorking(t *testing.T) {
	e := newEnv(t)
	op := e.group("ops")
	e.user("oper", rbac.RoleOperator, "ops")
	owner := e.user("owner", rbac.RoleUser)
	c := e.client("phone", op.ID, owner.ID)
	b := e.login("oper")
	path := b.newLink(c, nil)
	x := func(q string) { t.Helper(); storetest.Exec(t, e.svc.Store, q) }
	anon := e.anon()
	s := e.srv
	s.otl = auth.NewRateLimiterPer(500, time.Hour)
	for what, q := range map[string][2]string{
		"client off":       {"UPDATE clients SET enabled = FALSE", "UPDATE clients SET enabled = TRUE"},
		"client expired":   {"UPDATE clients SET expires_at = 5", "UPDATE clients SET expires_at = 0"},
		"owner off":        {"UPDATE app_users SET disabled = TRUE WHERE username = 'owner'", "UPDATE app_users SET disabled = FALSE"},
		"creator off":      {"UPDATE app_users SET disabled = TRUE WHERE username = 'oper'", "UPDATE app_users SET disabled = FALSE"},
		"creator a viewer": {"UPDATE app_users SET role = 'viewer' WHERE username = 'oper'", "UPDATE app_users SET role = 'operator' WHERE username = 'oper'"},
		"creator left":     {"DELETE FROM group_members", fmt.Sprintf("INSERT INTO group_members (user_id, group_id) SELECT id, '%s' FROM app_users WHERE username = 'oper'", op.ID)},
		"link expired":     {"UPDATE one_time_links SET expires_at = 5", "UPDATE one_time_links SET expires_at = 99999999999"},
		"link used":        {"UPDATE one_time_links SET used_at = 5", "UPDATE one_time_links SET used_at = 0"},
	} {
		x(q[0])
		for _, do := range []func() result{
			func() result { return anon.get(path) },
			func() result { return anon.post(path+"/download", nil) },
			func() result { return anon.post(path+"/qr", nil) },
			func() result { return anon.post(path+"/setup", url.Values{"public_key": {"x"}}) },
		} {
			if r := do(); r.StatusCode != http.StatusNotFound || strings.Contains(r.Body, "PrivateKey") || strings.Contains(r.Body, "phone") {
				t.Errorf("%s: %s %d", what, r.Request.URL.Path, r.StatusCode)
			}
		}
		x(q[1])
	}
	if r := anon.get(path); r.StatusCode != http.StatusOK {
		t.Fatal(r.StatusCode)
	}
	// By address.
	s.otl = auth.NewRateLimiterPer(3, time.Hour)
	for i := range 4 {
		if r := anon.get(path); (r.StatusCode == http.StatusOK) != (i < 3) {
			t.Errorf("%d: %d", i, r.StatusCode)
		}
	}
	if r := anon.post(path+"/download", nil); r.StatusCode != http.StatusTooManyRequests {
		t.Error(r.StatusCode)
	}
	s.otl = auth.NewRateLimiterPer(50, time.Hour)
	if r := anon.post(path+"/download", nil); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "PrivateKey") {
		t.Error(r.StatusCode)
	}
	if r := anon.post(path+"/download", nil); r.StatusCode != http.StatusNotFound {
		t.Error("used twice", r.StatusCode)
	}
}

// The limits of emailed links: each of the three alone.
func TestMailLimitsAlone(t *testing.T) {
	for _, which := range []string{"minute", "day", "all"} {
		t.Run(which, func(t *testing.T) {
			e := newEnv(t)
			e.enableMail()
			c := e.client("phone", "", "")
			storetest.Exec(t, e.svc.Store, "UPDATE clients SET email = 'x@example.com'")
			b := e.login("admin")
			full := auth.NewRateLimiterPer(1, time.Hour)
			switch which {
			case "minute":
				e.srv.mailSend = full
			case "day":
				e.srv.linkDaily = full
			case "all":
				e.srv.linkGlobal = full
			}
			for i, want := range []string{"flash.link_emailed", "flash.err_rate_limited"} {
				r := b.post("/clients/"+c.ID+"/otl", url.Values{"action": {"email"}})
				if l := r.Header.Get("Location"); !strings.HasSuffix(l, want) {
					t.Errorf("%d: %d %s", i, r.StatusCode, l)
				}
			}
		})
	}
}

// Single sign-on of an account with a second factor asks for it, and one that
// ends while it is linked does not sign in.
func TestSSOWhileAccountChanges(t *testing.T) {
	const linked = "CREATE TRIGGER x AFTER INSERT ON audit_log WHEN NEW.action = 'user.sso_linked' BEGIN "
	setup := func(t *testing.T) (*env, *oidcProvider, *store.User) {
		e := newEnv(t)
		p := newOIDCProvider(t, e, config.ProviderConfig{})
		erin := e.user("erin", rbac.RoleUser)
		storetest.Exec(t, e.svc.Store, "UPDATE app_users SET email = 'jo@corp.example', email_verified = TRUE WHERE id = '"+erin.ID+"'")
		return e, p, erin
	}
	in := func(p *oidcProvider, more string) (to string, signedIn bool) {
		b := p.e.anon()
		u, err := url.Parse(b.get("/auth/corp/start" + more).Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		p.nonce = u.Query().Get("nonce")
		if u.Query().Get("max_age") == "0" {
			p.claims = map[string]any{"auth_time": time.Now().Unix()}
		}
		to = b.get("/auth/corp/callback?state=" + url.QueryEscape(u.Query().Get("state")) + "&code=c").Header.Get("Location")
		return to, b.get("/clients").StatusCode == http.StatusOK
	}
	for name, trigger := range map[string]string{
		"disabled at once": "CREATE TRIGGER x AFTER INSERT ON sso_identities BEGIN UPDATE app_users SET disabled = TRUE WHERE id = NEW.user_id; END",
		"disabled":         linked + "UPDATE app_users SET disabled = TRUE; END",
		"unlinked":         linked + "DELETE FROM sso_identities; END",
		"deleted":          linked + "DELETE FROM app_users WHERE username = 'erin'; END",
	} {
		t.Run(name, func(t *testing.T) {
			e, p, _ := setup(t)
			e.sqliteOnly()
			storetest.Exec(t, e.svc.Store, trigger)
			if to, ok := in(p, ""); to != "/login?error=login.err_sso" || ok {
				t.Errorf("%s, signed in: %t", to, ok)
			}
		})
	}
	t.Run("second factor", func(t *testing.T) {
		e, p, erin := setup(t)
		if to, ok := in(p, "?next=/clients"); to != "/clients" || !ok {
			t.Fatalf("%s, signed in: %t", to, ok)
		}
		e.enableApp(erin.ID)
		for _, more := range []string{"?next=/clients", "?reauth=1&next=/clients"} {
			if to, ok := in(p, more); to != "/login/2fa?next=%2Fclients" || ok {
				t.Errorf("%s: %s, signed in: %t", more, to, ok)
			}
		}
	})
	t.Run("second factor meanwhile", func(t *testing.T) {
		e, p, _ := setup(t)
		e.sqliteOnly()
		storetest.Exec(t, e.svc.Store, linked+"UPDATE app_users SET totp_enabled = TRUE; END")
		if to, ok := in(p, ""); to != "/login/2fa?next=%2F" || ok {
			t.Errorf("%s, signed in: %t", to, ok)
		}
	})
	t.Run("one address, two accounts", func(t *testing.T) {
		e, p, _ := setup(t)
		e.user("eve", rbac.RoleAdmin)
		storetest.Exec(t, e.svc.Store, "UPDATE app_users SET email = 'jo@corp.example', email_verified = TRUE WHERE username = 'eve'")
		if to, ok := in(p, ""); to != "/login?error=login.err_sso" || ok {
			t.Errorf("%s, signed in: %t", to, ok)
		}
	})
}

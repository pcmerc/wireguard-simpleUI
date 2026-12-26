package web

import (
	"context"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

const testPassword = "Test-Passw0rd-123"

type env struct {
	t      *testing.T
	svc    *core.Service
	srv    *Server
	ts     *httptest.Server
	users  map[string]*store.User
	groups map[string]*store.Group
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	log := slog.New(slog.DiscardHandler)

	cfg := config.Default()
	cfg.DataDir = dir
	cfg.WireGuard.Implementation = "mock"
	cfg.Bootstrap.AdminPassword = testPassword
	cfg.Bootstrap.Endpoint = "vpn.example.com"
	cfg.Metrics.Enabled = true
	cfg.Metrics.Token = "metrics-token-0123456789"

	master := secure.RandomBytes(secure.MasterKeySize)
	box, err := secure.NewBox(master)
	if err != nil {
		t.Fatal(err)
	}
	st := storetest.Open(t)
	dev, err := wg.NewDevice("mock", "wg0", filepath.Join(dir, "run"), false, log)
	if err != nil {
		t.Fatal(err)
	}
	svc := &core.Service{
		Cfg: cfg, Store: st, Box: box, Master: master, Device: dev,
		Collector: wg.NewCollector(dev, time.Second, time.Hour, log),
		Firewall:  firewall.NewManager(firewall.NewMemoryRunner(), log),
		Log:       log,
	}
	if err := svc.Init(ctx); err != nil {
		t.Fatal(err)
	}
	set, err := svc.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	set.Require2FARoles = nil
	set.DefaultUserQuota = 2
	set.FirewallBackend = "none"
	if err := svc.SaveSettingsRaw(ctx, set); err != nil {
		t.Fatal(err)
	}
	srv, err := New(svc, log)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	e := &env{t: t, svc: svc, srv: srv, ts: ts, users: map[string]*store.User{}, groups: map[string]*store.Group{}}
	admin, err := st.GetUserByUsername(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	admin.MustChangePassword = false
	if err := st.UpdateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	e.users["admin"] = admin
	return e
}

func (e *env) group(name string) *store.Group {
	e.t.Helper()
	g := &store.Group{Name: name, ClientQuota: -1}
	if err := e.svc.Store.CreateGroup(context.Background(), g); err != nil {
		e.t.Fatal(err)
	}
	e.groups[name] = g
	return g
}

func (e *env) user(name, role string, groups ...string) *store.User {
	e.t.Helper()
	ctx := context.Background()
	h, err := auth.HashPassword(ctx, testPassword)
	if err != nil {
		e.t.Fatal(err)
	}
	u := &store.User{Username: name, Role: role, PasswordHash: h, ClientQuota: -1}
	if err := e.svc.Store.CreateUser(ctx, u); err != nil {
		e.t.Fatal(err)
	}
	var ids []string
	for _, g := range groups {
		ids = append(ids, e.groups[g].ID)
	}
	if err := e.svc.Store.SetUserGroups(ctx, u.ID, ids); err != nil {
		e.t.Fatal(err)
	}
	e.users[name] = u
	return u
}

func (e *env) client(name, groupID, ownerID string) *store.Client {
	e.t.Helper()
	c, err := e.svc.CreateClient(context.Background(), core.ClientInput{Name: name, Enabled: true, Keepalive: -1, GroupID: groupID, OwnerID: ownerID}, e.users["admin"].ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

// browser is a logged-in HTTP client that does not follow redirects.
type browser struct {
	e *env
	c *http.Client
}

func (e *env) anon() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{e: e, c: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (e *env) login(username string) *browser {
	e.t.Helper()
	b := e.anon()
	b.get("/login")
	resp := b.post("/login", url.Values{"username": {username}, "password": {testPassword}})
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") == "/login" {
		e.t.Fatalf("login %s: %d %s", username, resp.StatusCode, resp.Header.Get("Location"))
	}
	return b
}

func (b *browser) csrf() string {
	u, _ := url.Parse(b.e.ts.URL)
	for _, c := range b.c.Jar.Cookies(u) {
		if c.Name == "wgsui_csrf" {
			return c.Value
		}
	}
	return ""
}

type result struct {
	*http.Response
	Body string
}

var versionRe = regexp.MustCompile(`name="version" value="([0-9a-f]+)"`)

// saveClient posts the edit form of client id with the fields v, as a form
// opened just now sends it: with the version its page shows (none when the
// page cannot be opened).
func (b *browser) saveClient(id string, v url.Values) result {
	b.e.t.Helper()
	if m := versionRe.FindStringSubmatch(b.get("/clients/" + id + "/edit").Body); m != nil {
		v.Set("version", m[1])
	}
	return b.post("/clients/"+id, v)
}

func (b *browser) do(req *http.Request) result {
	b.e.t.Helper()
	resp, err := b.c.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return result{resp, string(body)}
}

// What caches may keep is the same for everyone and of this version.
func TestStaticFilesForCaches(t *testing.T) {
	e := newEnv(t)
	page := e.anon().get("/login").Body
	now := regexp.MustCompile(`/static/css/[^"?]+\?v=[^"]+`).FindString(page)
	path, _, ok := strings.Cut(now, "?v=")
	if !ok {
		t.Fatal(page)
	}
	for q, want := range map[string]string{now: "public, max-age=31536000, immutable", path: "public, max-age=3600", path + "?v=other": "no-store"} {
		r := e.anon().get(q) // with no cookie yet
		if r.StatusCode != http.StatusOK || r.Header.Get("Cache-Control") != want || r.Header.Get("Set-Cookie") != "" {
			t.Errorf("%s: %d, %q, cookie %q", q, r.StatusCode, r.Header.Get("Cache-Control"), r.Header.Get("Set-Cookie"))
		}
	}
}

func (b *browser) get(path string) result {
	req, _ := http.NewRequest(http.MethodGet, b.e.ts.URL+path, nil)
	return b.do(req)
}

func (b *browser) post(path string, form url.Values) result {
	if !form.Has("csrf_token") {
		// A copy, as tests post the same form from several goroutines.
		if form = maps.Clone(form); form == nil {
			form = url.Values{}
		}
		form.Set("csrf_token", b.csrf())
	}
	req, _ := http.NewRequest(http.MethodPost, b.e.ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return b.do(req)
}

func (e *env) reload(c *store.Client) *store.Client {
	e.t.Helper()
	got, err := e.svc.Store.GetClient(context.Background(), c.ID)
	if err != nil {
		return nil
	}
	return got
}

// save writes the form fields of c over the stored client.
func (e *env) save(c *store.Client) error {
	e.t.Helper()
	ctx := context.Background()
	prev, err := e.svc.Store.GetClient(ctx, c.ID)
	if err != nil {
		return err
	}
	n, err := e.svc.Store.ClientLocationIDs(ctx, c.ID)
	if err != nil {
		return err
	}
	return e.svc.Store.UpdateClient(ctx, c, store.ClientVersion(prev, n))
}

// hasPassword reports whether hash is one of password.
func hasPassword(hash, password string) bool {
	ok, err := auth.VerifyPassword(context.Background(), hash, password)
	return ok && err == nil
}

// ---- tests ----

func TestSecurityHeaders(t *testing.T) {
	e := newEnv(t)
	r := e.anon().get("/login")
	if r.StatusCode != http.StatusOK {
		t.Fatalf("login page: %d", r.StatusCode)
	}
	for h, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "no-referrer",
	} {
		if got := r.Header.Get(h); got != want {
			t.Errorf("%s = %q, want %q", h, got, want)
		}
	}
	csp := r.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "unsafe-eval") {
		t.Errorf("weak CSP: %s", csp)
	}
}

func TestUnauthenticatedRedirects(t *testing.T) {
	e := newEnv(t)
	b := e.anon()
	for _, p := range []string{"/", "/clients", "/users", "/settings", "/audit", "/profile"} {
		r := b.get(p)
		if r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), "/login") {
			t.Errorf("GET %s: %d %s", p, r.StatusCode, r.Header.Get("Location"))
		}
	}
}

func TestLoginFailureIsGeneric(t *testing.T) {
	e := newEnv(t)
	b := e.anon()
	b.get("/login")
	r1 := b.post("/login", url.Values{"username": {"admin"}, "password": {"wrong-password-1A"}})
	r2 := b.post("/login", url.Values{"username": {"nobody"}, "password": {"wrong-password-1A"}})
	if r1.StatusCode != r2.StatusCode || r1.StatusCode == http.StatusSeeOther {
		t.Fatalf("status differs: %d vs %d", r1.StatusCode, r2.StatusCode)
	}
}

func TestCSRFRequired(t *testing.T) {
	e := newEnv(t)
	b := e.login("admin")
	r := b.post("/clients", url.Values{"name": {"x"}, "csrf_token": {"bogus-token"}})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("bogus CSRF token: %d", r.StatusCode)
	}
	r = b.post("/clients", url.Values{"name": {"x"}, "csrf_token": {""}})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF token: %d", r.StatusCode)
	}
	// Cross-site browser request (Sec-Fetch-Site) is rejected even with a valid token.
	form := url.Values{"name": {"x"}, "csrf_token": {b.csrf()}}
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/clients", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	if r := b.do(req); r.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site request: %d", r.StatusCode)
	}
	// Login itself is CSRF-protected (login CSRF).
	a := e.anon()
	r = a.post("/login", url.Values{"username": {"admin"}, "password": {testPassword}})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("login without CSRF cookie: %d", r.StatusCode)
	}
	if n, _ := e.svc.Store.ListClients(context.Background(), store.ClientScope{All: true}); len(n) != 0 {
		t.Fatal("a client was created despite CSRF failure")
	}
}

func TestLogoutInvalidatesSession(t *testing.T) {
	e := newEnv(t)
	b := e.login("admin")
	if r := b.get("/clients"); r.StatusCode != http.StatusOK {
		t.Fatalf("clients: %d", r.StatusCode)
	}
	b.post("/logout", nil)
	if r := b.get("/clients"); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("after logout: %d", r.StatusCode)
	}
}

func TestRBACIsolation(t *testing.T) {
	e := newEnv(t)
	e.group("red")
	e.group("blue")
	e.user("op", rbac.RoleOperator, "red")
	e.user("view", rbac.RoleViewer, "red")
	alice := e.user("alice", rbac.RoleUser, "red")
	e.user("bob", rbac.RoleUser, "red")

	red := e.client("red-laptop", e.groups["red"].ID, "")
	blue := e.client("blue-laptop", e.groups["blue"].ID, "")
	alices := e.client("alice-phone", "", alice.ID)

	op, view, al, bob := e.login("op"), e.login("view"), e.login("alice"), e.login("bob")

	// Admin-only pages.
	for _, b := range []*browser{op, view, al} {
		for _, p := range []string{"/users", "/groups", "/settings", "/audit"} {
			if r := b.get(p); r.StatusCode != http.StatusForbidden {
				t.Errorf("non-admin GET %s: %d", p, r.StatusCode)
			}
		}
	}
	if r := op.post("/users", url.Values{"username": {"evil"}, "role": {"admin"}, "password": {testPassword}}); r.StatusCode != http.StatusForbidden {
		t.Errorf("operator created user: %d", r.StatusCode)
	}
	if r := op.post("/settings", url.Values{"listen_port": {"1"}}); r.StatusCode != http.StatusForbidden {
		t.Errorf("operator saved settings: %d", r.StatusCode)
	}

	// Listing is scoped.
	list := op.get("/clients").Body
	if !strings.Contains(list, "red-laptop") || strings.Contains(list, "blue-laptop") || strings.Contains(list, "alice-phone") {
		t.Errorf("operator list not scoped")
	}
	list = al.get("/clients").Body
	if !strings.Contains(list, "alice-phone") || strings.Contains(list, "red-laptop") {
		t.Errorf("user list not scoped")
	}
	if strings.Contains(bob.get("/clients").Body, "alice-phone") {
		t.Errorf("bob sees alice's client")
	}
	// The JSON metrics endpoint requires the token.
	if r := op.get("/api/v1/metrics"); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("metrics without token: %d", r.StatusCode)
	}

	// Out-of-scope objects are not found (no existence oracle).
	for _, tc := range []struct {
		b    *browser
		path string
	}{
		{op, "/clients/" + blue.ID}, {op, "/clients/" + blue.ID + "/config"}, {op, "/clients/" + blue.ID + "/qr.png"},
		{op, "/clients/" + blue.ID + "/stats.json"}, {view, "/clients/" + blue.ID}, {bob, "/clients/" + alices.ID},
		{bob, "/clients/" + alices.ID + "/config"}, {al, "/clients/" + red.ID},
	} {
		if r := tc.b.get(tc.path); r.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: %d, want 404", tc.path, r.StatusCode)
		}
	}

	// Viewers can see but not read secrets or change anything.
	if r := view.get("/clients/" + red.ID); r.StatusCode != http.StatusOK {
		t.Errorf("viewer detail: %d", r.StatusCode)
	}
	if r := view.get("/clients/" + red.ID + "/config"); r.StatusCode != http.StatusForbidden {
		t.Errorf("viewer config: %d", r.StatusCode)
	}
	for _, p := range []string{"/delete", "/disable", "/keys", "/psk", "/otl", ""} {
		if r := view.post("/clients/"+red.ID+p, url.Values{"name": {"pwned"}}); r.StatusCode != http.StatusForbidden {
			t.Errorf("viewer POST %s: %d", p, r.StatusCode)
		}
	}

	// Mutations on out-of-scope clients fail and change nothing.
	op.post("/clients/"+blue.ID+"/delete", nil)
	op.post("/clients/"+blue.ID+"/disable", nil)
	op.saveClient(blue.ID, url.Values{"name": {"pwned"}})
	bob.post("/clients/"+alices.ID+"/delete", nil)
	bob.post("/clients/"+alices.ID+"/keys", url.Values{"action": {"rotate"}})
	op.post("/clients/bulk", url.Values{"action": {"delete"}, "ids": {blue.ID, alices.ID}})
	view.post("/clients/bulk", url.Values{"action": {"disable"}, "ids": {red.ID}})
	if c := e.reload(blue); c == nil || c.Name != "blue-laptop" || !c.Enabled {
		t.Errorf("blue client modified by operator of another group: %+v", c)
	}
	if c := e.reload(alices); c == nil || c.PublicKey != alices.PublicKey {
		t.Errorf("alice's client modified by bob")
	}
	if c := e.reload(red); c == nil || !c.Enabled {
		t.Errorf("viewer disabled a client")
	}

	// Self-service users cannot use state/network permissions.
	if r := al.post("/clients/"+alices.ID+"/disable", nil); r.StatusCode != http.StatusForbidden {
		t.Errorf("user disable: %d", r.StatusCode)
	}
	al.saveClient(alices.ID, url.Values{"name": {"alice-phone-2"}, "allowed_ips": {"10.0.0.0/8"}, "filter_enabled": {""},
		"owner_id": {e.users["bob"].ID}, "group_id": {e.groups["blue"].ID}, "enabled": {""}})
	c := e.reload(alices)
	if c.Name != "alice-phone-2" {
		t.Errorf("user could not rename own client")
	}
	if c.OwnerID != alice.ID || c.GroupID != "" || !c.Enabled || strings.Contains(strings.Join(c.AllowedIPs, ","), "10.0.0.0/8") {
		t.Errorf("user changed protected fields: %+v", c)
	}
	// Owner can read their own config.
	if r := al.get("/clients/" + alices.ID + "/config"); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "PrivateKey") {
		t.Errorf("owner config: %d", r.StatusCode)
	}

	// Operators can manage clients in their group and may not move them out.
	if r := op.saveClient(red.ID, url.Values{"name": {"red-laptop"}, "group_id": {e.groups["blue"].ID}, "enabled": {"on"}}); r.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("operator moved client to foreign group: %d", r.StatusCode)
	}
	if c := e.reload(red); c.GroupID != e.groups["red"].ID {
		t.Errorf("group changed")
	}
	if r := op.post("/clients", url.Values{"name": {"op-new"}, "group_id": {e.groups["blue"].ID}}); r.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("operator created client in foreign group: %d", r.StatusCode)
	}
	if r := op.post("/clients", url.Values{"name": {"op-new"}, "group_id": {e.groups["red"].ID}}); r.StatusCode != http.StatusSeeOther {
		t.Errorf("operator create in own group: %d %s", r.StatusCode, r.Body)
	}
	if r := op.post("/clients/"+red.ID+"/disable", nil); r.StatusCode != http.StatusSeeOther {
		t.Errorf("operator disable: %d", r.StatusCode)
	}
	if c := e.reload(red); c.Enabled {
		t.Errorf("operator could not disable own-group client")
	}
}

func TestUserQuota(t *testing.T) {
	e := newEnv(t)
	e.user("carol", rbac.RoleUser)
	b := e.login("carol")
	for i, want := range []int{http.StatusSeeOther, http.StatusSeeOther, http.StatusUnprocessableEntity} {
		r := b.post("/clients", url.Values{"name": {"dev"}, "group_id": {"x"}, "owner_id": {e.users["admin"].ID}})
		if r.StatusCode != want {
			t.Fatalf("create %d: %d, want %d", i, r.StatusCode, want)
		}
	}
	cs, _ := e.svc.Store.ListClients(context.Background(), store.ClientScope{All: true})
	if len(cs) != 2 {
		t.Fatalf("%d clients, want 2", len(cs))
	}
	for _, c := range cs {
		if c.OwnerID != e.users["carol"].ID || c.GroupID != "" {
			t.Errorf("self-service client not forced to owner: %+v", c)
		}
	}
}

func TestLastAdminProtection(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	b := e.login("admin")
	admin := e.users["admin"]
	r := b.post("/users/"+admin.ID+"/action", url.Values{"action": {"delete"}})
	if !strings.Contains(r.Header.Get("Location"), "err_self") {
		t.Errorf("self delete: %s", r.Header.Get("Location"))
	}
	// Not even with another administrator left.
	ann := e.user("ann", rbac.RoleAdmin)
	for _, v := range []url.Values{{"role": {rbac.RoleViewer}}, {"role": {rbac.RoleAdmin}, "disabled": {"on"}}} {
		v.Set("username", "admin")
		r = b.saveUser(admin.ID, v)
		if r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "disable your own account") {
			t.Errorf("self change %v: %d", v, r.StatusCode)
		}
		if u, _ := e.svc.Store.GetUser(ctx, admin.ID); u.Role != rbac.RoleAdmin || u.Disabled {
			t.Fatalf("role = %s, disabled %t", u.Role, u.Disabled)
		}
	}

	// Two administrators demoting each other at the same moment: the
	// second change is refused, as the count runs with the change.
	form := url.Values{"username": {"ann"}, "email": {""}, "role": {rbac.RoleViewer}, "shown": {b.shown("/users/" + ann.ID)}}
	w := b.postDuringChange("/users/"+ann.ID, form, func() {
		if err := e.svc.Store.SetUserRole(ctx, admin.ID, rbac.RoleAdmin, rbac.RoleViewer); err != nil {
			t.Fatal(err)
		}
	})
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "last active administrator") {
		t.Fatalf("demotion of the last administrator: %d", w.Code)
	}
	if u, _ := e.svc.Store.GetUser(ctx, ann.ID); u.Role != rbac.RoleAdmin {
		t.Fatalf("last administrator demoted to %s", u.Role)
	}
}

func TestPasswordChangeRequired(t *testing.T) {
	e := newEnv(t)
	u := e.user("dave", rbac.RoleOperator)
	u.MustChangePassword = true
	if err := e.svc.Store.UpdateUser(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	b := e.login("dave")
	if r := b.get("/clients"); r.Header.Get("Location") != "/profile/password" {
		t.Fatalf("gate: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
}

func TestOneTimeLink(t *testing.T) {
	e := newEnv(t)
	c := e.client("otl", "", "")
	link, err := e.svc.CreateOneTimeLink(context.Background(), c, false, e.users["admin"], "")
	if err != nil {
		t.Fatal(err)
	}
	token := link.Token
	path := "/l/" + token
	a := e.anon()
	if r := a.get(path); r.StatusCode != http.StatusOK {
		t.Fatalf("link page: %d", r.StatusCode)
	}
	// GET must not consume the link (link scanners).
	if r := a.get(path); r.StatusCode != http.StatusOK {
		t.Fatalf("second GET: %d", r.StatusCode)
	}
	r := a.post(path+"/download", nil)
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "[Interface]") {
		t.Fatalf("download: %d", r.StatusCode)
	}
	if cd := r.Header.Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment") {
		t.Errorf("content-disposition %q", cd)
	}
	if r := a.post(path+"/download", nil); r.StatusCode == http.StatusOK && strings.Contains(r.Body, "[Interface]") {
		t.Fatal("link reusable")
	}
	if r := a.get("/l/not-a-real-token"); strings.Contains(r.Body, "[Interface]") {
		t.Fatal("bogus token")
	}
}

func TestMetricsAuth(t *testing.T) {
	e := newEnv(t)
	e.client("m", "", "")
	a := e.anon()
	if r := a.get("/metrics"); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("metrics without token: %d", r.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, e.ts.URL+"/metrics", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	if r := a.do(req); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("metrics with wrong token: %d", r.StatusCode)
	}
	req.Header.Set("Authorization", "Bearer "+e.svc.Cfg.Metrics.Token)
	if r := a.do(req); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "wgsui_clients") {
		t.Fatalf("metrics: %d", r.StatusCode)
	}
}

func TestAuditSearch(t *testing.T) {
	e := newEnv(t)
	b := e.login("admin")
	b.post("/clients", url.Values{"name": {"100%_wild!card"}, "enabled": {"on"}})
	for _, q := range []string{"100%_wild!card", "%", "_", "!", `\`, "'; DROP TABLE audit_log; --"} {
		r := b.get("/audit?q=" + url.QueryEscape(q))
		if r.StatusCode != http.StatusOK {
			t.Fatalf("audit search %q: %d", q, r.StatusCode)
		}
	}
	if r := b.get("/audit?q=" + url.QueryEscape("100%_wild!card")); !strings.Contains(r.Body, "100%_wild!card") {
		t.Error("literal search did not match")
	}
	if r := b.get("/audit?q=" + url.QueryEscape("1000")); strings.Contains(r.Body, "100%_wild!card") {
		t.Error("wildcards not escaped")
	}
}

func TestClientStatsJSON(t *testing.T) {
	e := newEnv(t)
	c := e.client("stats", "", "")
	r := e.login("admin").get("/clients/" + c.ID + "/stats.json")
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Body, `"samples":[]`) {
		t.Fatalf("stats: %d %s", r.StatusCode, r.Body)
	}
}

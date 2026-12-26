package web

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

func userValues(u *store.User, kv ...string) url.Values {
	v := url.Values{"username": {u.Username}, "email": {""}, "role": {u.Role}}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return v
}

func TestDisabledAccountsClients(t *testing.T) {
	e := newEnv(t)
	staff := e.group("staff")
	bob := e.user("bob", rbac.RoleUser)
	e.user("op", rbac.RoleOperator, "staff")
	laptop, phone := e.client("laptop", staff.ID, bob.ID), e.client("phone", "", bob.ID)
	admin, op := e.login("admin"), e.login("op")

	if body := admin.get("/clients/new").Body; !strings.Contains(body, `name="keep_without_owner"`) || !strings.Contains(body, `name="keep_unused"`) {
		t.Error("administrators are not offered the exceptions")
	}
	if body := op.get("/clients/" + laptop.ID + "/edit").Body; strings.Contains(body, `name="keep_without_owner"`) || strings.Contains(body, `name="keep_unused"`) {
		t.Error("operators are offered the exceptions")
	}
	form := func(c *store.Client, more ...string) url.Values {
		v := url.Values{"name": {c.Name}, "enabled": {"on"}, "group_id": {c.GroupID}, "owner_id": {c.OwnerID}, "keep_without_owner": {"on"}, "keep_unused": {"on"}}
		for _, k := range more {
			v.Set(k, "")
		}
		return v
	}
	if r := op.saveClient(laptop.ID, form(laptop)); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if c := e.reload(laptop); c.KeepWithoutOwner || c.KeepUnused {
		t.Error("an operator made an exception")
	}
	if r := admin.saveClient(phone.ID, form(phone)); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if c := e.reload(phone); !c.KeepWithoutOwner || !c.KeepUnused {
		t.Error("the administrator's exceptions are not saved")
	}
	if d := lastAudit(t, e, "client.updated").Details; !strings.Contains(d, "KeepWithoutOwner: false -> true") || !strings.Contains(d, "KeepUnused: false -> true") {
		t.Error(d)
	}
	link := admin.newLink(laptop, url.Values{})

	if body := admin.get("/users/" + bob.ID).Body; !strings.Contains(body, "/clients/"+laptop.ID) || !strings.Contains(body, "/clients/"+phone.ID) {
		t.Error("the account's clients are not listed")
	}
	if r := admin.saveUser(bob.ID, userValues(bob, "disabled", "on")); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if d := lastAudit(t, e, "user.updated").Details; !strings.Contains(d, "clients cut off=[laptop]") {
		t.Error(d)
	}
	// One in a group with a regular sign-in needs it from its owner.
	e.signInEvery(e.group("gated").ID, 8)
	storetest.Exec(t, e.svc.Store, "UPDATE clients SET group_id = (SELECT id FROM app_groups WHERE name = 'gated') WHERE name = 'phone'")
	if body := admin.get("/clients/" + phone.ID).Body; !strings.Contains(body, "it also has to work without a sign-in") {
		t.Error("the client's page does not say that it is locked")
	}
	d := &auditDetails{}
	if u, err := e.svc.Store.GetUser(context.Background(), bob.ID); err != nil {
		t.Fatal(err)
	} else if err := (&Server{svc: e.svc}).offboarded(context.Background(), d, u); err != nil || !strings.Contains(strings.Join(d.entries(), " "), "laptop") || !strings.Contains(strings.Join(d.entries(), " "), "phone") {
		t.Error(strings.Join(d.entries(), " "), err)
	}
	storetest.Exec(t, e.svc.Store, "UPDATE clients SET group_id = '' WHERE name = 'phone'")
	if body := admin.get("/clients?status=owner_off").Body; !strings.Contains(body, laptop.ID) || strings.Contains(body, phone.ID) || !strings.Contains(body, "Owner disabled") {
		t.Error("the list does not find the client that is cut off")
	}
	if body := op.get("/clients/" + laptop.ID).Body; !strings.Contains(body, "cut off") {
		t.Error("the client's page does not say so")
	}
	if r := e.anon().get(link); r.StatusCode != http.StatusNotFound {
		t.Error("the link still works", r.StatusCode)
	}
	for _, action := range []string{"", "email"} {
		if r := admin.post("/clients/"+laptop.ID+"/otl", url.Values{"action": {action}}); r.StatusCode != http.StatusSeeOther || !strings.HasSuffix(r.Header.Get("Location"), "flash.err_link_disabled") {
			t.Errorf("%q: %d %s", action, r.StatusCode, r.Header.Get("Location"))
		}
	}
	// Also one that is made while the account is being disabled.
	storetest.Exec(t, e.svc.Store, "UPDATE app_users SET disabled = FALSE WHERE username = 'bob'")
	link = admin.newLink(laptop, url.Values{})
	storetest.Exec(t, e.svc.Store, "UPDATE app_users SET disabled = TRUE WHERE username = 'bob'")
	if r := e.anon().get(link); r.StatusCode != http.StatusNotFound {
		t.Error("the link works", r.StatusCode)
	}
	storetest.Exec(t, e.svc.Store, "UPDATE app_users SET disabled = FALSE WHERE username = 'bob'")
	if r := e.anon().get(link); r.StatusCode != http.StatusOK {
		t.Error("the link does not work", r.StatusCode)
	}

	// Deleted: disabled, but for the exception.
	if r := admin.post("/users/"+bob.ID+"/action", url.Values{"action": {"delete"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if d := lastAudit(t, e, "user.deleted").Details; d != "clients disabled=[laptop]" {
		t.Error(d)
	}
	if a, b := e.reload(laptop), e.reload(phone); a.Enabled || a.OwnerID != "" || !b.Enabled || b.OwnerID != "" {
		t.Errorf("%+v %+v", a, b)
	}
}

// The exceptions were made for the owner and the group of before.
func TestExceptionsEndWithTheOwner(t *testing.T) {
	e := newEnv(t)
	staff := e.group("staff")
	op := e.user("op", rbac.RoleOperator, "staff")
	ctx := context.Background()
	c, err := e.svc.CreateClient(ctx, core.ClientInput{Name: "server", Enabled: true, Keepalive: -1, GroupID: staff.ID, SignInExempt: true, KeepWithoutOwner: true, KeepUnused: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	b := e.login("op")
	if r := b.saveClient(c.ID, url.Values{"name": {"server2"}, "enabled": {"on"}, "group_id": {staff.ID}}); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if got := e.reload(c); !got.KeepWithoutOwner || !got.KeepUnused || !got.SignInExempt {
		t.Errorf("lost with another name: %+v", got)
	}
	if r := b.saveClient(c.ID, url.Values{"name": {"server2"}, "enabled": {"on"}, "group_id": {staff.ID}, "owner_id": {op.ID}}); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if got := e.reload(c); got.OwnerID != op.ID || got.KeepWithoutOwner || got.KeepUnused || got.SignInExempt {
		t.Errorf("kept with another owner: %+v", got)
	}
}

// from returns b as it appears from the address ip.
func (b *browser) from(ip string) *browser {
	c := *b.c
	c.Transport = forwarded(ip)
	return &browser{e: b.e, c: &c}
}

type forwarded string

func (f forwarded) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Forwarded-For", string(f))
	return http.DefaultTransport.RoundTrip(r)
}

func (e *env) trustProxy() {
	e.t.Helper()
	e.srv.cfg.TrustedProxies = []string{"127.0.0.1/32"}
	if err := e.srv.cfg.Validate(); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) adminNetworks(operators bool, nets ...string) {
	e.t.Helper()
	if _, _, err := e.svc.UpdateSettings(context.Background(), func(s *core.Settings) error {
		s.AdminNetworks, s.AdminNetworksOperators = nets, operators
		return nil
	}); err != nil {
		e.t.Fatal(err)
	}
}

func TestAdminNetworks(t *testing.T) {
	const inside, outside = "10.8.0.7", "198.51.100.9"
	e := newEnv(t)
	e.trustProxy()
	staff := e.group("staff")
	adminUser, bob := e.users["admin"], e.user("bob", rbac.RoleUser)
	op := e.user("op", rbac.RoleOperator, "staff")
	e.signInEvery(staff.ID, 12)
	e.signInEvery("", 12)
	own, opOwn, other := e.client("admins-laptop", "", adminUser.ID), e.client("ops-laptop", staff.ID, op.ID), e.client("bobs", staff.ID, bob.ID)
	admin, opb, bobb := e.login("admin"), e.login("op"), e.login("bob")

	get := func(b *browser, ip, path string, want int) {
		t.Helper()
		if r := b.from(ip).get(path); r.StatusCode != want {
			t.Errorf("%s from %s: %d, not %d", path, ip, r.StatusCode, want)
		}
	}
	pages := []string{"/users", "/users/" + bob.ID, "/groups", "/resources", "/settings", "/audit", "/backup", "/alerts", "/clients/import", "/clients/new"}
	for _, p := range pages {
		get(admin, outside, p, http.StatusOK) // not limited yet
	}

	e.adminNetworks(false, "10.8.0.0/24", "fd42::/64")
	for _, p := range pages {
		get(admin, inside, p, http.StatusOK)
		get(admin, "fd42::7", p, http.StatusOK)
		get(admin, outside, p, http.StatusForbidden)
		get(admin, "::1", p, http.StatusForbidden)
	}
	get(opb, outside, "/clients/new", http.StatusOK) // operators are not limited
	get(opb, outside, "/clients/"+other.ID, http.StatusOK)
	get(bobb, outside, "/clients/"+other.ID, http.StatusOK)

	// They see their own clients, without a configuration, and unlock them.
	away := admin.from(outside)
	get(admin, outside, "/clients/"+other.ID, http.StatusNotFound)
	if r := away.get("/clients/" + own.ID); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, outside) || !strings.Contains(r.Body, "Connect to the VPN") {
		t.Error("not told", r.StatusCode)
	}
	for _, p := range []string{"/config", "/qr.png", "/edit"} {
		get(admin, outside, "/clients/"+own.ID+p, http.StatusForbidden)
	}
	for path, form := range map[string]url.Values{
		"/clients/" + own.ID + "/otl":     {},
		"/clients/" + own.ID + "/keys":    {"action": {"generate"}},
		"/clients/" + own.ID + "/disable": {},
		"/clients/" + own.ID:              {"name": {"x"}},
		"/clients":                        {"name": {"mine"}},
		"/clients/bulk":                   {"action": {"delete"}, "ids": {own.ID}},
		"/settings":                       {"admin_networks": {""}},
		"/users/" + bob.ID + "/action":    {"action": {"delete"}},
		"/users":                          {"username": {"evil"}, "role": {rbac.RoleAdmin}, "password": {testPassword}},
	} {
		if r := away.post(path, form); r.StatusCode != http.StatusForbidden {
			t.Errorf("POST %s: %d", path, r.StatusCode)
		}
	}
	if r := away.post("/unlock", unlockForm(own)); r.StatusCode != http.StatusSeeOther || e.locked(own) {
		t.Error("cannot unlock", r.StatusCode, r.Header.Get("Location"))
	}

	// Operators, if the settings say so.
	e.adminNetworks(true, "10.8.0.0/24")
	get(opb, inside, "/clients/new", http.StatusOK)
	get(opb, outside, "/clients/new", http.StatusForbidden)
	get(opb, outside, "/clients/"+other.ID, http.StatusNotFound)
	get(opb, outside, "/clients/"+opOwn.ID, http.StatusOK)
	get(bobb, outside, "/clients/"+other.ID, http.StatusOK)

	// The configuration comes first, and settings that cannot be read give
	// nobody the role.
	e.srv.cfg.AdminNetworks = []string{"198.51.100.0/24"}
	get(admin, inside, "/settings", http.StatusForbidden)
	if r := away.get("/settings"); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "Set by WGSUI_ADMIN_NETWORKS") {
		t.Error("not said where they are from", r.StatusCode)
	}
	e.srv.cfg.AdminNetworks = nil
	storetest.Exec(t, e.svc.Store, "UPDATE app_settings SET val = '{' WHERE name = 'settings'")
	for _, u := range []*store.User{adminUser, op} {
		if sub, away := e.srv.subjectOf(context.Background(), u, nil, &reqCtx{ip: inside}); !away || sub.Role != rbac.RoleViewer {
			t.Errorf("%s has the role without settings: %+v", u.Username, sub)
		}
	}
}

// Nobody shuts themselves out, or believes to be limited when every request
// has the address of a proxy.
func TestAdminNetworksSave(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin")
	save := func(b *browser, nets string) result {
		t.Helper()
		v := settingsForm(t, b)
		v.Set("admin_networks", nets)
		return b.saveSettings("/settings", v)
	}
	stored := func() []string {
		t.Helper()
		s, err := e.svc.Settings(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return s.AdminNetworks
	}
	if r := save(admin.from("198.51.100.9"), "127.0.0.0/8"); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "WGSUI_TRUSTED_PROXIES") {
		t.Error("saved behind an unknown proxy", r.StatusCode)
	}
	e.trustProxy()
	if r := save(admin.from("198.51.100.9"), "10.8.0.0/24"); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "shut yourself out") {
		t.Error("shut out", r.StatusCode)
	}
	if r := save(admin.from("198.51.100.9"), "nonsense"); r.StatusCode != http.StatusUnprocessableEntity {
		t.Error(r.StatusCode)
	}
	if got := stored(); len(got) != 0 {
		t.Fatal(got)
	}
	if r := save(admin.from("198.51.100.9"), "10.8.0.0/24, 198.51.100.9"); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if got := stored(); !slices.Equal(got, []string{"10.8.0.0/24", "198.51.100.9/32"}) {
		t.Error(got)
	}
	if d := lastAudit(t, e, "settings.updated").Details; !strings.Contains(d, "admin_networks: [] -> [10.8.0.0/24, 198.51.100.9/32]") {
		t.Error(d)
	}
	// Nor may they be saved when all seem to have the address of the proxy,
	// although it is trusted.
	for from, b := range map[string]*browser{"unknown": admin.from("unknown"), "nowhere": admin} {
		e.adminNetworks(false)
		if r := save(b, "127.0.0.0/8"); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "X-Forwarded-For") {
			t.Errorf("saved from %s: %d", from, r.StatusCode)
		}
		e.adminNetworks(false, "127.0.0.0/8")
		if r := admin.from("unknown").get("/settings"); r.StatusCode != http.StatusForbidden {
			t.Error("whoever the proxy cannot name is inside", r.StatusCode)
		}
	}
	var logged lockedBuffer
	e.srv.log = slog.New(slog.NewTextHandler(&logged, nil))
	if r := admin.from("127.0.0.9").get("/settings"); r.StatusCode != http.StatusOK || logged.String() != "" {
		t.Error(r.StatusCode, logged.String())
	}
	for range 2 {
		if r := admin.get("/settings"); r.StatusCode != http.StatusOK { // on the host itself
			t.Error(r.StatusCode)
		}
	}
	if n := strings.Count(logged.String(), "without X-Forwarded-For"); n != 1 {
		t.Errorf("%d warnings that the proxy names nobody", n)
	}
	e.adminNetworks(false, "10.8.0.0/24", "198.51.100.9/32")
	// The configuration's are not stored.
	e.srv.cfg.AdminNetworks = []string{"0.0.0.0/0"}
	if r := save(admin.from("203.0.113.1"), "203.0.113.1"); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if got := stored(); len(got) != 2 {
		t.Error(got)
	}
	e.srv.cfg.AdminNetworks = nil

	// A sign-in from elsewhere is recorded as one.
	if n := e.auditCount("login.success", "admin"); n != 1 {
		t.Fatal(n)
	}
	b := e.anon().from("203.0.113.1")
	b.get("/login")
	if r := b.post("/login", url.Values{"username": {"admin"}, "password": {testPassword}}); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if d := lastAudit(t, e, "login.success").Details; !strings.Contains(d, "outside the networks") {
		t.Error(d)
	}
}

// A request that writes many times stops when its sender's role ends
// meanwhile.
func TestAdminNetworksStopSender(t *testing.T) {
	e := newEnv(t)
	op := e.user("op", rbac.RoleOperator)
	ctx := context.Background()
	same := func(rc *reqCtx) bool {
		t.Helper()
		ok, err := e.srv.sameSender(ctx, rc)
		if err != nil {
			t.Error(err)
		}
		return ok
	}
	for _, u := range []*store.User{e.users["admin"], op} {
		sess := &store.Session{IDHash: "s-" + u.Username, UserID: u.ID, CreatedAt: 1, LastSeen: 1, ExpiresAt: time.Now().Unix() + 3600}
		if err := e.svc.Store.CreateSession(ctx, sess, store.SessionFor{}); err != nil {
			t.Fatal(err)
		}
		rc := &reqCtx{ip: "198.51.100.9", session: sess, user: u}
		rc.subject, rc.away = e.srv.subjectOf(ctx, u, nil, rc)
		if !same(rc) || rc.away {
			t.Errorf("%s: stopped", u.Username)
		}
		e.adminNetworks(true, "10.8.0.0/24")
		if same(rc) {
			t.Errorf("%s: goes on", u.Username)
		}
		rc.subject, rc.away = e.srv.subjectOf(ctx, u, nil, rc)
		if !same(rc) || !rc.away {
			t.Errorf("%s: from elsewhere", u.Username)
		}
		// The clock of the server is put right.
		storetest.Exec(t, e.svc.Store, fmt.Sprintf("UPDATE sessions SET last_seen = %d, expires_at = %d", time.Now().Unix()+864000, time.Now().Unix()+867600))
		if same(rc) {
			t.Errorf("%s: goes on with a session made ahead", u.Username)
		}
		e.adminNetworks(false)
	}
}

func TestUnusedPages(t *testing.T) {
	e := newEnv(t)
	bob := e.user("bob", rbac.RoleUser)
	c := e.client("laptop", "", bob.ID)
	admin, b := e.login("admin"), e.login("bob")
	if body := b.get("/clients/" + c.ID).Body; strings.Contains(body, "If not used") {
		t.Error("told what does not happen")
	}
	v := settingsForm(t, admin)
	v.Set("unused_days", "30")
	v.Set("unused_warn_days", "7")
	if r := admin.saveSettings("/settings", v); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	s, err := e.svc.Settings(context.Background())
	if err != nil || s.UnusedDays != 30 || s.UnusedWarnDays != 7 || time.Now().Unix()-s.UnusedFrom > 60 {
		t.Fatalf("%+v %v", s, err)
	}
	now := time.Now()
	e.connection(c, "192.0.2.1", 100*24*time.Hour, 1)
	for i := range int64(40) {
		if err := e.svc.Store.WatchedDay(context.Background(), []string{store.MainLocation}, now.Unix()/86400-i); err != nil {
			t.Fatal(err)
		}
	}
	old := now.AddDate(0, 0, -100).Unix()
	storetest.Exec(t, e.svc.Store, "UPDATE clients SET created_at = "+strconv.FormatInt(old, 10))
	storetest.Exec(t, e.svc.Store, "UPDATE client_activity SET last_seen = "+strconv.FormatInt(old, 10))
	if body := b.get("/clients/" + c.ID).Body; !strings.Contains(body, "Disabled after 30 days") || !strings.Contains(body, "until it is disabled: 7") {
		t.Error("the client's page does not say so")
	}
	if body := admin.get("/activity?tab=unused&days=90").Body; !strings.Contains(body, "7 days") || !strings.Contains(body, "Disabled in") {
		t.Error("the list of unused clients does not say so")
	}
	if body := admin.get("/settings").Body; !strings.Contains(body, "About to be disabled: 1.") {
		t.Error("the settings page does not count it")
	}
}

// lockedBuffer is a log that is written and read at once.
type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

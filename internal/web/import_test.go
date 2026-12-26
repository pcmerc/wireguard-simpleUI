package web

import (
	"bytes"
	"context"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// postMultipart sends fields and an optional file as multipart/form-data.
func (b *browser) postMultipart(path string, fields map[string]string, fileName string, file []byte) result {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if _, ok := fields["csrf_token"]; !ok {
		_ = mw.WriteField("csrf_token", b.csrf())
	}
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	if fileName != "" {
		fw, _ := mw.CreateFormFile("file", fileName)
		_, _ = fw.Write(file)
	}
	_ = mw.Close()
	req, _ := http.NewRequest(http.MethodPost, b.e.ts.URL+path, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return b.do(req)
}

func (e *env) userCount(t *testing.T) int {
	t.Helper()
	users, err := e.svc.Store.ListUsers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return len(users)
}

func TestImportNeedsAdminAndRecentSignIn(t *testing.T) {
	e := newEnv(t)
	e.user("olga", rbac.RoleOperator)
	op := e.login("olga")
	if r := op.get("/users/import"); r.StatusCode != http.StatusForbidden {
		t.Errorf("operator GET: %d", r.StatusCode)
	}
	if r := op.post("/users/import", url.Values{"access": {"invite"}, "csv": {"username\nmallory\n"}}); r.StatusCode != http.StatusForbidden {
		t.Errorf("operator POST: %d", r.StatusCode)
	}

	admin := e.login("admin")
	before := e.userCount(t)
	// Without the CSRF token, nothing happens.
	if r := admin.postMultipart("/users/import", map[string]string{"csrf_token": "", "access": "invite", "csv": "username\nmallory\n"}, "", nil); r.StatusCode != http.StatusForbidden {
		t.Errorf("POST without CSRF token: %d", r.StatusCode)
	}
	e.later()
	if r := admin.get("/users/import"); !strings.HasPrefix(r.Header.Get("Location"), "/reauth?next=%2Fusers%2Fimport") {
		t.Errorf("GET without recent sign-in: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	e.enableMail()
	if r := admin.post("/users/import", url.Values{"access": {"invite"}, "csv": {"username,email\nmallory,m@example.com\n"}}); !strings.HasPrefix(r.Header.Get("Location"), "/reauth") {
		t.Errorf("POST without recent sign-in: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if n := e.userCount(t); n != before {
		t.Fatalf("users created: %d -> %d", before, n)
	}
}

func TestImportRejectsInvalidRowsAndCreatesNothing(t *testing.T) {
	e := newEnv(t)
	e.enableMail()
	e.group("Engineering")
	e.user("taken", rbac.RoleUser)
	admin := e.login("admin")
	before := e.userCount(t)

	csv := strings.Join([]string{
		"username,email,role,groups",
		"alice,alice@example.com,user,Engineering", // valid
		"Alice,other@example.com,user,",            // same username as line 2
		"taken,taken@example.com,user,",            // exists
		"root,root@example.com,admin,",             // admin
		"carol,carol@example.com,superuser,",       // unknown role
		"dave,dave@example.com,user,Nope",          // unknown group
		"erin,not-an-address,user,",                // bad email
		"frank,,user,",                             // invitations need an email
		"x,alice@example.com,user,",                // short username, duplicate email
	}, "\n")
	r := admin.post("/users/import", url.Values{"access": {"invite"}, "csv": {csv}})
	if r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("status %d", r.StatusCode)
	}
	for _, want := range []string{
		"Line 3: the username is also on line 2",
		"Line 4: the user taken already exists",
		"Line 5: administrators can&#39;t be imported",
		"Line 6: unknown role &#34;superuser&#34;",
		"Line 7: unknown group &#34;Nope&#34;",
		"Line 8: the email address is invalid",
		"Line 9: an email address is required",
		"Line 10: the username must be 2-64 characters",
		"Line 10: the email address is also on line 2",
	} {
		if !strings.Contains(r.Body, want) {
			t.Errorf("missing error %q", want)
		}
	}
	if n := e.userCount(t); n != before {
		t.Fatalf("users created despite errors: %d -> %d", before, n)
	}
	// The pasted CSV is kept for correction.
	if !strings.Contains(r.Body, "frank,,user,") {
		t.Error("pasted CSV not kept")
	}

	for name, form := range map[string]url.Values{
		"unknown column":       {"access": {"invite"}, "csv": {"username,password\nalice,secret\n"}},
		"no username":          {"access": {"invite"}, "csv": {"email\nalice@example.com\n"}},
		"empty":                {"access": {"invite"}, "csv": {"username\n"}},
		"sso without provider": {"access": {"sso"}, "csv": {"username\nalice\n"}},
		"no access mode":       {"csv": {"username\nalice\n"}},
	} {
		if r := admin.post("/users/import", form); r.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("%s: status %d", name, r.StatusCode)
		}
	}
	if n := e.userCount(t); n != before {
		t.Fatalf("users created: %d -> %d", before, n)
	}
}

func TestImportInvitesAndCreatesClients(t *testing.T) {
	e := newEnv(t)
	rec := e.enableMail()
	eng := e.group("Engineering")
	sup := e.group("Support")
	admin := e.login("admin")

	// A spreadsheet export: BOM, semicolons, CRLF, columns in any order.
	file := "\ufeffEmail;Username;Role;Groups;Client;Display_Name\r\n" +
		"alice@example.com;alice;;engineering;alice-laptop;Alice Example\r\n" +
		"bob@example.com;bob;operator;Engineering|Support;;\r\n"
	r := admin.postMultipart("/users/import", map[string]string{
		"access": "invite", "email_verified": "on", "create_client": "on", "client_link": "on",
	}, "users.csv", []byte(file))
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "Created 2 of 2 users.") {
		t.Fatalf("import: %d\n%s", r.StatusCode, r.Body)
	}

	ctx := context.Background()
	alice, err := e.svc.Store.GetUserByUsername(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if alice.Role != rbac.RoleUser || alice.Email != "alice@example.com" || !alice.EmailVerified || alice.DisplayName != "Alice Example" || alice.PasswordHash != "" {
		t.Errorf("alice: %+v", alice)
	}
	bob, err := e.svc.Store.GetUserByUsername(ctx, "bob")
	if err != nil {
		t.Fatal(err)
	}
	if bob.Role != rbac.RoleOperator {
		t.Errorf("bob role %s", bob.Role)
	}
	if ids, _ := e.svc.Store.UserGroupIDs(ctx, bob.ID); len(ids) != 2 || !(ids[0] == eng.ID || ids[1] == eng.ID) || !(ids[0] == sup.ID || ids[1] == sup.ID) {
		t.Errorf("bob groups %v", ids)
	}

	clients, err := e.svc.Store.ListClients(ctx, store.ClientScope{All: true})
	if err != nil {
		t.Fatal(err)
	}
	owners := map[string]string{}
	for _, c := range clients {
		owners[c.Name] = c.OwnerID
	}
	if owners["alice-laptop"] != alice.ID || owners["bob"] != bob.ID {
		t.Errorf("clients: %v", owners)
	}

	// Two invitations and two one-time links, each to its own address.
	msgs := waitMail(t, rec, 4)
	noMoreMail(t, rec, 4)
	got := map[string]int{}
	for _, m := range msgs {
		got[m.To]++
		if strings.Contains(m.Body, "PrivateKey") {
			t.Fatal("configuration emailed")
		}
	}
	if got["alice@example.com"] != 2 || got["bob@example.com"] != 2 {
		t.Errorf("recipients: %v", got)
	}

	// Importing the same file again creates nothing.
	if r := admin.postMultipart("/users/import", map[string]string{"access": "invite"}, "users.csv", []byte(file)); r.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("second import: %d", r.StatusCode)
	}
}

func TestImportWithSSO(t *testing.T) {
	e := newEnv(t)
	e.svc.Cfg.Auth.Providers = []config.ProviderConfig{{ID: "corp", Type: "oidc", DisplayName: "Corp", IssuerURL: "https://idp.example.com", ClientID: "x", AllowedDomains: []string{"example.com"}, DefaultRole: "user"}}
	admin := e.login("admin")
	r := admin.post("/users/import", url.Values{"access": {"sso"}, "csv": {"username,email\ncarol,carol@example.com\ndan,\n"}})
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "Created 2 of 2 users.") {
		t.Fatalf("import: %d", r.StatusCode)
	}
	carol, err := e.svc.Store.GetUserByUsername(context.Background(), "carol")
	if err != nil {
		t.Fatal(err)
	}
	// Email verification is opt-in, as on the single-user form.
	if carol.PasswordHash != "" || carol.EmailVerified {
		t.Errorf("carol: password %t verified %t", carol.PasswordHash != "", carol.EmailVerified)
	}
}

// Group names may differ only in case on SQLite and PostgreSQL. The import
// must not put a user in a group other than the one named.
func TestImportGroupNamesMatchExactly(t *testing.T) {
	e := newEnv(t)
	e.enableMail()
	upper := e.group("Engineering")
	lower := e.group("engineering")
	sup := e.group("Support")
	admin := e.login("admin")
	ctx := context.Background()

	r := admin.post("/users/import", url.Values{"access": {"invite"}, "csv": {"username,email,groups\nzed,zed@example.com,engineering|support\nyan,yan@example.com,Engineering\n"}})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("import: %d\n%s", r.StatusCode, r.Body)
	}
	for name, want := range map[string][]string{"zed": {lower.ID, sup.ID}, "yan": {upper.ID}} {
		u, err := e.svc.Store.GetUserByUsername(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := e.svc.Store.UserGroupIDs(ctx, u.ID)
		if len(got) != len(want) {
			t.Errorf("%s groups %v, want %v", name, got, want)
			continue
		}
		for _, id := range want {
			if !slices.Contains(got, id) {
				t.Errorf("%s groups %v, want %v", name, got, want)
			}
		}
	}

	// A name that matches neither exactly but both ignoring case is refused.
	before := e.userCount(t)
	r = admin.post("/users/import", url.Values{"access": {"invite"}, "csv": {"username,email,groups\nxia,xia@example.com,ENGINEERING\n"}})
	if r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "matches several groups") {
		t.Fatalf("ambiguous group: %d", r.StatusCode)
	}
	if e.userCount(t) != before {
		t.Fatal("user created with an ambiguous group")
	}
}

type countingDevice struct {
	wg.Device
	syncs atomic.Int32
}

func (d *countingDevice) Sync(ctx context.Context, cfg wg.DeviceConfig) error {
	d.syncs.Add(1)
	return d.Device.Sync(ctx, cfg)
}

// An import applies its clients to the interface once, not once per client,
// and emails links only after the clients are applied.
func TestImportSyncsOnce(t *testing.T) {
	e := newEnv(t)
	rec := e.enableMail()
	dev := &countingDevice{Device: e.svc.Device}
	e.svc.Device = dev
	admin := e.login("admin")
	var b strings.Builder
	b.WriteString("username,email\n")
	for i := 0; i < 20; i++ {
		fmt.Fprintf(&b, "u%02d,u%02d@example.com\n", i, i)
	}
	dev.syncs.Store(0)
	r := admin.post("/users/import", url.Values{"access": {"invite"}, "create_client": {"on"}, "client_link": {"on"}, "csv": {b.String()}})
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "Created 20 of 20 users.") {
		t.Fatalf("import: %d", r.StatusCode)
	}
	if n := dev.syncs.Load(); n != 1 {
		t.Errorf("device synced %d times, want 1", n)
	}
	peers, _ := e.svc.Device.Peers(context.Background())
	if len(peers) != 20 {
		t.Errorf("%d peers on the interface, want 20", len(peers))
	}
	waitMail(t, rec, 40) // 20 invitations and 20 links
}

// Clients that the import makes have no group, and the page says so.
func TestImportedClientsHaveNoGroup(t *testing.T) {
	e := newEnv(t)
	e.enableMail()
	e.group("staff")
	a := e.login("admin")
	if !strings.Contains(a.get("/users/import").Body, htmlText(e.srv.i18n.T("en", "import.create_client_hint"))) {
		t.Error("not on the page")
	}
	a.post("/users/import", url.Values{"access": {importInvite}, "create_client": {"on"}, "csv": {"username,email,groups\nann,ann@example.com,staff\n"}})
	if c := e.clientsByName(t)["ann"]; c == nil || c.GroupID != "" {
		t.Errorf("%+v", c)
	}
}

// Nobody is invited to set a password that nobody can sign in with.
func TestInvitationsNeedPasswords(t *testing.T) {
	e := newEnv(t)
	e.enableMail()
	a := e.login("admin")
	u := e.user("bob", rbac.RoleUser)
	e.confirmEmail(u, "bob@example.com")
	invite := regexp.MustCompile(`value="invite"|name="send_invite"|value="send_link"`)
	pages := []string{"/users/import", "/users/new", "/users/" + u.ID}
	for _, p := range pages {
		if !invite.MatchString(a.get(p).Body) {
			t.Errorf("%s: no invitation", p)
		}
	}
	bob := e.login("bob")
	storetest.Exec(t, e.svc.Store, "UPDATE app_users SET must_change_password = TRUE WHERE username = 'bob'")
	if r := bob.get("/profile"); r.Header.Get("Location") != "/profile/password" {
		t.Errorf("a password that has to be changed: %d", r.StatusCode)
	}
	e.srv.cfg.Auth.LocalLogin = false
	if r := bob.get("/profile"); r.StatusCode != http.StatusOK {
		t.Errorf("without sign-in by password: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	e.srv.cfg.Auth.Providers = []config.ProviderConfig{{ID: "corp", Type: "oidc", DisplayName: "Corp", IssuerURL: "https://sso.example.com"}}
	for _, p := range pages {
		if r := a.get(p); r.StatusCode != http.StatusOK || invite.MatchString(r.Body) {
			t.Errorf("%s: %d, offers an invitation", p, r.StatusCode)
		}
	}
	if !regexp.MustCompile(`value="sso" checked`).MatchString(a.get("/users/import").Body) {
		t.Error("single sign-on is not chosen")
	}
	if to := a.post("/users/"+u.ID+"/action", url.Values{"action": {"send_link"}}).Header.Get("Location"); !strings.Contains(to, "err_invite_not_sent") {
		t.Error("a link was sent:", to)
	}
	if r := a.post("/users", url.Values{"username": {"eve"}, "email": {"eve@example.com"}, "role": {"user"}, "send_invite": {"on"}}); r.StatusCode != http.StatusOK || e.auditCount("user.invited", "") != 0 {
		t.Errorf("a new user: %d, %d invited", r.StatusCode, e.auditCount("user.invited", ""))
	}
	n := e.userCount(t)
	if r := a.post("/users/import", url.Values{"access": {importInvite}, "csv": {"username,email\nann,ann@example.com\n"}}); r.StatusCode != http.StatusUnprocessableEntity || e.userCount(t) != n {
		t.Errorf("%d, %d users", r.StatusCode, e.userCount(t)-n)
	}
}

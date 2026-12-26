package web

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth/webauthntest"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// Roles that do not exist are not kept in the settings, and nobody makes the
// passkey rule for their own role without having one.
func TestSettingsRoles(t *testing.T) {
	e := passkeyEnv(t)
	ctx := context.Background()
	b := e.login("admin")
	v := settingsForm(t, b)
	v["require_2fa"], v["require_passkey"] = []string{"root", "viewer", ""}, []string{"root", "viewer"}
	if r := b.saveSettings("/settings", v); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("%d %s", r.StatusCode, regexp.MustCompile(`(?s)<ul><li>.*?</ul>`).FindString(r.Body))
	}
	st, err := e.svc.Settings(ctx)
	if err != nil || !slices.Equal(st.Require2FARoles, []string{"viewer"}) || !slices.Equal(st.RequirePasskeyRoles, []string{"viewer"}) {
		t.Errorf("%q %q %v", st.Require2FARoles, st.RequirePasskeyRoles, err)
	}
	v = settingsForm(t, b)
	v["require_passkey"] = []string{"admin"}
	if r := b.saveSettings("/settings", v); r.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("own role without a passkey: %d", r.StatusCode)
	}
	b.addPasskey(webauthntest.New(pkOrigin), "Key")
	v = settingsForm(t, b)
	v["require_passkey"] = []string{"admin"}
	if r := b.saveSettings("/settings", v); r.StatusCode != http.StatusSeeOther {
		t.Errorf("own role with one: %d", r.StatusCode)
	}
}

// A new account needs a way to sign in, and a password that was made for it is
// shown once and only for the first sign-in.
func TestNewAccountPassword(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	b := e.login("admin")
	if r := b.post("/users", url.Values{"username": {"dave"}, "role": {"user"}}); r.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("none: %d", r.StatusCode)
	}
	r := b.post("/users", url.Values{"username": {"dave"}, "role": {"user"}, "generate_password": {"on"}, "must_change_password": {"on"}})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("made: %d", r.StatusCode)
	}
	u, err := e.svc.Store.GetUserByUsername(ctx, "dave")
	if err != nil || u.PasswordHash == "" || !u.MustChangePassword {
		t.Errorf("%+v %v", u, err)
	}
	if strings.Contains(b.get("/users/"+u.ID).Body, "new-password-value") {
		t.Error("shown again")
	}
	// An address that another account has confirmed.
	e.confirmEmail(e.user("eve", rbac.RoleUser), "eve@example.com")
	r = b.post("/users", url.Values{"username": {"mallory"}, "role": {"user"}, "password": {testPassword}, "email": {"eve@example.com"}, "email_verified": {"on"}})
	if _, err := e.svc.Store.GetUserByUsername(ctx, "mallory"); r.StatusCode != http.StatusUnprocessableEntity || err == nil {
		t.Errorf("address in use: %d %v", r.StatusCode, err)
	}
}

// The address of a webhook is a secret: neither a page nor the audit log has
// it, also after a mistake in the form.
func TestWebhookAddressStaysSecret(t *testing.T) {
	e := newEnv(t)
	b := e.login("admin")
	bad := channelValues("", "slack", hookURL)
	if r := b.post("/alerts/channels", bad); r.StatusCode != http.StatusUnprocessableEntity || strings.Contains(r.Body, "s3cret") {
		t.Errorf("new: %d", r.StatusCode)
	}
	if r := b.post("/alerts/channels", channelValues("ops", "slack", hookURL)); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("%d", r.StatusCode)
	}
	c := e.channels()[0]
	page := "/alerts/channels/" + c.ID
	v := channelValues("", "slack", "https://localhost:9/hooks/T0/n3w-token")
	v.Set("version", store.ChannelVersion(c))
	if r := b.post(page, v); r.StatusCode != http.StatusUnprocessableEntity || strings.Contains(r.Body, "n3w") || strings.Contains(r.Body, "s3cret") {
		t.Errorf("edit: %d", r.StatusCode)
	}
	v.Set("name", "ops")
	if r := b.post(page, v); r.StatusCode != http.StatusSeeOther {
		t.Errorf("save: %d", r.StatusCode)
	}
	for _, p := range []string{page, "/alerts", "/audit"} {
		if r := b.get(p); strings.Contains(r.Body, "n3w") || strings.Contains(r.Body, "s3cret") {
			t.Error(p)
		}
	}
	if a := lastAudit(t, e, "alert.channel_updated"); !strings.Contains(a.Details, "address changed") {
		t.Errorf("not recorded: %s", a.Details)
	}
}

// What was shown of a server to take over can be confirmed for a while, by
// the same session, and as it was shown.
func TestTakeOverConfirmed(t *testing.T) {
	e := newEnv(t)
	server, alice := testKeys(t), testKeys(t)
	conf := fmt.Sprintf("[Interface]\nAddress = 10.7.0.1/24\nPrivateKey = %s\nListenPort = 51821\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.7.0.2/32\n", server.Private, alice.Public)
	b := e.login("admin")
	r := b.post("/settings/takeover", url.Values{"config": {conf}})
	sealed, at := html.UnescapeString(hidden(t, r.Body, "config")), hidden(t, r.Body, "at")
	form := func(kv ...string) url.Values {
		v := url.Values{"config": {sealed}, "at": {at}, "peers": {"1"}, "take_0": {"on"}, "name_0": {"x"}}
		for i := 0; i < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return v
	}
	n := func() int {
		c, _ := e.svc.Store.ListClients(context.Background(), store.ClientScope{All: true})
		return len(c)
	}
	for what, v := range map[string]url.Values{
		"another time": form("at", fmt.Sprint(time.Now().Unix()-5)), "no peers": form("peers", "0"), "more": form("peers", "2"),
		"too many": form("peers", "99999999"), "negative": form("peers", "-1"), "not sealed": form("config", conf),
	} {
		if r := b.post("/settings/takeover/confirm", v); r.StatusCode != http.StatusUnprocessableEntity || n() != 0 {
			t.Errorf("%s: %d, %d clients", what, r.StatusCode, n())
		}
	}
	if r := e.login("admin").post("/settings/takeover/confirm", form()); r.StatusCode != http.StatusUnprocessableEntity || n() != 0 {
		t.Errorf("another session: %d", r.StatusCode)
	}
	// Sealed by the server itself, but too long ago or later than now.
	hash := getRCSession(t, b)
	for what, when := range map[string]int64{"old": time.Now().Add(-takeOverTime - time.Minute).Unix(), "ahead": time.Now().Unix() + 60} {
		s, err := e.srv.sealTakeOver(&core.TakeOverFile{Data: []byte(conf), ID: "x"}, takeOverAAD(&reqCtx{user: e.users["admin"], session: &store.Session{IDHash: hash}}, when))
		if err != nil {
			t.Fatal(err)
		}
		if r := b.post("/settings/takeover/confirm", form("config", s, "at", fmt.Sprint(when))); r.StatusCode != http.StatusUnprocessableEntity || n() != 0 {
			t.Errorf("%s: %d, %d clients", what, r.StatusCode, n())
		}
	}
	if r := b.post("/settings/takeover/confirm", form()); r.StatusCode != http.StatusOK || n() != 1 {
		t.Errorf("as shown: %d, %d clients %s", r.StatusCode, n(), regexp.MustCompile(`(?s)<ul><li>.*?</ul>`).FindString(r.Body))
	}
}

// Settings that cannot be read lift no rule: not that for passkeys, and not
// the networks of administrators.
func TestUnreadableSettingsKeepRules(t *testing.T) {
	e := passkeyEnv(t)
	e.user("dave", rbac.RoleUser)
	e.enableApp(e.users["dave"].ID)
	b := e.passwordStep("dave")
	b.post("/login/2fa", url.Values{"code": {e.appCode(e.users["dave"].ID)}})
	a := e.login("admin")
	if r := b.get("/clients"); r.StatusCode != http.StatusOK {
		t.Fatal(r.StatusCode)
	}
	storetest.Exec(t, e.svc.Store, "UPDATE app_settings SET val = '{' WHERE name = 'settings'")
	if r := b.get("/clients"); r.Header.Get("Location") != "/profile/2fa" {
		t.Errorf("without a passkey: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	for _, p := range []string{"/users", "/audit", "/backup", "/settings"} {
		if r := a.get(p); r.StatusCode == http.StatusOK {
			t.Errorf("%s: %d", p, r.StatusCode)
		}
	}
}

// A page that is asked for by a script tells it where to go once signed out.
func TestSignedOutScripts(t *testing.T) {
	e := newEnv(t)
	for _, m := range []string{http.MethodGet, http.MethodPost} {
		req, _ := http.NewRequest(m, e.ts.URL+"/clients", nil)
		req.Header.Set("HX-Request", "true")
		b := e.anon()
		b.get("/login")
		req.Header.Set("X-CSRF-Token", b.csrf())
		if r := b.do(req); r.StatusCode != http.StatusUnauthorized || r.Header.Get("HX-Redirect") != "/login" || strings.Contains(r.Body, "client-table") {
			t.Errorf("%s: %d %s", m, r.StatusCode, r.Header.Get("HX-Redirect"))
		}
	}
}

// A session that waits for its second step opens nothing, and one that is
// signed in has no second step to make.
func TestSecondStepSessions(t *testing.T) {
	e := passkeyEnv(t)
	e.user("dave", rbac.RoleUser)
	k := webauthntest.New(pkOrigin)
	b := e.login("dave")
	b.addPasskey(k, "Key")
	p := e.passwordStep("dave")
	for _, path := range []string{"/", "/clients", "/profile", "/profile/2fa", "/profile/password", "/reauth", "/unlock"} {
		if r := p.get(path); r.Header.Get("Location") != "/login/2fa" {
			t.Errorf("%s: %d %s", path, r.StatusCode, r.Header.Get("Location"))
		}
	}
	for _, path := range []string{"/profile/password", "/profile/2fa/disable", "/profile/passkeys/begin", "/reauth", "/reauth/passkey/begin", "/profile/sessions"} {
		if r := p.post(path, url.Values{"password": {testPassword}}); r.Header.Get("Location") != "/login/2fa" {
			t.Errorf("POST %s: %d %s", path, r.StatusCode, r.Header.Get("Location"))
		}
	}
	if r := p.post("/login/2fa/passkey/begin", nil); r.StatusCode != http.StatusOK {
		t.Errorf("begin: %d", r.StatusCode)
	}
	for _, b := range []*browser{b, e.anon()} {
		b.get("/login")
		if r := b.post("/login/2fa/passkey/begin", nil); r.StatusCode != http.StatusUnauthorized {
			t.Errorf("begin without: %d", r.StatusCode)
		}
		if r := b.post("/login/2fa/passkey", nil); r.Header.Get("Location") != "/login" {
			t.Errorf("finish without: %d %s", r.StatusCode, r.Header.Get("Location"))
		}
		if r := b.post("/login/2fa", url.Values{"code": {"000000"}}); r.Header.Get("Location") != "/login" {
			t.Errorf("code without: %d %s", r.StatusCode, r.Header.Get("Location"))
		}
	}
}

// What an import takes at most.
func TestImportBounds(t *testing.T) {
	e := newEnv(t)
	b := e.login("admin")
	rows := func(head, row string, n int) string {
		var s strings.Builder
		s.WriteString(head + "\n")
		for i := range n {
			fmt.Fprintf(&s, row+"\n", i, i)
		}
		return s.String()
	}
	count := func() int {
		n, _ := e.svc.Store.CountUsers(context.Background())
		c, _ := e.svc.Store.ListClients(context.Background(), store.ClientScope{All: true})
		return n - 1 + len(c)
	}
	big := strings.Repeat("x", importMaxBytes+1)
	for p, csv := range map[string]string{"/clients/import": rows("name,notes", "c%d,n%d", importMaxRows+1), "/users/import": rows("username,email", "u%d,u%d@example.com", importMaxRows+1)} {
		v := url.Values{"csv": {csv}, "access": {importInvite}}
		if p == "/users/import" {
			e.enableMail()
		}
		if r := b.post(p, v); r.StatusCode != http.StatusUnprocessableEntity || count() != 0 {
			t.Errorf("%s: %d, %d made", p, r.StatusCode, count())
		}
		v.Set("csv", big)
		if r := b.post(p, v); r.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("%s pasted: %d", p, r.StatusCode)
		}
		if r := b.postMultipart(p, map[string]string{"csrf_token": b.csrf(), "access": importInvite}, "x.csv", []byte(big)); r.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("%s file: %d", p, r.StatusCode)
		}
		// Not quite empty.
		for _, s := range []string{"", " \n", "\xef\xbb\xbf"} {
			v.Set("csv", s)
			if r := b.post(p, v); r.StatusCode != http.StatusUnprocessableEntity {
				t.Errorf("%s %q: %d", p, s, r.StatusCode)
			}
		}
	}
}

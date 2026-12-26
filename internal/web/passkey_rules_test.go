package web

import (
	"context"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/auth/webauthntest"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

const appSecret = "JBSWY3DPEHPK3PXP"

// enableApp turns the authenticator app of the account id on, with appSecret.
func (e *env) enableApp(id string) {
	e.t.Helper()
	sealed, err := e.svc.Box.SealString(appSecret, totpAAD(id))
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.svc.Store.SetTOTP(context.Background(), id, sealed, true); err != nil {
		e.t.Fatal(err)
	}
}

// appCode is a code of the app that was not used yet.
func (e *env) appCode(id string) string {
	e.t.Helper()
	e.enableApp(id) // forgets the last step used
	return auth.TOTPCode(appSecret, time.Now())
}

// requireFactors sets the roles that must use a passkey and 2FA.
func (e *env) requireFactors(passkey, twoFactor []string) {
	e.t.Helper()
	ctx := context.Background()
	st, err := e.svc.Settings(ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	st.RequirePasskeyRoles, st.Require2FARoles = passkey, twoFactor
	if err := e.svc.SaveSettingsRaw(ctx, st); err != nil {
		e.t.Fatal(err)
	}
}

// Where a role must use its passkey, an app code confirms a change no more
// than it signs in; without the rule, or without a passkey yet, it does
// both.
func TestAppCodeConfirmsLikeItSignsIn(t *testing.T) {
	backupForm := url.Values{"passphrase": {"a long enough passphrase"}, "passphrase_confirm": {"a long enough passphrase"}}
	for _, c := range []struct {
		name          string
		passkey, rule bool
		accepted      bool
	}{
		{"rule and passkey", true, true, false},
		{"passkey only", true, false, true},
		{"neither", false, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := passkeyEnv(t)
			e.srv.mfa, e.srv.mfaUser, e.srv.mfaSession = auth.NewRateLimiter(1000), auth.NewRateLimiter(1000), auth.NewRateLimiter(1000)
			ctx := context.Background()
			admin := e.users["admin"]
			if c.passkey {
				if r := e.login("admin").addPasskey(webauthntest.New(pkOrigin), "Key"); r.StatusCode != http.StatusOK {
					t.Fatalf("add: %d", r.StatusCode)
				}
			}
			e.enableApp(admin.ID)
			if c.rule {
				e.requireFactors([]string{rbac.RoleAdmin}, nil)
			}
			if got := e.srv.totpAccepted(httptestRequest(), e.fresh("admin")); got != c.accepted {
				t.Fatalf("app code signs in: %t", got)
			}
			withCode := func(v url.Values) url.Values {
				out := url.Values{"code": {e.appCode(admin.ID)}}
				for k := range v {
					out[k] = v[k]
				}
				return out
			}
			check := func(what string, got bool) {
				t.Helper()
				if got != c.accepted {
					t.Errorf("%s with an app code: %t", what, got)
				}
			}

			r := e.sessionWithoutProof("admin").post("/reauth", withCode(url.Values{"next": {"/profile"}}))
			check("confirmed", r.StatusCode == http.StatusSeeOther)
			r = e.sessionWithoutProof("admin").post("/backup", withCode(backupForm))
			check("backup", r.StatusCode == http.StatusOK && r.Header.Get("Content-Type") == "application/octet-stream")
			r = e.sessionWithoutProof("admin").post("/profile/2fa/recovery", withCode(nil))
			check("recovery codes", len(shownCodes(r.Body)) == 10)
			before := e.auditCount("settings.smtp_failed", "")
			e.sessionWithoutProof("admin").saveSettings("/settings/mail", withCode(url.Values{"smtp_host": {"mail.example.com"}, "smtp_port": {"587"},
				"smtp_from": {"vpn@example.com"}, "smtp_security": {"starttls"}}))
			check("mail settings", e.auditCount("settings.smtp_failed", "") == before)
			e.sessionWithoutProof("admin").post("/profile", withCode(url.Values{"email": {"new@example.com"}, "display_name": {"A"}}))
			check("address", e.fresh("admin").Email == "new@example.com")
			e.sessionWithoutProof("admin").post("/profile/2fa/disable", withCode(nil))
			check("app off", !e.fresh("admin").TOTPEnabled)

			// The forms ask for what they accept.
			e.enableApp(admin.ID)
			s := e.sessionWithoutProof("admin")
			for _, path := range []string{"/reauth", "/backup", "/settings", "/profile", "/profile/2fa"} {
				r := s.get(path)
				if r.StatusCode != http.StatusOK || !strings.Contains(r.Body, `type="password"`) {
					t.Fatalf("%s: %d", path, r.StatusCode)
				}
				if path == "/settings" || path == "/backup" || path == "/profile" {
					continue // the password first, an app code only without one
				}
				if got := strings.Contains(r.Body, `name="code"`); got != c.accepted {
					t.Errorf("%s asks for a code: %t", path, got)
				}
			}

			// An account without a password confirms with the app where that
			// is accepted, and with its passkey first otherwise.
			if err := e.svc.Store.SetPassword(ctx, admin.ID, "", false, "", ""); err != nil {
				t.Fatal(err)
			}
			s = e.sessionWithoutProof("admin")
			for _, path := range []string{"/backup", "/settings", "/profile", "/profile/2fa"} {
				if got := strings.Contains(s.get(path).Body, `name="code"`); got != c.accepted {
					t.Errorf("%s asks for a code, without a password: %t", path, got)
				}
			}
			for _, path := range []string{"/backup", "/settings/mail", "/profile/2fa/recovery", "/profile/2fa/disable"} {
				r := e.sessionWithoutProof("admin").post(path, withCode(backupForm))
				if asked := strings.HasPrefix(r.Header.Get("Location"), "/reauth"); asked == c.accepted {
					t.Errorf("%s asks to confirm first: %t (%d)", path, asked, r.StatusCode)
				}
			}
		})
	}
}

// Under the rule, and without a password, the passkey confirms a change
// that others confirm on the form.
func TestPasskeyConfirmsChangeWithoutPassword(t *testing.T) {
	e := passkeyEnv(t)
	dave := e.user("dave", rbac.RoleUser)
	a := webauthntest.New(pkOrigin)
	e.login("dave").addPasskey(a, "Key")
	e.enableApp(dave.ID)
	e.requireFactors([]string{rbac.RoleUser}, nil)
	if err := e.svc.Store.SetPassword(context.Background(), dave.ID, "", false, "", ""); err != nil {
		t.Fatal(err)
	}
	s := e.sessionWithoutProof("dave")
	r := s.post("/profile/2fa/disable", nil)
	if r.Header.Get("Location") != "/reauth?next="+url.QueryEscape("/profile/2fa") {
		t.Fatalf("not confirmed: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if r := s.usePasskey(a, "/reauth/passkey/begin", "/reauth/passkey", url.Values{"next": {"/profile/2fa"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("confirm: %d", r.StatusCode)
	}
	if r := s.post("/profile/2fa/disable", nil); !strings.Contains(r.Header.Get("Location"), "flash.app_disabled") || e.fresh("dave").TOTPEnabled {
		t.Fatalf("app off: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
}

// After base_url gets another host name, or none that passkeys work under,
// the passkeys made before count for no rule: the app signs in again, stays
// where 2FA is required, and an account without it adds a new factor.
func TestPasskeysOfAnotherHostName(t *testing.T) {
	const newOrigin = "https://new.example.com"
	for _, origin := range []string{newOrigin, ""} {
		t.Run("at "+origin, func(t *testing.T) {
			e := passkeyEnv(t)
			ctx := context.Background()
			dave, eve := e.user("dave", rbac.RoleUser), e.user("eve", rbac.RoleUser)
			old := webauthntest.New(pkOrigin)
			e.login("dave").addPasskey(old, "Old")
			eveCodes := shownCodes(e.login("eve").addPasskey(webauthntest.New(pkOrigin), "Old").Body)
			e.enableApp(dave.ID)
			e.requireFactors([]string{rbac.RoleUser}, []string{rbac.RoleUser})
			if r := e.passwordStep("dave").post("/login/2fa", url.Values{"code": {e.appCode(dave.ID)}}); r.StatusCode != http.StatusUnauthorized {
				t.Fatalf("app code under the rule: %d", r.StatusCode)
			}
			e.passkeysAt(origin)

			p := e.passwordStep("dave")
			if _, status := p.begin("/login/2fa/passkey/begin"); status != http.StatusBadRequest {
				t.Errorf("the old passkey is asked for: %d", status)
			}
			if r := p.get("/login/2fa"); strings.Contains(r.Body, "data-passkey") || !strings.Contains(r.Body, "one-time-code") {
				t.Error("second step: the page")
			}
			if r := p.post("/login/2fa", url.Values{"code": {e.appCode(dave.ID)}}); r.StatusCode != http.StatusSeeOther {
				t.Fatalf("app code: %d", r.StatusCode)
			}
			// The app stays: nothing else works.
			r := p.post("/profile/2fa/disable", url.Values{"password": {testPassword}})
			if !strings.HasPrefix(r.Header.Get("Location"), "/profile/2fa") || !e.fresh("dave").TOTPEnabled {
				t.Errorf("app off: %s", r.Header.Get("Location"))
			}

			// Without the app: a recovery code, and then a new factor.
			b := e.passwordStep("eve")
			if r := b.get("/login/2fa"); strings.Contains(r.Body, "data-passkey") || strings.Contains(r.Body, "one-time-code") {
				t.Error("second step without the app: the page")
			}
			if r := b.post("/login/2fa", url.Values{"code": {eveCodes[0]}}); r.StatusCode != http.StatusSeeOther {
				t.Fatalf("recovery code: %d", r.StatusCode)
			}
			if r := b.get("/clients"); r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), "/profile/2fa") {
				t.Fatalf("gate: %d %s", r.StatusCode, r.Header.Get("Location"))
			}
			page := b.get("/profile/2fa")
			if origin == "" {
				if !strings.Contains(page.Body, `action="/profile/2fa/setup"`) {
					t.Fatal("no app offered")
				}
				if r := b.post("/profile/2fa/setup", nil); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "qr-box") {
					t.Fatal("no app set up")
				}
				return
			}
			if !strings.Contains(page.Body, e.srv.i18n.T("en", "passkey.other_site", "localhost")) {
				t.Error("the old passkey is not marked")
			}
			next := webauthntest.New(newOrigin)
			if r := b.addPasskey(next, "New"); r.StatusCode != http.StatusSeeOther {
				t.Fatalf("add: %d %s", r.StatusCode, r.Header.Get("Location"))
			}
			if r := b.get("/clients"); r.StatusCode != http.StatusOK {
				t.Fatalf("after adding one: %d", r.StatusCode)
			}
			if strings.Contains(b.get("/profile/2fa").Body, e.srv.i18n.T("en", "passkey.other_site", "new.example.com")) {
				t.Error("the new passkey is marked")
			}
			n := e.anon()
			n.get("/login")
			if r := n.usePasskey(next, "/login/passkey/begin", "/login/passkey", nil); r.StatusCode != http.StatusSeeOther {
				t.Fatalf("sign-in: %d", r.StatusCode)
			}
			// The old one, answered all the same, is refused.
			reply, _ := n.begin("/login/passkey/begin")
			body, err := old.Assert(old.Credentials[0], webauthntest.Challenge(reply.Options), "new.example.com")
			if err != nil {
				t.Fatal(err)
			}
			if r := n.post("/login/passkey", url.Values{"credential": {string(body)}}); r.StatusCode != http.StatusUnauthorized {
				t.Errorf("the old passkey signs in: %d", r.StatusCode)
			}
			// It can be removed; the new one must stay.
			keys, err := e.svc.Store.ListPasskeys(ctx, eve.ID)
			if err != nil || len(keys) != 2 {
				t.Fatal(err, len(keys))
			}
			for _, k := range keys {
				want := "err_passkey_last"
				if k.RPID == "localhost" {
					want = "passkey_removed"
				}
				if r := b.post("/profile/passkeys/"+k.ID+"/delete", nil); !strings.Contains(r.Header.Get("Location"), want) {
					t.Errorf("remove %s: %s", k.Name, r.Header.Get("Location"))
				}
			}
		})
	}
}

// A change of the second factors under way when the account's role changes,
// or its session ends, writes nothing.
func TestFactorChangesInFlight(t *testing.T) {
	ctx := context.Background()
	e := passkeyEnv(t)
	e.srv.mfa, e.srv.mfaUser, e.srv.mfaSession = auth.NewRateLimiter(1000), auth.NewRateLimiter(1000), auth.NewRateLimiter(1000)
	dave := e.user("dave", rbac.RoleUser)
	d := e.login("dave")
	d.addPasskey(webauthntest.New(pkOrigin), "Key")
	e.enableApp(dave.ID)
	keys, err := e.svc.Store.ListPasskeys(ctx, dave.ID)
	if err != nil || len(keys) != 1 {
		t.Fatal(err, len(keys))
	}
	role := func(from, to string) func() {
		return func() {
			if err := e.svc.Store.SetUserRole(ctx, dave.ID, from, to); err != nil {
				t.Fatal(err)
			}
		}
	}
	signOut := func() {
		if err := e.svc.Store.DeleteUserSessions(ctx, dave.ID, ""); err != nil {
			t.Fatal(err)
		}
	}
	type change struct {
		path string
		what func()
	}
	remove := "/profile/passkeys/" + keys[0].ID + "/delete"
	for i, c := range []change{
		{remove, signOut},
		{"/profile/2fa/disable", signOut},
		{"/profile/2fa/recovery", signOut},
		{remove, role(rbac.RoleUser, rbac.RoleOperator)},
		{"/profile/2fa/disable", role(rbac.RoleOperator, rbac.RoleUser)},
	} {
		s := e.sessionWithoutProof("dave")
		if r := s.post("/reauth", url.Values{"password": {testPassword}, "next": {"/profile"}}); r.StatusCode != http.StatusSeeOther {
			t.Fatalf("confirm: %d", r.StatusCode)
		}
		w := s.postDuringChange(c.path, url.Values{"password": {testPassword}}, c.what)
		if !strings.Contains(w.Header().Get("Location"), "flash.err_2fa_changed") {
			t.Errorf("%d %s: %d %s", i, c.path, w.Code, w.Header().Get("Location"))
		}
		if u := e.fresh("dave"); u.Passkeys != 1 || !u.TOTPEnabled {
			t.Fatalf("%d %s: %d passkeys, app %t", i, c.path, u.Passkeys, u.TOTPEnabled)
		}
	}
	// Nothing in the way, each goes through.
	s := e.sessionWithoutProof("dave")
	s.post("/reauth", url.Values{"password": {testPassword}, "next": {"/profile"}})
	for _, path := range []string{"/profile/2fa/recovery", "/profile/2fa/disable", remove} {
		w := s.postDuringChange(path, url.Values{"password": {testPassword}}, func() {})
		if strings.Contains(w.Header().Get("Location"), "err_") || w.Code >= 400 {
			t.Errorf("control, %s: %d %s", path, w.Code, w.Header().Get("Location"))
		}
	}
	if e.fresh("dave").Has2FA() {
		t.Error("control: factors left")
	}
}

// A sign-out also stops a change of one's address or password that is
// under way.
func TestAccountChangesEndWithSession(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	jo := e.user("jo", rbac.RoleUser)
	before := e.fresh("jo")
	address := url.Values{"display_name": {"Jo"}, "email": {"new@example.test"}, "language": {"en"}, "password": {testPassword}}
	password := url.Values{"current_password": {testPassword}, "new_password": {"An0ther-Secret-Pass!"}, "confirm_password": {"An0ther-Secret-Pass!"}}
	unchanged := func() bool {
		u := e.fresh("jo")
		return u.Email == before.Email && u.PasswordHash == before.PasswordHash && u.DisplayName == before.DisplayName
	}
	for path, form := range map[string]url.Values{"/profile": address, "/profile/password": password} {
		sent := url.Values{}
		for k, v := range form {
			sent[k] = v
		}
		w := e.login("jo").postDuringChange(path, sent, func() {
			if err := e.svc.Store.DeleteUserSessions(ctx, jo.ID, ""); err != nil {
				t.Fatal(err)
			}
		})
		if !unchanged() {
			t.Fatalf("%s: changed by a session signed out meanwhile (%d %s)", path, w.Code, w.Header().Get("Location"))
		}
	}
	// Nothing in the way, each goes through.
	b := e.login("jo")
	b.postDuringChange("/profile", address, func() {})
	b.postDuringChange("/profile/password", password, func() {})
	if u := e.fresh("jo"); u.Email != "new@example.test" || u.PasswordHash == before.PasswordHash {
		t.Errorf("control: not changed: %s, password changed %t", u.Email, u.PasswordHash != before.PasswordHash)
	}
}

// The passkey of a disabled account is refused like one nobody has, before
// its signature is looked at.
func TestPasskeyOfDisabledAccount(t *testing.T) {
	e := passkeyEnv(t)
	dave := e.user("dave", rbac.RoleUser)
	a := webauthntest.New(pkOrigin)
	e.login("dave").addPasskey(a, "Key")
	signIn := func(a *webauthntest.Authenticator) result {
		b := e.anon()
		b.get("/login")
		return b.usePasskey(a, "/login/passkey/begin", "/login/passkey", nil)
	}
	unknown := webauthntest.New(pkOrigin)
	unknown.Credentials = []*webauthntest.Credential{{ID: []byte("not stored anywhere"), Key: a.Credentials[0].Key,
		UserHandle: a.Credentials[0].UserHandle, RPID: "localhost"}}
	e.disableAndDemote(dave)()
	for name, a := range map[string]*webauthntest.Authenticator{"disabled": a, "unknown": unknown} {
		r := signIn(a)
		if r.StatusCode != http.StatusUnauthorized || !strings.Contains(r.Body, e.srv.i18n.T("en", "login.err_passkey")) {
			t.Errorf("%s: %d", name, r.StatusCode)
		}
	}
	entries, _, err := e.svc.Store.ListAudit(context.Background(), store.AuditFilter{Query: "login.failed"}, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	var disabled int
	for _, en := range entries {
		if en.Target == "dave" && en.Details == "account disabled" {
			disabled++
		}
	}
	if disabled != 1 {
		t.Errorf("%d entries say the account is disabled: %+v", disabled, entries)
	}
}

// An administrator requires passkeys for their own role only with one that
// works: a rule nobody can meet would shut every administrator out.
func TestPasskeyRuleForOwnRole(t *testing.T) {
	e := passkeyEnv(t)
	ctx := context.Background()
	admin := e.login("admin")
	save := func(roles ...string) result {
		v := settingsForm(t, admin)
		v["require_passkey"] = roles
		return admin.saveSettings("/settings", v)
	}
	stored := func() string {
		st, err := e.svc.Settings(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(st.RequirePasskeyRoles, ",")
	}
	r := save(rbac.RoleAdmin)
	if r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, e.srv.i18n.T("en", "settings.err_own_passkey")) || stored() != "" {
		t.Fatalf("without a passkey: %d, rule %q", r.StatusCode, stored())
	}
	if r := save(rbac.RoleOperator); r.StatusCode != http.StatusSeeOther || stored() != rbac.RoleOperator {
		t.Fatalf("for another role: %d, rule %q", r.StatusCode, stored())
	}
	// Nor with one of another host name.
	admin.addPasskey(webauthntest.New(pkOrigin), "Key")
	e.passkeysAt("https://new.example.com")
	if r := save(rbac.RoleAdmin); r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("with a passkey that does not work here: %d", r.StatusCode)
	}
	e.passkeysAt(pkOrigin)
	if r := save(rbac.RoleAdmin); r.StatusCode != http.StatusSeeOther || stored() != rbac.RoleAdmin {
		t.Fatalf("with a passkey: %d, rule %q", r.StatusCode, stored())
	}
	if r := admin.get("/settings"); r.StatusCode != http.StatusOK {
		t.Fatalf("after the rule: %d", r.StatusCode)
	}
}

// The user form says that passkeys outlive a password reset, and that
// Reset 2FA removes them.
func TestUserFormTellsOfPasskeys(t *testing.T) {
	e := passkeyEnv(t)
	dave := e.user("dave", rbac.RoleUser)
	admin := e.login("admin")
	hint := template.HTMLEscapeString(e.srv.i18n.T("en", "user.passkeys_hint"))
	if strings.Contains(admin.get("/users/"+dave.ID).Body, hint) {
		t.Error("said of an account without passkeys")
	}
	e.login("dave").addPasskey(webauthntest.New(pkOrigin), strings.Repeat("界", maxPasskeyName))
	if !strings.Contains(admin.get("/users/"+dave.ID).Body, hint) {
		t.Error("not said")
	}
	keys, err := e.svc.Store.ListPasskeys(context.Background(), dave.ID)
	if err != nil || len(keys) != 1 {
		t.Fatal(err, len(keys))
	}
	if got := len([]rune(keys[0].Name)); got != maxPasskeyName {
		t.Errorf("name of %d characters", got)
	}
}

// Turning the app off when it is off already does nothing, as when the form
// is sent twice.
func TestAppOffTwice(t *testing.T) {
	e := newEnv(t)
	u := e.user("bob", rbac.RoleUser)
	a := e.login("bob")
	e.enableApp(u.ID)
	off := func() string {
		return a.post("/profile/2fa/disable", url.Values{"password": {testPassword}}).Header.Get("Location")
	}
	if to := off(); to != "/profile?flash=flash.2fa_disabled" {
		t.Fatal(to)
	}
	other := e.login("bob")
	if to := off(); to != "/profile/2fa" {
		t.Error(to)
	}
	if n := e.auditCount("2fa.disabled", "bob"); n != 1 {
		t.Errorf("recorded %d times", n)
	}
	if r := other.get("/profile"); r.StatusCode != http.StatusOK {
		t.Errorf("another session ended: %d", r.StatusCode)
	}
}

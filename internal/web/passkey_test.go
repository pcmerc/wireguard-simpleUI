package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/auth/webauthntest"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

const pkOrigin = "http://localhost:8080"

// passkeyEnv is a test server whose base_url allows passkeys.
func passkeyEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	e.svc.Cfg.BaseURL = pkOrigin
	e.passkeysAt(pkOrigin)
	return e
}

// passkeysAt makes passkeys work at origin only, as a start with it as the
// base_url would, or nowhere when it is "".
func (e *env) passkeysAt(origin string) {
	e.t.Helper()
	e.srv.passkeys = nil
	if origin != "" {
		pk, err := auth.NewPasskeys(origin, "test")
		if err != nil {
			e.t.Fatal(err)
		}
		e.srv.passkeys = pk
	}
	if err := e.srv.setPasskeySite(context.Background()); err != nil {
		e.t.Fatal(err)
	}
}

// begin starts a ceremony as passkey.js does: a POST with the CSRF header.
func (b *browser) begin(path string) (beginReply, int) {
	b.e.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, b.e.ts.URL+path, nil)
	req.Header.Set("X-CSRF-Token", b.csrf())
	r := b.do(req)
	var reply beginReply
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		if err := json.Unmarshal([]byte(r.Body), &reply); err != nil {
			b.e.t.Fatalf("%s: %v: %s", path, err, r.Body)
		}
	}
	return reply, r.StatusCode
}

// addPasskey adds a passkey of a to the signed-in account.
func (b *browser) addPasskey(a *webauthntest.Authenticator, name string) result {
	b.e.t.Helper()
	reply, status := b.begin("/profile/passkeys/begin")
	if reply.Options == nil {
		b.e.t.Fatalf("add passkey: %d %+v", status, reply)
	}
	body, _, err := a.Create(reply.Options)
	if err != nil {
		b.e.t.Fatal(err)
	}
	return b.post("/profile/passkeys", url.Values{"credential": {string(body)}, "name": {name}})
}

// usePasskey runs the ceremony begun at begin with a and posts the answer
// to finish, with the fields v.
func (b *browser) usePasskey(a *webauthntest.Authenticator, begin, finish string, v url.Values) result {
	b.e.t.Helper()
	reply, status := b.begin(begin)
	if reply.Options == nil {
		b.e.t.Fatalf("%s: %d %+v", begin, status, reply)
	}
	body, err := a.Get(reply.Options, nil)
	if err != nil {
		b.e.t.Fatal(err)
	}
	if v == nil {
		v = url.Values{}
	}
	v.Set("credential", string(body))
	return b.post(finish, v)
}

var codesRe = regexp.MustCompile(`(?s)id="codes">(.*?)</pre>`)

func shownCodes(body string) []string {
	m := codesRe.FindStringSubmatch(body)
	if m == nil {
		return nil
	}
	return strings.Fields(m[1])
}

func (e *env) fresh(name string) *store.User {
	e.t.Helper()
	u, err := e.svc.Store.GetUser(context.Background(), e.users[name].ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

// passwordStep signs in with the password only, leaving the second step.
func (e *env) passwordStep(username string) *browser {
	e.t.Helper()
	b := e.anon()
	b.get("/login")
	r := b.post("/login", url.Values{"username": {username}, "password": {testPassword}})
	if r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), "/login/2fa") {
		e.t.Fatalf("password step %s: %d %s", username, r.StatusCode, r.Header.Get("Location"))
	}
	return b
}

func TestPasskeyEnrolAndSignIn(t *testing.T) {
	e := passkeyEnv(t)
	ctx := context.Background()
	e.user("dave", rbac.RoleUser)
	d := e.login("dave")
	other := e.login("dave")
	a := webauthntest.New(pkOrigin)

	if r := d.get("/profile/2fa"); r.StatusCode != 200 || !strings.Contains(r.Body, `data-passkey="create"`) || strings.Contains(r.Body, "qr-box") {
		t.Fatalf("2FA page: %d", r.StatusCode)
	}
	r := d.addPasskey(a, "Laptop")
	codes := shownCodes(r.Body)
	if r.StatusCode != 200 || len(codes) != 10 {
		t.Fatalf("add: %d, %d codes", r.StatusCode, len(codes))
	}
	u := e.fresh("dave")
	if u.Passkeys != 1 || !u.Has2FA() || u.TOTPEnabled {
		t.Fatalf("user: %d passkeys", u.Passkeys)
	}
	if n, _ := e.svc.Store.CountRecoveryCodes(ctx, u.ID); n != 10 {
		t.Fatalf("%d recovery codes", n)
	}
	if e.auditCount("passkey.added", "dave") != 1 {
		t.Fatal("not audited")
	}
	// The account's other sessions end with it.
	if r := other.get("/profile"); r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), "/login") {
		t.Fatalf("other session: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if r := d.get("/profile/2fa"); !strings.Contains(r.Body, "Laptop") || shownCodes(r.Body) != nil {
		t.Fatal("passkey not listed")
	}
	// A second passkey brings no new codes.
	b2 := webauthntest.New(pkOrigin)
	if r := d.addPasskey(b2, "Phone"); r.StatusCode != http.StatusSeeOther || !strings.Contains(r.Header.Get("Location"), "flash.passkey_added") {
		t.Fatalf("second: %d %s", r.StatusCode, r.Header.Get("Location"))
	}

	// The passkey alone signs in.
	b := e.anon()
	if r := b.get("/login"); !strings.Contains(r.Body, `action="/login/passkey"`) {
		t.Fatal("no passkey sign-in offered")
	}
	reply, _ := b.begin("/login/passkey/begin")
	if reply.Options == nil {
		t.Fatalf("begin: %+v", reply)
	}
	answer, err := a.Get(reply.Options, nil)
	if err != nil {
		t.Fatal(err)
	}
	r = b.post("/login/passkey", url.Values{"credential": {string(answer)}, "next": {"/clients"}})
	if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/clients" {
		t.Fatalf("sign-in: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if r := b.get("/profile"); r.StatusCode != 200 {
		t.Fatalf("signed in: %d", r.StatusCode)
	}
	if e.auditCount("login.success", "dave") < 3 {
		t.Fatal("sign-in not audited")
	}
	// Signed in just now: a sensitive change needs no confirmation.
	if reply, _ := b.begin("/profile/passkeys/begin"); reply.Options == nil {
		t.Fatalf("recent sign-in: %+v", reply)
	}

	// The answer is used once, and only by the browser it was for.
	for _, c := range []*browser{b, e.anon()} {
		c.get("/login")
		if r := c.post("/login/passkey", url.Values{"credential": {string(answer)}}); r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("replay: %d", r.StatusCode)
		}
	}
	c := e.anon()
	c.get("/login")
	reply, _ = c.begin("/login/passkey/begin")
	answer, _ = a.Get(reply.Options, nil)
	stolen := e.anon()
	stolen.get("/login")
	if r := stolen.post("/login/passkey", url.Values{"credential": {string(answer)}}); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("other browser: %d", r.StatusCode)
	}

	// The use is recorded.
	keys, _ := e.svc.Store.ListPasskeys(ctx, u.ID)
	used := map[string]bool{}
	for _, k := range keys {
		used[k.Name] = k.LastUsedAt != 0
	}
	if len(keys) != 2 || !used["Laptop"] || used["Phone"] {
		t.Fatalf("passkeys used: %v", used)
	}
}

func TestPasskeySecondStep(t *testing.T) {
	e := passkeyEnv(t)
	e.user("dave", rbac.RoleUser)
	a := webauthntest.New(pkOrigin)
	codes := shownCodes(e.login("dave").addPasskey(a, "Laptop").Body)

	b := e.passwordStep("dave")
	r := b.get("/login/2fa")
	if !strings.Contains(r.Body, `action="/login/2fa/passkey"`) || strings.Contains(r.Body, `autocomplete="one-time-code"`) {
		t.Fatalf("second step page: %s", r.Body)
	}
	if r := b.get("/profile"); r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/login/2fa" {
		t.Fatalf("pending session: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	r = b.usePasskey(a, "/login/2fa/passkey/begin", "/login/2fa/passkey", url.Values{"next": {"/clients"}})
	if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/clients" {
		t.Fatalf("passkey step: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if r := b.get("/profile"); r.StatusCode != 200 {
		t.Fatalf("signed in: %d", r.StatusCode)
	}

	// Without a pending session there is nothing to answer.
	n := e.anon()
	n.get("/login")
	if reply, status := n.begin("/login/2fa/passkey/begin"); status != http.StatusUnauthorized || reply.Redirect != "/login" {
		t.Fatalf("no session: %d %+v", status, reply)
	}

	// Another account's passkey does not answer for dave.
	e.user("eve", rbac.RoleUser)
	ea := webauthntest.New(pkOrigin)
	e.login("eve").addPasskey(ea, "")
	b = e.passwordStep("dave")
	reply, _ := b.begin("/login/2fa/passkey/begin")
	answer, err := ea.Assert(ea.Credentials[0], webauthntest.Challenge(reply.Options), "localhost")
	if err != nil {
		t.Fatal(err)
	}
	if r := b.post("/login/2fa/passkey", url.Values{"credential": {string(answer)}}); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("eve's passkey: %d", r.StatusCode)
	}
	if r := b.get("/profile"); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("signed in with eve's passkey: %d", r.StatusCode)
	}

	// Without an authenticator app, a six-digit code is no factor; a
	// recovery code is.
	if r := b.post("/login/2fa", url.Values{"code": {"123456"}}); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("code: %d", r.StatusCode)
	}
	if r := b.post("/login/2fa", url.Values{"code": {codes[0]}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("recovery code: %d", r.StatusCode)
	}
}

func TestPasskeyRequired(t *testing.T) {
	e := passkeyEnv(t)
	ctx := context.Background()
	st, _ := e.svc.Settings(ctx)
	st.RequirePasskeyRoles = []string{rbac.RoleUser}
	if err := e.svc.SaveSettingsRaw(ctx, st); err != nil {
		t.Fatal(err)
	}
	dave := e.user("dave", rbac.RoleUser)
	const secret = "JBSWY3DPEHPK3PXP"
	sealed, err := e.svc.Box.SealString(secret, totpAAD(dave.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Store.SetTOTP(ctx, dave.ID, sealed, true); err != nil {
		t.Fatal(err)
	}
	codes, hashes := e.srv.newRecoveryCodes(dave.ID)
	if err := e.svc.Store.ReplaceRecoveryCodes(ctx, dave.ID, sealed, hashes, ""); err != nil {
		t.Fatal(err)
	}

	// Without a passkey yet, the app code signs in, and then the user must
	// add one.
	b := e.passwordStep("dave")
	if r := b.post("/login/2fa", url.Values{"code": {auth.TOTPCode(secret, time.Now())}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("app code: %d", r.StatusCode)
	}
	if r := b.get("/clients"); r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/profile/2fa" {
		t.Fatalf("gate: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if r := b.get("/profile/2fa"); !strings.Contains(r.Body, e.srv.i18n.T("en", "passkey.required")) || strings.Contains(r.Body, "/profile/2fa/setup") {
		t.Fatal("no passkey required notice")
	}
	if r := b.post("/profile/2fa/setup", nil); r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/profile/2fa" {
		t.Fatalf("an app instead of the passkey: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	a := webauthntest.New(pkOrigin)
	if r := b.addPasskey(a, "Key"); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("add: %d", r.StatusCode)
	}
	if r := b.get("/clients"); r.StatusCode != 200 {
		t.Fatalf("after: %d %s", r.StatusCode, r.Header.Get("Location"))
	}

	// Now the app code no longer signs in; a recovery code and the passkey do.
	b = e.passwordStep("dave")
	if r := b.get("/login/2fa"); strings.Contains(r.Body, `autocomplete="one-time-code"`) {
		t.Fatal("app code still asked for")
	}
	if r := b.post("/login/2fa", url.Values{"code": {auth.TOTPCode(secret, time.Now().Add(30*time.Second))}}); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("app code accepted: %d", r.StatusCode)
	}
	if e.auditCount("login.mfa_failed", "dave") != 1 {
		t.Fatal("refusal not audited")
	}
	if r := b.post("/login/2fa", url.Values{"code": {codes[0]}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("recovery code: %d", r.StatusCode)
	}
	b = e.passwordStep("dave")
	if r := b.usePasskey(a, "/login/2fa/passkey/begin", "/login/2fa/passkey", nil); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("passkey: %d", r.StatusCode)
	}

	// The last passkey stays.
	id := func() string {
		keys, _ := e.svc.Store.ListPasskeys(ctx, dave.ID)
		return keys[0].ID
	}()
	if r := b.post("/profile/passkeys/"+id+"/delete", nil); !strings.Contains(r.Header.Get("Location"), "flash.err_passkey_last") {
		t.Fatalf("delete last: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if e.fresh("dave").Passkeys != 1 {
		t.Fatal("last passkey deleted")
	}
	// The app may go: the passkey remains.
	r := b.post("/profile/2fa/disable", url.Values{"password": {testPassword}})
	if !strings.Contains(r.Header.Get("Location"), "flash.app_disabled") {
		t.Fatalf("disable app: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if u := e.fresh("dave"); u.TOTPEnabled || u.Passkeys != 1 {
		t.Fatal("app not disabled")
	}
	if n, _ := e.svc.Store.CountRecoveryCodes(ctx, dave.ID); n != 9 {
		t.Fatalf("%d recovery codes", n)
	}
}

func TestPasskeyRemoval(t *testing.T) {
	e := passkeyEnv(t)
	ctx := context.Background()
	e.user("dave", rbac.RoleUser)
	e.user("eve", rbac.RoleUser)
	d := e.login("dave")
	a := webauthntest.New(pkOrigin)
	d.addPasskey(a, "Laptop")
	dave := e.fresh("dave")
	keys, _ := e.svc.Store.ListPasskeys(ctx, dave.ID)
	id := keys[0].ID

	// Only one's own.
	v := e.login("eve")
	if r := v.post("/profile/passkeys/"+id+"/rename", url.Values{"name": {"mine"}}); r.StatusCode != http.StatusNotFound {
		t.Fatalf("rename other's: %d", r.StatusCode)
	}
	if r := v.post("/profile/passkeys/"+id+"/delete", nil); r.StatusCode != http.StatusNotFound {
		t.Fatalf("delete other's: %d", r.StatusCode)
	}
	if r := d.post("/profile/passkeys/"+id+"/rename", url.Values{"name": {"Work laptop"}}); !strings.Contains(r.Header.Get("Location"), "flash.passkey_renamed") {
		t.Fatalf("rename: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if k, _ := e.svc.Store.ListPasskeys(ctx, dave.ID); k[0].Name != "Work laptop" {
		t.Fatalf("name %q", k[0].Name)
	}

	// With the role required to use 2FA, the last factor stays.
	st, _ := e.svc.Settings(ctx)
	st.Require2FARoles = []string{rbac.RoleUser}
	if err := e.svc.SaveSettingsRaw(ctx, st); err != nil {
		t.Fatal(err)
	}
	if r := d.post("/profile/passkeys/"+id+"/delete", nil); !strings.Contains(r.Header.Get("Location"), "flash.err_passkey_last") {
		t.Fatalf("delete last factor: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	st.Require2FARoles = nil
	if err := e.svc.SaveSettingsRaw(ctx, st); err != nil {
		t.Fatal(err)
	}

	// Removing needs a recent sign-in.
	late := e.sessionWithoutProof("dave")
	if r := late.post("/profile/passkeys/"+id+"/delete", nil); r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), "/reauth") {
		t.Fatalf("without recent sign-in: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if r := d.post("/profile/passkeys/"+id+"/delete", nil); !strings.Contains(r.Header.Get("Location"), "flash.passkey_removed") {
		t.Fatalf("delete: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	u := e.fresh("dave")
	if u.Passkeys != 0 || u.Has2FA() {
		t.Fatal("passkey not removed")
	}
	// With the last factor, the recovery codes go.
	if n, _ := e.svc.Store.CountRecoveryCodes(ctx, u.ID); n != 0 {
		t.Fatalf("%d recovery codes", n)
	}
	if late.get("/profile").StatusCode != http.StatusSeeOther {
		t.Fatal("other session not ended")
	}
	if e.auditCount("passkey.removed", "dave") != 1 {
		t.Fatal("not audited")
	}
	// It signs in no more.
	b := e.anon()
	b.get("/login")
	reply, _ := b.begin("/login/passkey/begin")
	answer, _ := a.Get(reply.Options, nil)
	if r := b.post("/login/passkey", url.Values{"credential": {string(answer)}}); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("removed passkey signs in: %d", r.StatusCode)
	}
}

func TestPasskeyConfirmsIdentity(t *testing.T) {
	e := passkeyEnv(t)
	e.user("dave", rbac.RoleUser)
	a := webauthntest.New(pkOrigin)
	e.login("dave").addPasskey(a, "Laptop")

	d := e.sessionWithoutProof("dave")
	reply, _ := d.begin("/profile/passkeys/begin")
	if reply.Redirect != "/reauth?next=/profile/2fa" || reply.Options != nil {
		t.Fatalf("no recent sign-in: %+v", reply)
	}
	if r := d.get(reply.Redirect); !strings.Contains(r.Body, `action="/reauth/passkey"`) {
		t.Fatal("no passkey confirmation offered")
	}
	// A wrong answer confirms nothing.
	d.begin("/reauth/passkey/begin")
	if r := d.post("/reauth/passkey", url.Values{"credential": {"{}"}, "next": {"/profile/2fa"}}); r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("bad answer: %d", r.StatusCode)
	}
	if reply, _ := d.begin("/profile/passkeys/begin"); reply.Options != nil {
		t.Fatal("confirmed by a bad answer")
	}
	r := d.usePasskey(a, "/reauth/passkey/begin", "/reauth/passkey", url.Values{"next": {"/profile/2fa"}})
	if r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), "/profile/2fa?flash=flash.reauth_done") {
		t.Fatalf("confirm: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if reply, _ := d.begin("/profile/passkeys/begin"); reply.Options == nil {
		t.Fatalf("after confirming: %+v", reply)
	}
	if e.auditCount("reauth.success", "dave") != 1 {
		t.Fatal("not audited")
	}
	// The attempts of a session are used up, also with the right passkey.
	d = e.sessionWithoutProof("dave")
	for range 10 {
		d.post("/reauth/passkey", url.Values{"credential": {"{}"}})
	}
	if r := d.usePasskey(a, "/reauth/passkey/begin", "/reauth/passkey", nil); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "Too many attempts") {
		t.Errorf("after 10 attempts: %d", r.StatusCode)
	}
}

func TestPasskeyCounterAndRefusals(t *testing.T) {
	e := passkeyEnv(t)
	ctx := context.Background()
	e.user("dave", rbac.RoleUser)
	a := webauthntest.New(pkOrigin)
	a.Counting = true
	e.login("dave").addPasskey(a, "Key")
	signIn := func() result {
		b := e.anon()
		b.get("/login")
		return b.usePasskey(a, "/login/passkey/begin", "/login/passkey", nil)
	}
	if r := signIn(); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-in: %d", r.StatusCode)
	}
	keys, _ := e.svc.Store.ListPasskeys(ctx, e.users["dave"].ID)
	if keys[0].SignCount != 2 {
		t.Fatalf("counter %d", keys[0].SignCount)
	}
	// A copy of the passkey, behind the original's counter.
	a.Credentials[0].Counter = 0
	if r := signIn(); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("copied passkey: %d", r.StatusCode)
	}
	a.Credentials[0].Counter = 10

	// Without user verification.
	a.NoUV = true
	if r := signIn(); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no UV: %d", r.StatusCode)
	}
	a.NoUV = false

	// A disabled account.
	u := e.fresh("dave")
	u.Disabled = true
	if err := e.svc.Store.UpdateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if r := signIn(); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("disabled: %d", r.StatusCode)
	}
	u.Disabled = false
	if err := e.svc.Store.UpdateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if r := signIn(); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("enabled again: %d", r.StatusCode)
	}

	// Without the CSRF header no ceremony starts.
	b := e.anon()
	b.get("/login")
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/login/passkey/begin", nil)
	if r := b.do(req); r.StatusCode != http.StatusForbidden {
		t.Fatalf("without CSRF: %d", r.StatusCode)
	}

	// Without local sign-in, no passkey sign-in either.
	e.srv.cfg.Auth.LocalLogin = false
	if r := b.get("/login"); strings.Contains(r.Body, "/login/passkey") {
		t.Fatal("passkey sign-in offered")
	}
	if _, status := b.begin("/login/passkey/begin"); status != http.StatusNotFound {
		t.Fatalf("begin: %d", status)
	}
}

func TestPasskeysOff(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.user("dave", rbac.RoleUser)
	b := e.anon()
	if r := b.get("/login"); strings.Contains(r.Body, "data-passkey") {
		t.Fatal("passkey sign-in offered")
	}
	if _, status := b.begin("/login/passkey/begin"); status != http.StatusNotFound {
		t.Fatalf("begin: %d", status)
	}
	d := e.login("dave")
	if r := d.get("/profile/2fa"); !strings.Contains(r.Body, `action="/profile/2fa/setup"`) || strings.Contains(r.Body, "data-passkey") {
		t.Fatal("2FA page")
	}
	if _, status := d.begin("/profile/passkeys/begin"); status != http.StatusNotFound {
		t.Fatalf("add begin: %d", status)
	}

	// A stored passkey rule is kept, and applies to no one meanwhile.
	st, _ := e.svc.Settings(ctx)
	st.RequirePasskeyRoles = []string{rbac.RoleUser}
	if err := e.svc.SaveSettingsRaw(ctx, st); err != nil {
		t.Fatal(err)
	}
	admin := e.login("admin")
	if r := admin.get("/settings"); strings.Contains(r.Body, `name="require_passkey"`) {
		t.Fatal("passkey rule offered")
	}
	if e.srv.requiresPasskey(httptestRequest(), rbac.RoleUser) {
		t.Fatal("passkey rule applies")
	}
	if r := admin.saveSettings("/settings", settingsForm(t, admin)); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d", r.StatusCode)
	}
	if st, _ := e.svc.Settings(ctx); len(st.RequirePasskeyRoles) != 1 {
		t.Fatal("passkey rule dropped")
	}
}

func TestAdminResetRemovesPasskeys(t *testing.T) {
	e := passkeyEnv(t)
	ctx := context.Background()
	e.user("dave", rbac.RoleUser)
	e.login("dave").addPasskey(webauthntest.New(pkOrigin), "Key")
	admin := e.login("admin")
	if r := admin.get("/users/" + e.users["dave"].ID); !strings.Contains(r.Body, `value="reset_2fa"`) {
		t.Fatal("no reset offered")
	}
	r := admin.post("/users/"+e.users["dave"].ID+"/action", url.Values{"action": {"reset_2fa"}})
	if !strings.Contains(r.Header.Get("Location"), "flash.2fa_reset") {
		t.Fatalf("reset: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if u := e.fresh("dave"); u.Passkeys != 0 || u.Has2FA() {
		t.Fatal("passkeys kept")
	}
	if n, _ := e.svc.Store.CountRecoveryCodes(ctx, e.users["dave"].ID); n != 0 {
		t.Fatalf("%d recovery codes", n)
	}
}

func TestSettingsSavePasskeyRule(t *testing.T) {
	e := passkeyEnv(t)
	ctx := context.Background()
	admin := e.login("admin")
	if r := admin.get("/settings"); !strings.Contains(r.Body, `name="require_passkey"`) {
		t.Fatal("passkey rule not offered")
	}
	v := settingsForm(t, admin)
	v["require_passkey"] = []string{rbac.RoleOperator, "nope"}
	if r := admin.saveSettings("/settings", v); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d", r.StatusCode)
	}
	st, _ := e.svc.Settings(ctx)
	if strings.Join(st.RequirePasskeyRoles, ",") != rbac.RoleOperator || !st.Requires2FA(rbac.RoleOperator) {
		t.Fatalf("rule: %v", st.RequirePasskeyRoles)
	}
}

// settingsForm is the settings form with the current settings.
func settingsForm(t *testing.T, b *browser) url.Values {
	t.Helper()
	st, err := b.e.svc.Settings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	v := url.Values{
		"endpoint": {"vpn.example.com"}, "listen_port": {strconv.Itoa(st.ListenPort)},
		"addresses": {strings.Join(st.Addresses, ", ")}, "allowed_ips": {strings.Join(st.AllowedIPs, ", ")},
		"dns":                  {strings.Join(st.DNS, ", ")},
		"persistent_keepalive": {strconv.Itoa(st.PersistentKeepalive)},
		"firewall_backend":     {st.FirewallBackend}, "one_time_link_hours": {strconv.Itoa(st.OneTimeLinkHours)},
		"audit_retention_days": {strconv.Itoa(st.AuditRetentionDays)}, "history_days": {strconv.Itoa(st.HistoryDays)},
		"default_user_quota": {strconv.FormatInt(st.DefaultUserQuota, 10)},
	}
	if st.NAT {
		v.Set("nat", "on")
	}
	return v
}

// saveSettings saves a form of the settings page as it shows them now.
func (b *browser) saveSettings(path string, v url.Values) result {
	b.e.t.Helper()
	st, err := b.e.svc.Settings(context.Background())
	if err != nil {
		b.e.t.Fatal(err)
	}
	if v.Set("version", settingsVersion(st)); path == "/settings/mail" {
		v.Set("version", mailVersion(st))
	}
	return b.post(path, v)
}

func httptestRequest() *http.Request { return httptest.NewRequest(http.MethodGet, "/", nil) }

// While the database cannot be read, a passkey, a recovery code and a single
// sign-on are not refused as wrong.
func TestUnreadableSignIns(t *testing.T) {
	e := passkeyEnv(t)
	p := newOIDCProvider(t, e, config.ProviderConfig{})
	if !p.signIn() {
		t.Fatal("not signed in")
	}
	without := func(table string, f func()) {
		storetest.Exec(t, e.svc.Store, "ALTER TABLE "+table+" RENAME TO gone")
		defer storetest.Exec(t, e.svc.Store, "ALTER TABLE gone RENAME TO "+table)
		f()
	}
	b := e.anon()
	u, err := url.Parse(b.get("/auth/corp/start").Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	p.nonce = u.Query().Get("nonce")
	without("app_users", func() {
		if r := b.get("/auth/corp/callback?state=" + url.QueryEscape(u.Query().Get("state")) + "&code=c"); r.StatusCode != http.StatusInternalServerError {
			t.Errorf("single sign-on: %d", r.StatusCode)
		}
	})
	e.user("dave", rbac.RoleUser)
	d := e.login("dave")
	a := webauthntest.New(pkOrigin)
	codes := shownCodes(d.addPasskey(a, "Laptop").Body)
	for _, table := range []string{"passkeys", "app_users"} {
		b := e.anon()
		b.get("/login")
		reply, _ := b.begin("/login/passkey/begin")
		body, err := a.Get(reply.Options, nil)
		if err != nil {
			t.Fatal(err)
		}
		without(table, func() {
			if r := b.post("/login/passkey", url.Values{"credential": {string(body)}}); r.StatusCode != http.StatusInternalServerError {
				t.Errorf("a passkey without %s: %d", table, r.StatusCode)
			}
		})
	}
	b = e.passwordStep("dave")
	without("recovery_codes", func() {
		if r := b.post("/login/2fa", url.Values{"code": {codes[0]}}); r.StatusCode != http.StatusInternalServerError {
			t.Errorf("a recovery code: %d", r.StatusCode)
		}
	})
	if n := e.auditCount("login.failed", "") + e.auditCount("login.mfa_failed", "") + e.auditCount("login.sso_failed", ""); n != 0 {
		t.Errorf("%d refusals are recorded", n)
	}
	if r := b.post("/login/2fa", url.Values{"code": {codes[0]}}); r.Header.Get("Location") != "/" {
		t.Errorf("the same code afterwards: %d", r.StatusCode)
	}
}

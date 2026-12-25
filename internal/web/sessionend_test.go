package web

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// heldPost starts a POST of form to path in b's session, sending its
// headers and all of its body but the last byte; finish sends that byte and
// returns the answer's status and Location.
func heldPost(t *testing.T, b *browser, path string, form url.Values) (finish func() (int, string)) {
	t.Helper()
	form.Set("csrf_token", b.csrf())
	u, _ := url.Parse(b.e.ts.URL)
	var cookies []string
	for _, c := range b.c.Jar.Cookies(u) {
		cookies = append(cookies, c.Name+"="+c.Value)
	}
	body := form.Encode()
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	head := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nCookie: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n\r\n",
		path, u.Host, strings.Join(cookies, "; "), len(body))
	if _, err := conn.Write([]byte(head + body[:len(body)-1])); err != nil {
		t.Fatal(err)
	}
	return func() (int, string) {
		if _, err := conn.Write([]byte(body[len(body)-1:])); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, resp.Header.Get("Location")
	}
}

// A change is checked against the session and account as they are once
// its body has arrived: a request an administrator holds back while
// another one disables them is not then carried out.
func TestHeldChangeCheckedWhenBodyArrives(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	rogue := e.user("rogue", rbac.RoleAdmin)
	br := e.login("rogue")
	ba := e.login("admin")
	finish := heldPost(t, br, "/users", url.Values{"username": {"extra"}, "display_name": {""}, "email": {""},
		"role": {rbac.RoleAdmin}, "password": {"Kestrel-Harbour-77-Quill"}, "client_quota": {""}})
	time.Sleep(300 * time.Millisecond) // the server reads the headers
	if r := ba.saveUser(rogue.ID, url.Values{"username": {"rogue"}, "display_name": {""}, "email": {""},
		"role": {rbac.RoleAdmin}, "disabled": {"on"}, "client_quota": {""}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("disable: %d", r.StatusCode)
	}
	code, loc := finish()
	if code != http.StatusSeeOther || !strings.HasPrefix(loc, "/login") {
		t.Errorf("held request answered %d %s", code, loc)
	}
	if _, err := e.svc.Store.GetUserByUsername(ctx, "extra"); err == nil {
		t.Fatal("the held request created the account after its sender was disabled")
	}
}

// A body over the limit is refused before anything else.
func TestOversizedChangeRefused(t *testing.T) {
	e := newEnv(t)
	b := e.login("admin")
	r := b.post("/profile", url.Values{"display_name": {strings.Repeat("x", maxBodyBytes)}})
	if r.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("%d", r.StatusCode)
	}
	// Whoever is not signed in cannot make the server read as much, with a
	// cookie that is none and in a sign-in that is not finished neither.
	large := url.Values{"display_name": {strings.Repeat("x", 2*maxUnknownBody)}}
	if r := b.post("/profile", large); r.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("with a session: %d", r.StatusCode)
	}
	ts, _ := url.Parse(e.ts.URL)
	over := e.sessionWithoutProof("admin")
	old := over.c.Jar.Cookies(ts)
	i := slices.IndexFunc(old, func(c *http.Cookie) bool { return c.Name == "wgsui_session" })
	storetest.Exec(t, e.svc.Store, "UPDATE sessions SET expires_at = 1 WHERE id_hash = '"+secure.HashToken(old[i].Value)+"'")
	for name, token := range map[string]string{"none": "", "unknown": secure.RandomToken(32), "pending": pendingSession(t, e), "expired": old[i].Value} {
		b := e.anon()
		b.get("/login")
		if token != "" {
			b.c.Jar.SetCookies(ts, []*http.Cookie{{Name: "wgsui_session", Value: token, Path: "/"}})
		}
		if r := b.post("/profile", large); r.StatusCode != http.StatusRequestEntityTooLarge {
			t.Errorf("session %s: %d", name, r.StatusCode)
		}
	}
}

// pendingSession returns the token of a session of admin that waits for the
// second factor.
func pendingSession(t *testing.T, e *env) string {
	t.Helper()
	ctx := context.Background()
	u, err := e.svc.Store.GetUserByUsername(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	token, now := secure.RandomToken(32), time.Now()
	if err := e.svc.Store.CreateSession(ctx, &store.Session{IDHash: secure.HashToken(token), UserID: u.ID, MFAPending: true,
		CreatedAt: now.Unix(), LastSeen: now.Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix()}, store.SessionFor{}); err != nil {
		t.Fatal(err)
	}
	return token
}

// enrol enables 2FA for the account id in b's session (signed in just now)
// and returns two recovery codes for it.
func enrol(t *testing.T, e *env, b *browser, id string) []string {
	t.Helper()
	if r := b.post("/profile/2fa/setup", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("set-up: %d", r.StatusCode)
	}
	if r := b.post("/profile/2fa/enable", url.Values{"code": {e.pendingCode(id)}}); r.StatusCode != http.StatusOK {
		t.Fatalf("enable: %d", r.StatusCode)
	}
	u, err := e.svc.Store.GetUser(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	codes := auth.NewRecoveryCodes(2)
	if err := e.svc.Store.ReplaceRecoveryCodes(context.Background(), id, u.TOTPSecret,
		[]string{auth.HashRecoveryCode(e.svc.Box, id, codes[0]), auth.HashRecoveryCode(e.svc.Box, id, codes[1])}, getRCSession(t, b)); err != nil {
		t.Fatal(err)
	}
	return codes
}

// signedOut reports whether b's session is gone.
func signedOut(b *browser) bool {
	r := b.get("/profile")
	return r.StatusCode == http.StatusSeeOther && strings.HasPrefix(r.Header.Get("Location"), "/login")
}

// Administrators who reset their own password or 2FA end their other
// sessions, as a password change does, and keep the one they use.
func TestOwnResetEndsOtherSessions(t *testing.T) {
	e := newEnv(t)
	admin := e.users["admin"]
	for _, action := range []string{"reset_password", "reset_2fa"} {
		other := e.login("admin")
		own := e.login("admin")
		r := own.post("/users/"+admin.ID+"/action", url.Values{"action": {action}})
		if r.StatusCode != http.StatusOK && r.StatusCode != http.StatusSeeOther {
			t.Fatalf("%s: %d", action, r.StatusCode)
		}
		if !signedOut(other) {
			t.Errorf("%s: the other session is left", action)
		}
		if r := own.get("/profile/password"); r.StatusCode != http.StatusOK {
			t.Errorf("%s: the session used: %d %s", action, r.StatusCode, r.Header.Get("Location"))
		}
		// The next round signs in with the password again.
		if err := e.svc.Store.SetPassword(context.Background(), admin.ID, e.users["admin"].PasswordHash, false, "", ""); err != nil {
			t.Fatal(err)
		}
	}
}

// A sign-in waiting for its second factor ends with an administrator's
// reset of their own password: the second step then makes no session.
func TestPendingSignInEndsWithOwnReset(t *testing.T) {
	e := newEnv(t)
	admin := e.users["admin"]
	own := e.login("admin")
	codes := enrol(t, e, own, admin.ID)
	b := e.anon()
	b.get("/login")
	if r := b.post("/login", url.Values{"username": {"admin"}, "password": {testPassword}}); !strings.HasPrefix(r.Header.Get("Location"), "/login/2fa") {
		t.Fatalf("password step: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if r := own.post("/users/"+admin.ID+"/action", url.Values{"action": {"reset_password"}}); r.StatusCode != http.StatusOK {
		t.Fatalf("reset: %d", r.StatusCode)
	}
	if r := b.post("/login/2fa", url.Values{"code": {codes[0]}}); r.Header.Get("Location") != "/login" {
		t.Errorf("second step after the reset: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if !signedOut(b) {
		t.Fatal("the sign-in started with the replaced password has a session")
	}
}

// Enabling or turning off 2FA ends the account's other sessions, signed in
// without the second factor, and keeps the one used.
func TestTwoFactorChangesEndOtherSessions(t *testing.T) {
	e := newEnv(t)
	jo := e.user("jo", rbac.RoleUser)
	other := e.login("jo")
	own := e.login("jo")
	codes := enrol(t, e, own, jo.ID)
	if !signedOut(other) {
		t.Error("enabling 2FA left another session")
	}
	if r := own.get("/profile"); r.StatusCode != http.StatusOK {
		t.Fatalf("the session used: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	second := e.anon()
	second.get("/login")
	second.post("/login", url.Values{"username": {"jo"}, "password": {testPassword}})
	if r := second.post("/login/2fa", url.Values{"code": {codes[0]}}); r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") == "/login" {
		t.Fatalf("second step: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if r := own.post("/profile/2fa/disable", url.Values{"password": {testPassword}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("disable: %d", r.StatusCode)
	}
	if u, _ := e.svc.Store.GetUser(context.Background(), jo.ID); u.TOTPEnabled {
		t.Fatal("2FA still on")
	}
	if !signedOut(second) {
		t.Error("turning 2FA off left another session")
	}
	if signedOut(own) {
		t.Error("turning 2FA off ended the session used")
	}
}

// New recovery codes end the account's other sessions, among them one
// signed in with an old code, and keep the one used.
func TestNewRecoveryCodesEndOtherSessions(t *testing.T) {
	e := newEnv(t)
	jo := e.user("jo", rbac.RoleUser)
	own := e.login("jo")
	codes := enrol(t, e, own, jo.ID)
	second := e.anon()
	second.get("/login")
	second.post("/login", url.Values{"username": {"jo"}, "password": {testPassword}})
	if r := second.post("/login/2fa", url.Values{"code": {codes[0]}}); r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") == "/login" {
		t.Fatalf("second step: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if signedOut(second) {
		t.Fatal("not signed in with the code")
	}
	if r := own.post("/profile/2fa/recovery", url.Values{"password": {testPassword}}); r.StatusCode != http.StatusOK {
		t.Fatalf("new codes: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if !signedOut(second) {
		t.Error("new recovery codes left another session")
	}
	if signedOut(own) {
		t.Error("new recovery codes ended the session used")
	}
	third := e.anon()
	third.get("/login")
	third.post("/login", url.Values{"username": {"jo"}, "password": {testPassword}})
	if r := third.post("/login/2fa", url.Values{"code": {codes[1]}}); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("an old code after new ones: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
}

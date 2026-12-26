package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// The limits of what sends emails or guesses links, each alone.
func TestSendLimitsAlone(t *testing.T) {
	one := func() *auth.RateLimiter { return auth.NewRateLimiterPer(1, time.Hour) }
	t.Run("forgot", func(t *testing.T) {
		for _, by := range []string{"address", "name"} {
			e := newEnv(t)
			e.enableMail()
			ids := []string{"nobody", "someone"}
			if by == "address" {
				e.srv.resetIP = one()
			} else {
				e.srv.resetIdent = one()
				ids = []string{"Nobody", " nobody "}
			}
			b := e.anon()
			b.get("/login")
			for i, want := range []int{http.StatusOK, http.StatusTooManyRequests} {
				if r := b.post("/login/forgot", url.Values{"identifier": {ids[i]}}); r.StatusCode != want {
					t.Errorf("by %s, %d: %d", by, i, r.StatusCode)
				}
			}
		}
	})
	t.Run("account link", func(t *testing.T) {
		e := newEnv(t)
		e.srv.accountIP = one()
		b := e.anon()
		b.get("/login")
		if r := b.get("/account/x"); r.StatusCode != http.StatusNotFound {
			t.Error(r.StatusCode)
		}
		if r := b.get("/account/x"); r.StatusCode != http.StatusTooManyRequests {
			t.Error(r.StatusCode)
		}
		if r := b.post("/account/x", nil); r.StatusCode != http.StatusTooManyRequests {
			t.Error(r.StatusCode)
		}
	})
	t.Run("test email", func(t *testing.T) {
		e := newEnv(t)
		rec := e.enableMail()
		e.setEmail(e.users["admin"], "a@example.com")
		e.srv.mailSend = one()
		b := e.login("admin")
		for i, want := range []int{http.StatusOK, http.StatusTooManyRequests} {
			if r := b.post("/settings/mail/test", nil); r.StatusCode != want {
				t.Errorf("%d: %d", i, r.StatusCode)
			}
		}
		noMoreMail(t, rec, 1)
	})
	t.Run("account email", func(t *testing.T) {
		e := newEnv(t)
		e.enableMail()
		for _, n := range []string{"dave", "eve"} {
			e.setEmail(e.user(n, rbac.RoleUser), n+"@example.com")
		}
		e.srv.mailSend = one()
		b := e.login("admin")
		for i, n := range []string{"dave", "eve"} {
			want := []string{"flash.invite_sent", "flash.err_rate_limited"}[i]
			if l := b.post("/users/"+e.users[n].ID+"/action", url.Values{"action": {"send_link"}}).Header.Get("Location"); !strings.HasSuffix(l, want) {
				t.Errorf("%s: %s", n, l)
			}
		}
	})
	t.Run("import", func(t *testing.T) {
		e := newEnv(t)
		rec := e.enableMail()
		e.srv.linkGlobal = one()
		b := e.login("admin")
		r := b.post("/clients/import", url.Values{"client_link": {"on"}, "csv": {"name,email\na,a@example.com\nb,b@example.com\n"}})
		if r.StatusCode != http.StatusOK || !strings.Contains(r.Body, htmlText(e.srv.i18n.T("en", "import.note_link_limit"))) {
			t.Errorf("clients: %d", r.StatusCode)
		}
		waitMail(t, rec, 1)
		r = b.post("/users/import", url.Values{"access": {importInvite}, "create_client": {"on"}, "client_link": {"on"}, "csv": {"username,email\nxa,xa@example.com\n"}})
		if r.StatusCode != http.StatusOK || !strings.Contains(r.Body, htmlText(e.srv.i18n.T("en", "import.note_link_limit"))) {
			t.Errorf("users: %d", r.StatusCode)
		}
		waitMail(t, rec, 2) // the invitation
		noMoreMail(t, rec, 2)
	})
	t.Run("app", func(t *testing.T) {
		e := newEnv(t)
		dave := e.user("dave", rbac.RoleUser)
		b := e.login("dave")
		b.post("/profile/2fa/setup", nil)
		for e.srv.mfa.Allow("enrol:" + dave.ID) {
		}
		code := e.pendingCode(dave.ID)
		if l := b.post("/profile/2fa/enable", url.Values{"code": {code}}).Header.Get("Location"); !strings.Contains(l, "err_rate_limited") {
			t.Error(l)
		}
		if u, _ := e.svc.Store.GetUser(context.Background(), dave.ID); u.TOTPEnabled {
			t.Error("enabled")
		}
	})
}

// What cannot be recorded is not handed out.
func TestNoSecretWithoutItsRecord(t *testing.T) {
	e := newEnv(t)
	e.sqliteOnly()
	c := e.client("phone", "", "")
	b := e.login("admin")
	if r := b.get("/clients/" + c.ID + "/config?location=all"); r.StatusCode != http.StatusOK || !strings.HasPrefix(r.Body, "PK") {
		t.Errorf("zip: %d", r.StatusCode)
	}
	// The page of the error, and nothing after it.
	leaks := func(r result) bool {
		return !strings.HasSuffix(strings.TrimSpace(r.Body), "</html>") || strings.Contains(r.Body, "PrivateKey") || strings.Contains(r.Body, "\x89PNG")
	}
	e.refuseWrites("INSERT", "audit_log", func() {
		for _, p := range []string{"/clients/" + c.ID + "/config", "/clients/" + c.ID + "/config?view=1", "/clients/" + c.ID + "/config?location=all", "/clients/" + c.ID + "/qr.png", "/clients/" + c.ID + "/qr.png?download=1"} {
			if r := b.get(p); r.StatusCode != http.StatusInternalServerError || leaks(r) {
				t.Errorf("%s: %d", p, r.StatusCode)
			}
		}
		for p, v := range map[string]url.Values{"/audit/export": {"format": {"csv"}}, "/backup": backupForm("a long passphrase 12")} {
			if r := b.post(p, v); r.StatusCode != http.StatusInternalServerError || r.Header.Get("Content-Disposition") != "" || leaks(r) {
				t.Errorf("%s: %d", p, r.StatusCode)
			}
		}
	})
}

// A link to set a password works neither for a disabled account nor twice.
func TestAccountLinkMeanwhile(t *testing.T) {
	e := newEnv(t)
	rec := e.enableMail()
	dave := e.user("dave", rbac.RoleUser)
	e.setEmail(dave, "dave@example.com")
	a := e.login("admin")
	a.post("/users/"+dave.ID+"/action", url.Values{"action": {"send_link"}})
	path := accountPath(t, waitMail(t, rec, 1)[0])
	b := e.anon()
	pw := url.Values{"new_password": {"Another-Passw0rd-1"}, "confirm_password": {"Another-Passw0rd-1"}}
	storetest.Exec(t, e.svc.Store, "UPDATE app_users SET disabled = TRUE WHERE username = 'dave'")
	if r := b.get(path); r.StatusCode != http.StatusNotFound {
		t.Errorf("disabled: %d", r.StatusCode)
	}
	if r := b.post(path, pw); r.StatusCode != http.StatusNotFound {
		t.Errorf("disabled: %d", r.StatusCode)
	}
	storetest.Exec(t, e.svc.Store, "UPDATE app_users SET disabled = FALSE WHERE username = 'dave'")
	if r := b.get(path); r.StatusCode != http.StatusOK {
		t.Fatalf("enabled again: %d", r.StatusCode)
	}
	codes := b.postTogether(path, 4, func(i int) url.Values {
		return url.Values{"new_password": {"Another-Passw0rd-" + string(rune('1'+i))}, "confirm_password": {"Another-Passw0rd-" + string(rune('1'+i))}}
	})
	n := 0
	for _, c := range codes {
		if c == http.StatusSeeOther {
			n++
		} else if c != http.StatusGone && c != http.StatusNotFound {
			t.Errorf("%d", c)
		}
	}
	if n != 1 {
		t.Errorf("used %d times", n)
	}
}

// A client whose time is over stays off, one at a time and in bulk, and no
// link to it is emailed.
func TestExpiredClientStaysOff(t *testing.T) {
	e := newEnv(t)
	rec := e.enableMail()
	c := e.client("phone", "", "")
	storetest.Exec(t, e.svc.Store, "UPDATE clients SET expires_at = 5, email = 'x@example.com'")
	b := e.login("admin")
	if l := b.post("/clients/"+c.ID+"/otl", url.Values{"action": {"email"}}).Header.Get("Location"); !strings.HasSuffix(l, "flash.err_link_disabled") {
		t.Error(l)
	}
	storetest.Exec(t, e.svc.Store, "UPDATE clients SET enabled = FALSE")
	if l := b.post("/clients/"+c.ID+"/enable", nil).Header.Get("Location"); !strings.Contains(l, "flash.err_expired") {
		t.Error(l)
	}
	l := b.post("/clients/bulk", url.Values{"action": {"enable"}, "ids": {c.ID}}).Header.Get("Location")
	t.Log("bulk:", l)
	if e.reload(c).Enabled || e.served(c) {
		t.Error("enabled")
	}
	noMoreMail(t, rec, 0)
}

// Whoever may act on a client by its group alone needs it for a new one, and
// loses it with a client that moves away.
func TestOperatorOnlyInGroups(t *testing.T) {
	e := newEnv(t)
	ops := e.group("ops")
	other := e.group("other")
	e.user("oper", rbac.RoleOperator, "ops")
	b := e.login("oper")
	for _, g := range []string{"", other.ID, "nope"} {
		b.post("/clients", url.Values{"name": {"x"}, "group_id": {g}, "keepalive": {""}})
	}
	if n, _ := e.svc.Store.ListClients(context.Background(), store.ClientScope{All: true}); len(n) != 0 {
		for _, c := range n {
			t.Errorf("made %s in %q", c.Name, c.GroupID)
		}
	}
	for _, act := range []string{"disable", "delete"} {
		c := e.client("c"+act, ops.ID, "")
		w := b.postDuringChange("/clients/bulk", url.Values{"action": {act}, "ids": {c.ID}}, func() {})
		if w.Code != http.StatusSeeOther {
			t.Errorf("%s: %d", act, w.Code)
		}
		c = e.client("d"+act, ops.ID, "")
		other := e.client("e"+act, other.ID, "")
		b.post("/clients/bulk", url.Values{"action": {act}, "ids": {c.ID, other.ID}})
		if got := e.reload(other); got == nil || !got.Enabled {
			t.Errorf("%s: a client of another group", act)
		}
		if got := e.reload(c); got != nil && got.Enabled {
			t.Errorf("%s: not done", act)
		}
	}
}

// Metrics are open only when the configuration says so and there is no token.
func TestMetricsOpen(t *testing.T) {
	e := newEnv(t)
	e.srv.cfg.Metrics.AllowUnauthenticated, e.srv.cfg.Metrics.Token = true, ""
	for _, p := range []string{"/metrics", "/api/v1/metrics"} {
		if r := e.anon().get(p); r.StatusCode != http.StatusOK {
			t.Errorf("%s: %d", p, r.StatusCode)
		}
	}
}

// Over HTTPS the cookies are of this host alone, and the browser is told to
// stay with HTTPS. Pictures come from elsewhere only with Gravatar.
func TestSecureHeaders(t *testing.T) {
	e := newEnv(t)
	r := e.anon().get("/login")
	if r.Header.Get("Strict-Transport-Security") != "" || strings.Contains(r.Header.Get("Content-Security-Policy"), "gravatar") {
		t.Error(r.Header)
	}
	e.srv.cfg.BaseURL = "https://vpn.example.com"
	if _, _, err := e.svc.UpdateSettings(context.Background(), func(st *core.Settings) error { st.Gravatar = true; return nil }); err != nil {
		t.Fatal(err)
	}
	r = e.anon().get("/login")
	if r.Header.Get("Strict-Transport-Security") == "" || !strings.Contains(r.Header.Get("Content-Security-Policy"), "img-src 'self' data: https://www.gravatar.com;") {
		t.Error(r.Header)
	}
	cs := r.Cookies()
	if len(cs) == 0 {
		t.Fatal("no cookie")
	}
	for _, c := range cs {
		if !strings.HasPrefix(c.Name, "__Host-") || !c.Secure || !c.HttpOnly || c.Path != "/" || c.Domain != "" {
			t.Error(c)
		}
	}
}

// Where a sign-in may lead.
func TestLocalURLs(t *testing.T) {
	for _, u := range []string{"", "x", "//x", "///x", "/\\x", "/a/../\\x", "/\tx", "/\x7f", "http://x", "/a\nb", "/%zz", "javascript:alert(1)", "/" + strings.Repeat("a", 512)} {
		if isLocalURL(u) {
			t.Errorf("%q", u)
		}
	}
	for _, u := range []string{"/", "/clients?x=//y", "/a/b#c", "/a?next=http://x"} {
		if !isLocalURL(u) {
			t.Errorf("%q", u)
		}
	}
}

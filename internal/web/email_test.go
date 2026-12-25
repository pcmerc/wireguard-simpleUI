package web

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

const testBaseURL = "http://vpn.example.test"

// enableMail configures SMTP with a recording sender and starts the queue.
func (e *env) enableMail() *mail.Recorder {
	e.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	e.t.Cleanup(cancel)
	rec := &mail.Recorder{}
	e.svc.Cfg.BaseURL = testBaseURL
	e.svc.Mailer = mail.NewMailer(e.svc.MailConfig, rec, slog.New(slog.DiscardHandler))
	go e.svc.Mailer.Run(ctx)
	if _, _, err := e.svc.UpdateSettings(ctx, func(st *core.Settings) error {
		return e.svc.SetSMTP(st, core.SMTPSettings{Host: "localhost", Security: mail.SecurityNone, From: "vpn@example.test"}, "", false)
	}); err != nil {
		e.t.Fatal(err)
	}
	return rec
}

func (e *env) setEmail(u *store.User, addr string) {
	e.t.Helper()
	u.Email = addr
	if err := e.svc.Store.UpdateUser(context.Background(), u); err != nil {
		e.t.Fatal(err)
	}
}

// waitMail waits until rec holds n messages and returns them.
func waitMail(t *testing.T, rec *mail.Recorder, n int) []mail.Message {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		msgs := rec.Messages()
		if len(msgs) >= n {
			return msgs
		}
		if time.Now().After(deadline) {
			t.Fatalf("got %d emails, want %d", len(msgs), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// noMoreMail checks that rec still holds exactly n messages a little later.
func noMoreMail(t *testing.T, rec *mail.Recorder, n int) {
	t.Helper()
	time.Sleep(200 * time.Millisecond)
	if got := len(rec.Messages()); got != n {
		t.Fatalf("got %d emails, want %d", got, n)
	}
}

var accountLinkRE = regexp.MustCompile(regexp.QuoteMeta(testBaseURL) + `(/account/[A-Za-z0-9_-]{43})`)

func accountPath(t *testing.T, m mail.Message) string {
	t.Helper()
	p := accountLinkRE.FindStringSubmatch(m.Body)
	if p == nil {
		t.Fatalf("no account link in email:\n%s", m.Body)
	}
	return p[1]
}

func TestForgotPasswordUnavailableWithoutMail(t *testing.T) {
	e := newEnv(t)
	a := e.anon()
	if r := a.get("/login"); strings.Contains(r.Body, "/login/forgot") {
		t.Fatal("forgot link shown without email")
	}
	if r := a.get("/login/forgot"); r.StatusCode != http.StatusNotFound {
		t.Fatalf("forgot page without email: %d", r.StatusCode)
	}
}

func TestForgotPasswordFlow(t *testing.T) {
	e := newEnv(t)
	rec := e.enableMail()
	alice := e.user("alice", rbac.RoleUser)
	e.setEmail(alice, "alice@example.test")
	victim := e.login("alice") // an existing session must end on reset

	a := e.anon()
	if r := a.get("/login"); !strings.Contains(r.Body, "/login/forgot") {
		t.Fatal("forgot link not shown")
	}
	a.get("/login/forgot")
	known := a.post("/login/forgot", url.Values{"identifier": {"alice@example.test"}})
	unknown := a.post("/login/forgot", url.Values{"identifier": {"nobody@example.test"}})
	if known.StatusCode != http.StatusOK || known.StatusCode != unknown.StatusCode || known.Body != unknown.Body {
		t.Fatalf("responses differ: %d vs %d", known.StatusCode, unknown.StatusCode)
	}
	msgs := waitMail(t, rec, 1)
	m := msgs[0]
	if m.To != "alice@example.test" || !strings.Contains(m.Body, testBaseURL+"/account/") {
		t.Fatalf("unexpected email to %s:\n%s", m.To, m.Body)
	}
	path := accountPath(t, m)

	// A second request within the cooldown sends nothing.
	a.post("/login/forgot", url.Values{"identifier": {"alice"}})
	noMoreMail(t, rec, 1)

	// Viewing the link does not consume it.
	b := e.anon()
	for range 2 {
		if r := b.get(path); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "alice") {
			t.Fatalf("account page: %d", r.StatusCode)
		}
	}
	// Policy and confirmation are checked before the link is used up.
	if r := b.post(path, url.Values{"new_password": {"short"}, "confirm_password": {"short"}}); r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("weak password: %d", r.StatusCode)
	}
	if r := b.post(path, url.Values{"new_password": {"New-Passw0rd-456"}, "confirm_password": {"Other-Passw0rd-456"}}); r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("mismatch: %d", r.StatusCode)
	}
	r := b.post(path, url.Values{"new_password": {"New-Passw0rd-456"}, "confirm_password": {"New-Passw0rd-456"}})
	if r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), "/login") {
		t.Fatalf("set password: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	// Single use.
	if r := b.post(path, url.Values{"new_password": {"Third-Passw0rd-789"}, "confirm_password": {"Third-Passw0rd-789"}}); r.StatusCode == http.StatusSeeOther {
		t.Fatal("link reusable")
	}
	if r := b.get(path); r.StatusCode != http.StatusNotFound {
		t.Fatalf("used link: %d", r.StatusCode)
	}
	u, _ := e.svc.Store.GetUser(context.Background(), alice.ID)
	if !hasPassword(u.PasswordHash, "New-Passw0rd-456") {
		t.Fatal("password not changed")
	}
	if r := victim.get("/profile"); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("old session still valid: %d", r.StatusCode)
	}
	// The account owner is told about the change.
	msgs = waitMail(t, rec, 2)
	if msgs[1].To != "alice@example.test" || msgs[1].Subject == m.Subject {
		t.Fatalf("no security notice: %+v", msgs[1])
	}
}

func TestForgotPasswordSkipsSSOOnlyAndDisabled(t *testing.T) {
	e := newEnv(t)
	rec := e.enableMail()
	ctx := context.Background()
	sso := &store.User{Username: "sso", Role: rbac.RoleUser, Email: "sso@example.test", ClientQuota: -1}
	if err := e.svc.Store.CreateUser(ctx, sso); err != nil {
		t.Fatal(err)
	}
	off := e.user("off", rbac.RoleUser)
	off.Disabled = true
	e.setEmail(off, "off@example.test")

	a := e.anon()
	a.get("/login/forgot")
	for _, id := range []string{"sso", "off@example.test"} {
		if r := a.post("/login/forgot", url.Values{"identifier": {id}}); r.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", id, r.StatusCode)
		}
	}
	noMoreMail(t, rec, 0)
}

func TestAccountLinkInvalidTokens(t *testing.T) {
	e := newEnv(t)
	e.enableMail()
	a := e.anon()
	for _, p := range []string{"/account/short", "/account/" + strings.Repeat("A", 43)} {
		if r := a.get(p); r.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: %d", p, r.StatusCode)
		}
	}
}

func TestInviteOnCreate(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin")

	// Without email, an invitation is refused.
	r := admin.post("/users", url.Values{"username": {"carol"}, "role": {rbac.RoleUser}, "email": {"carol@example.test"}, "send_invite": {"on"}})
	if r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("invite without email configured: %d", r.StatusCode)
	}

	rec := e.enableMail()
	r = admin.post("/users", url.Values{"username": {"dave"}, "role": {rbac.RoleUser}, "send_invite": {"on"}})
	if r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("invite without address: %d", r.StatusCode)
	}
	r = admin.post("/users", url.Values{"username": {"carol"}, "role": {rbac.RoleUser}, "email": {"carol@example.test"}, "send_invite": {"on"}, "password": {"Ignored-Passw0rd-1"}})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("create with invite: %d", r.StatusCode)
	}
	carol, err := e.svc.Store.GetUserByUsername(context.Background(), "carol")
	if err != nil {
		t.Fatal(err)
	}
	if carol.PasswordHash != "" {
		t.Fatal("invited user has a password set by the administrator")
	}
	m := waitMail(t, rec, 1)[0]
	if m.To != "carol@example.test" {
		t.Fatalf("invite sent to %s", m.To)
	}
	path := accountPath(t, m)
	b := e.anon()
	b.get(path)
	if r := b.post(path, url.Values{"new_password": {"Invited-Passw0rd-1"}, "confirm_password": {"Invited-Passw0rd-1"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("accept invite: %d", r.StatusCode)
	}
	b.get("/login")
	if r := b.post("/login", url.Values{"username": {"carol"}, "password": {"Invited-Passw0rd-1"}}); r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") == "/login" {
		t.Fatalf("login after invite: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
}

func TestAdminSendLinkReplacesOlderLink(t *testing.T) {
	e := newEnv(t)
	rec := e.enableMail()
	bob := e.user("bob", rbac.RoleUser)
	e.setEmail(bob, "bob@example.test")
	admin := e.login("admin")
	for range 2 {
		if r := admin.post("/users/"+bob.ID+"/action", url.Values{"action": {"send_link"}}); r.StatusCode != http.StatusSeeOther {
			t.Fatalf("send link: %d", r.StatusCode)
		}
	}
	msgs := waitMail(t, rec, 2)
	first, second := accountPath(t, msgs[0]), accountPath(t, msgs[1])
	a := e.anon()
	if r := a.get(first); r.StatusCode != http.StatusNotFound {
		t.Fatalf("older link still valid: %d", r.StatusCode)
	}
	if r := a.get(second); r.StatusCode != http.StatusOK {
		t.Fatalf("newer link: %d", r.StatusCode)
	}
	// Out-of-scope roles cannot send links.
	e.user("op", rbac.RoleOperator)
	if r := e.login("op").post("/users/"+bob.ID+"/action", url.Values{"action": {"send_link"}}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("operator send link: %d", r.StatusCode)
	}
}

func TestSMTPSettingsRequireReauth(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin")
	form := url.Values{"smtp_host": {"localhost"}, "smtp_security": {mail.SecurityNone}, "smtp_from": {"vpn@example.test"},
		"invite_link_hours": {"48"}, "expiry_warning_days": {"3"}}
	if r := admin.saveSettings("/settings/mail", form); r.StatusCode == http.StatusSeeOther {
		t.Fatal("saved without re-authentication")
	}
	form.Set("password", "wrong-password")
	if r := admin.saveSettings("/settings/mail", form); r.StatusCode == http.StatusSeeOther {
		t.Fatal("saved with a wrong password")
	}
	if e.svc.MailConfigured(context.Background()) {
		t.Fatal("SMTP configured after failed re-authentication")
	}
	form.Set("password", testPassword)
	// A remote host without TLS is rejected.
	form.Set("smtp_host", "mail.example.test")
	if r := admin.saveSettings("/settings/mail", form); r.StatusCode == http.StatusSeeOther {
		t.Fatal("plaintext SMTP to a remote host accepted")
	}
	form.Set("smtp_host", "localhost")
	form.Set("smtp_password", "smtp-secret")
	if r := admin.saveSettings("/settings/mail", form); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d", r.StatusCode)
	}
	st, _ := e.svc.Settings(context.Background())
	if st.SMTP.Host != "localhost" || st.InviteLinkHours != 48 {
		t.Fatalf("not saved: %+v", st.SMTP)
	}
	if st.SMTP.Password == "" || strings.Contains(st.SMTP.Password, "smtp-secret") {
		t.Fatal("SMTP password not sealed")
	}
	cfg, err := e.svc.MailConfig(context.Background())
	if err != nil || cfg.Password != "smtp-secret" {
		t.Fatalf("password does not round-trip: %v", err)
	}
	if r := admin.get("/settings"); strings.Contains(r.Body, "smtp-secret") {
		t.Fatal("SMTP password shown on the settings page")
	}

	// The saved password goes to no other server.
	form.Del("smtp_password")
	form.Set("smtp_host", "127.0.0.1")
	if r := admin.saveSettings("/settings/mail", form); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, e.svc.I18n.T("en", "settings.err_smtp_password_again")) {
		t.Fatalf("another server gets the saved password: %d", r.StatusCode)
	}
}

func TestSMTPConfigLocksFields(t *testing.T) {
	e := newEnv(t)
	e.svc.Cfg.SMTP.Host = "localhost"
	e.svc.Cfg.SMTP.Security = mail.SecurityNone
	e.svc.Cfg.SMTP.From = "config@example.test"
	if _, _, err := e.svc.UpdateSettings(context.Background(), func(st *core.Settings) error {
		return e.svc.SetSMTP(st, core.SMTPSettings{Host: "evil.example.test", Security: mail.SecurityStartTLS, From: "ui@example.test", FromName: "UI"}, "", false)
	}); err != nil {
		t.Fatal(err)
	}
	cfg, err := e.svc.MailConfig(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "localhost" || cfg.From != "config@example.test" || cfg.FromName != "UI" {
		t.Fatalf("locked fields overridden: %+v", cfg)
	}
}

func TestTestEmail(t *testing.T) {
	e := newEnv(t)
	rec := e.enableMail()
	admin := e.login("admin")
	if r := admin.post("/settings/mail/test", nil); r.StatusCode != http.StatusUnprocessableEntity || len(rec.Messages()) > 0 {
		t.Fatalf("test email without an address: %d", r.StatusCode)
	}
	e.setEmail(e.users["admin"], "admin@example.test")
	if r := admin.post("/settings/mail/test", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("test email: %d", r.StatusCode)
	}
	if msgs := rec.Messages(); len(msgs) != 1 || msgs[0].To != "admin@example.test" {
		t.Fatalf("test email not sent synchronously: %d", len(msgs))
	}
}

func TestEmailChangeRequiresReauthAndNotifiesOldAddress(t *testing.T) {
	e := newEnv(t)
	rec := e.enableMail()
	alice := e.user("alice", rbac.RoleUser)
	e.setEmail(alice, "alice@example.test")
	b := e.login("alice")
	form := url.Values{"display_name": {"Alice"}, "email": {"attacker@example.test"}}
	if r := b.post("/profile", form); r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("email change without re-auth: %d", r.StatusCode)
	}
	// Other profile fields can change without re-authentication.
	if r := b.post("/profile", url.Values{"display_name": {"Alice A"}, "email": {"alice@example.test"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("display name change: %d", r.StatusCode)
	}
	form.Set("password", testPassword)
	if r := b.post("/profile", form); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("email change with re-auth: %d", r.StatusCode)
	}
	m := waitMail(t, rec, 1)[0]
	if m.To != "alice@example.test" {
		t.Fatalf("notice sent to %s, want the old address", m.To)
	}
	if strings.Contains(m.Body, "attacker@example.test") {
		t.Fatal("new address not masked")
	}
}

func TestLockoutNotice(t *testing.T) {
	e := newEnv(t)
	rec := e.enableMail()
	e.svc.Cfg.Auth.LockoutThreshold = 2
	alice := e.user("alice", rbac.RoleUser)
	e.setEmail(alice, "alice@example.test")
	a := e.anon()
	a.get("/login")
	for range 4 {
		a.post("/login", url.Values{"username": {"alice"}, "password": {"wrong-password-1A"}})
	}
	m := waitMail(t, rec, 1)[0]
	if m.To != "alice@example.test" {
		t.Fatalf("lockout notice to %s", m.To)
	}
	noMoreMail(t, rec, 1) // at most one per hour
}

func TestSecurityNotificationsCanBeDisabled(t *testing.T) {
	e := newEnv(t)
	rec := e.enableMail()
	ctx := context.Background()
	st, _ := e.svc.Settings(ctx)
	st.SecurityNotifications = false
	if err := e.svc.SaveSettingsRaw(ctx, st); err != nil {
		t.Fatal(err)
	}
	alice := e.user("alice", rbac.RoleUser)
	e.setEmail(alice, "alice@example.test")
	b := e.login("alice")
	r := b.post("/profile/password", url.Values{"current_password": {testPassword}, "new_password": {"New-Passw0rd-456"}, "confirm_password": {"New-Passw0rd-456"}})
	if r.StatusCode != http.StatusSeeOther {
		t.Fatalf("password change: %d", r.StatusCode)
	}
	noMoreMail(t, rec, 0)
}

func TestClientLinkEmail(t *testing.T) {
	e := newEnv(t)
	rec := e.enableMail()
	c := e.client("laptop", "", "")
	c.Email = "laptop@example.test"
	if err := e.save(c); err != nil {
		t.Fatal(err)
	}
	admin := e.login("admin")
	r := admin.post("/clients/"+c.ID+"/otl", url.Values{"action": {"email"}})
	if r.StatusCode != http.StatusSeeOther || !strings.Contains(r.Header.Get("Location"), "flash.link_emailed") {
		t.Fatalf("email link: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	m := waitMail(t, rec, 1)[0]
	if m.To != "laptop@example.test" {
		t.Fatalf("link sent to %s", m.To)
	}
	if strings.Contains(m.Body, "PrivateKey") || strings.Contains(m.Body, "[Interface]") {
		t.Fatal("configuration included in the email")
	}
	p := regexp.MustCompile(regexp.QuoteMeta(testBaseURL) + `(/l/[A-Za-z0-9_-]+)`).FindStringSubmatch(m.Body)
	if p == nil {
		t.Fatalf("no link in email:\n%s", m.Body)
	}
	a := e.anon()
	a.get(p[1])
	if r := a.post(p[1]+"/download", nil); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "[Interface]") {
		t.Fatalf("emailed link: %d", r.StatusCode)
	}

	// Disabled clients get no link.
	c = e.reload(c)
	c.Enabled = false
	if err := e.save(c); err != nil {
		t.Fatal(err)
	}
	r = admin.post("/clients/"+c.ID+"/otl", url.Values{"action": {"email"}})
	if !strings.Contains(r.Header.Get("Location"), "flash.err_link_disabled") {
		t.Fatalf("disabled client: %s", r.Header.Get("Location"))
	}
	noMoreMail(t, rec, 1)
}

func TestEmailPagesRender(t *testing.T) {
	e := newEnv(t)
	e.enableMail()
	bob := e.user("bob", rbac.RoleUser)
	e.setEmail(bob, "bob@example.test")
	c := e.client("laptop", "", bob.ID)
	c.Email = "laptop@example.test"
	if err := e.save(c); err != nil {
		t.Fatal(err)
	}
	admin := e.login("admin")
	for path, want := range map[string]string{
		"/users/new":       `name="send_invite"`,
		"/users/" + bob.ID: `value="send_link"`,
		"/clients/" + c.ID: `value="email"`,
		"/settings":        `action="/settings/mail"`,
		"/profile":         `name="email"`,
	} {
		r := admin.get(path)
		if r.StatusCode != http.StatusOK || !strings.Contains(r.Body, want) {
			t.Errorf("GET %s: %d, missing %s", path, r.StatusCode, want)
		}
	}
}

// Self-service users must not be able to make the server mail arbitrary
// recipients: they may only email links to their own confirmed address.
func TestUserCanOnlyEmailLinksToOwnConfirmedAddress(t *testing.T) {
	e := newEnv(t)
	rec := e.enableMail()
	ctx := context.Background()
	alice := e.user("alice", rbac.RoleUser)
	c := e.client("phone", "", alice.ID)
	c.Email = "victim@example.test"
	if err := e.save(c); err != nil {
		t.Fatal(err)
	}
	b := e.login("alice")
	r := b.post("/clients/"+c.ID+"/otl", url.Values{"action": {"email"}})
	if !strings.Contains(r.Header.Get("Location"), "flash.err_link_own_email") {
		t.Fatalf("user emailed another address: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if strings.Contains(b.get("/clients/"+c.ID).Body, `value="email"`) {
		t.Fatal("email button shown for a foreign address")
	}
	// Own but unconfirmed address: still refused.
	alice.Email = "victim@example.test"
	if err := e.svc.Store.UpdateUser(ctx, alice); err != nil {
		t.Fatal(err)
	}
	if r := b.post("/clients/"+c.ID+"/otl", url.Values{"action": {"email"}}); !strings.Contains(r.Header.Get("Location"), "flash.err_link_own_email") {
		t.Fatalf("unconfirmed own address: %s", r.Header.Get("Location"))
	}
	// Own confirmed address: allowed.
	alice.EmailVerified = true
	if err := e.svc.Store.UpdateUser(ctx, alice); err != nil {
		t.Fatal(err)
	}
	if r := b.post("/clients/"+c.ID+"/otl", url.Values{"action": {"email"}}); !strings.Contains(r.Header.Get("Location"), "flash.link_emailed") {
		t.Fatalf("own confirmed address: %s", r.Header.Get("Location"))
	}
	if m := waitMail(t, rec, 1)[0]; m.To != "victim@example.test" {
		t.Fatalf("sent to %s", m.To)
	}
}

// Where administrators work from is not told to the users whose accounts they
// change; where a change of one's own was made is.
func TestNoticesNameOnlyTheOwnAddress(t *testing.T) {
	e := newEnv(t)
	rec := e.enableMail()
	bob := e.user("bob", rbac.RoleUser)
	e.setEmail(bob, "bob@example.test")
	storetest.Exec(t, e.svc.Store, "UPDATE app_users SET email_verified = TRUE WHERE username = 'bob'")
	last := func(n int, subject string) string {
		t.Helper()
		m := waitMail(t, rec, n)[n-1]
		if m.To != "bob@example.test" || !strings.Contains(m.Body, subject) {
			t.Fatalf("%s: %+v", subject, m)
		}
		return m.Body
	}
	const own, none = "IP address: 127.0.0.1", "IP address: -"
	b := e.login("bob")
	const next = "Another-Passw0rd-1"
	b.post("/profile/password", url.Values{"current_password": {testPassword}, "new_password": {next}, "confirm_password": {next}})
	if text := last(1, "password of your account was changed"); !strings.Contains(text, own) {
		t.Errorf("one's own change: %s", text)
	}
	a := e.login("admin")
	for i, x := range []struct {
		subject string
		do      func()
	}{
		{"An administrator reset the password", func() { a.post("/users/"+bob.ID+"/action", url.Values{"action": {"reset_password"}}) }},
		{"An administrator reset the two-factor", func() { a.post("/users/"+bob.ID+"/action", url.Values{"action": {"reset_2fa"}}) }},
		{"email address of your account was changed", func() {
			a.saveUser(bob.ID, url.Values{"username": {"bob"}, "role": {rbac.RoleUser}, "display_name": {""}, "email": {"robert@example.test"}})
		}},
	} {
		x.do()
		if text := last(i+2, x.subject); !strings.Contains(text, none) || strings.Contains(text, "127.0.0.1") {
			t.Errorf("%s: %s", x.subject, text)
		}
	}
	carl := e.user("carl", rbac.RoleUser)
	e.setEmail(carl, "carl@example.test")
	storetest.Exec(t, e.svc.Store, "UPDATE app_users SET email_verified = TRUE WHERE username = 'carl'")
	e.login("carl").post("/profile", url.Values{"email": {"karl@example.test"}, "password": {testPassword}})
	if m := waitMail(t, rec, 5)[4]; m.To != "carl@example.test" || !strings.Contains(m.Body, own) {
		t.Errorf("a change of one's own address: %+v", m)
	}
}

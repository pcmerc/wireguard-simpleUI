package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

var linkRe = regexp.MustCompile(`/l/[A-Za-z0-9_-]{43}`)

// newLink creates a one-time link on the page of c and returns its path.
func (b *browser) newLink(c *store.Client, form url.Values) string {
	b.e.t.Helper()
	r := b.post("/clients/"+c.ID+"/otl", form)
	path := linkRe.FindString(r.Body)
	if r.StatusCode != http.StatusOK || path == "" {
		b.e.t.Fatalf("no link: %d %s", r.StatusCode, r.Body)
	}
	return path
}

func (e *env) deviceKeysOnly() {
	e.t.Helper()
	ctx := context.Background()
	s, err := e.svc.Settings(ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	s.DeviceKeysOnly = true
	if err := e.svc.SaveSettingsRaw(ctx, s); err != nil {
		e.t.Fatal(err)
	}
}

// A device sets itself up through a link: the server learns its public key
// and hands out a configuration without the private one.
func TestSetupLink(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin")
	r := admin.post("/clients", url.Values{"name": {"phone"}, "enabled": {"on"}, "key_mode": {"setup"}, "psk": {"on"}})
	if r.StatusCode != http.StatusSeeOther {
		t.Fatalf("create: %d", r.StatusCode)
	}
	c := e.clientsByName(t)["phone"]
	if c == nil || !c.KeyPending || c.Managed() || !c.HasPSK() {
		t.Fatalf("%+v", c)
	}
	page := admin.get("/clients/" + c.ID).Body
	if !strings.Contains(page, "Key pending") || strings.Contains(page, "/config") || strings.Contains(page, "qr.png") {
		t.Error("the page offers a configuration that no device can use")
	}
	if !strings.Contains(admin.get("/clients").Body, "Key pending") {
		t.Error("the list does not show it")
	}
	for _, p := range []string{"/config", "/config?view=1", "/config?location=all", "/qr.png"} {
		if r := admin.get("/clients/" + c.ID + p); r.StatusCode != http.StatusBadRequest || strings.Contains(r.Body, "[Interface]") {
			t.Errorf("%s: %d", p, r.StatusCode)
		}
	}

	// Without asking for it: this client needs such a link.
	path := admin.newLink(c, nil)
	a := e.anon()
	r = a.get(path)
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "data-setup") || !strings.Contains(r.Body, `action="`+path+`/setup"`) {
		t.Fatalf("link page: %d", r.StatusCode)
	}
	if strings.Contains(r.Body, "PresharedKey") || strings.Contains(r.Body, "already uses this configuration") {
		t.Error("the page says too much")
	}
	for _, p := range []string{"/download", "/qr"} {
		if r := a.post(path+p, nil); r.StatusCode == http.StatusOK || strings.Contains(r.Body, "[Interface]") {
			t.Errorf("%s: %d", p, r.StatusCode)
		}
	}
	kp, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	server, _ := e.svc.ServerPublicKey(context.Background())
	for _, bad := range []string{"", "x", server} {
		if r := a.post(path+"/setup", url.Values{"public_key": {bad}}); r.StatusCode != http.StatusBadRequest {
			t.Errorf("%q: %d", bad, r.StatusCode)
		}
	}
	if r := a.post(path+"/setup", url.Values{"public_key": {kp.Public}, "csrf_token": {"x"}}); r.StatusCode != http.StatusForbidden {
		t.Errorf("without the token of the page: %d", r.StatusCode)
	}
	r = a.post(path+"/setup", url.Values{"public_key": {kp.Public}})
	var reply struct{ Configs []setupConfig }
	if err := json.Unmarshal([]byte(r.Body), &reply); err != nil || r.StatusCode != http.StatusOK || len(reply.Configs) != 1 {
		t.Fatalf("%d %v %s", r.StatusCode, err, r.Body)
	}
	if cc := r.Header.Get("Cache-Control"); cc != "no-store" {
		t.Error(cc)
	}
	got := reply.Configs[0]
	if got.File != "phone.conf" || got.Name != "" || strings.Count(got.Text, wg.PrivateKeyPlaceholder) != 1 || !strings.Contains(got.Text, "PresharedKey") {
		t.Errorf("%+v", got)
	}
	if now := e.reload(c); now.PublicKey != kp.Public || now.KeyPending || now.Managed() {
		t.Errorf("%+v", now)
	}
	// The answer can get lost: the same key gets it again, for a while.
	if again := a.post(path+"/setup", url.Values{"public_key": {kp.Public}}); again.StatusCode != http.StatusOK || again.Body != r.Body {
		t.Errorf("again: %d", again.StatusCode)
	}
	thief, _ := wg.GenerateKeyPair()
	if r := a.post(path+"/setup", url.Values{"public_key": {thief.Public}}); r.StatusCode != http.StatusGone || strings.Contains(r.Body, "[Interface]") {
		t.Errorf("used twice: %d", r.StatusCode)
	}
	if r := a.get(path); r.StatusCode != http.StatusNotFound {
		t.Errorf("the page of a used link: %d", r.StatusCode)
	}
	storetest.Exec(t, e.svc.Store, fmt.Sprintf("UPDATE one_time_links SET used_at = %d WHERE used_at > 0", time.Now().Add(-core.SetupAgain).Unix()-1))
	if r := a.post(path+"/setup", url.Values{"public_key": {kp.Public}}); r.StatusCode != http.StatusNotFound || strings.Contains(r.Body, "[Interface]") {
		t.Errorf("much later: %d", r.StatusCode)
	}
	if now := e.reload(c); now.PublicKey != kp.Public {
		t.Error("another key took the place")
	}
	if n := e.auditCount("otl.setup", "phone"); n != 2 {
		t.Errorf("%d entries", n)
	}
	if page := admin.get("/clients/" + c.ID).Body; strings.Contains(page, "Key pending") || !strings.Contains(page, "/config") {
		t.Error("the page still waits for a key")
	}
}

// A link does not outlast the access of the account that made it.
func TestLinkCreatorLostAccess(t *testing.T) {
	ctx := context.Background()
	for _, kind := range []url.Values{nil, {"setup": {"on"}}} {
		e := newEnv(t)
		admin := e.login("admin")
		g := e.group("it")
		op := e.user("olga", "operator", "it")
		c := e.client("laptop", g.ID, "")
		path := e.login("olga").newLink(c, maps.Clone(kind))
		works := func(want int, when string) {
			t.Helper()
			if r := e.anon().get(path); r.StatusCode != want {
				t.Errorf("%s: %d", when, r.StatusCode)
			}
		}
		works(http.StatusOK, "new")
		set := func(change func(*store.User)) {
			t.Helper()
			u, err := e.svc.Store.GetUser(ctx, op.ID)
			if err != nil {
				t.Fatal(err)
			}
			change(u)
			if err := e.svc.Store.UpdateUser(ctx, u); err != nil {
				t.Fatal(err)
			}
		}
		set(func(u *store.User) { u.Disabled = true })
		works(http.StatusNotFound, "disabled")
		kp, _ := wg.GenerateKeyPair()
		b := e.anon()
		b.get("/login")
		for _, p := range []string{"/setup", "/download", "/qr"} {
			if r := b.post(path+p, url.Values{"public_key": {kp.Public}}); r.StatusCode != http.StatusNotFound {
				t.Errorf("%s: %d", p, r.StatusCode)
			}
		}
		set(func(u *store.User) { u.Disabled = false })
		works(http.StatusOK, "enabled again")
		set(func(u *store.User) { u.Role = "viewer" })
		works(http.StatusNotFound, "may only look")
		set(func(u *store.User) { u.Role = "operator" })
		if err := e.svc.Store.SetUserGroups(ctx, op.ID, nil); err != nil {
			t.Fatal(err)
		}
		works(http.StatusNotFound, "not in the group any more")
		if _, err := e.svc.Store.DeleteUser(ctx, op.ID); err != nil {
			t.Fatal(err)
		}
		works(http.StatusNotFound, "deleted")
		if got := e.reload(c); got.PublicKey != c.PublicKey {
			t.Error("the key changed")
		}

		// Nor does it follow the client to its next owner.
		path = admin.newLink(c, maps.Clone(kind))
		works(http.StatusOK, "made by the administrator")
		carol := e.user("carol", "user")
		if r := admin.saveClient(c.ID, url.Values{"name": {"laptop"}, "enabled": {"on"}, "group_id": {g.ID}, "owner_id": {carol.ID}}); r.StatusCode != http.StatusSeeOther {
			t.Fatalf("move: %d", r.StatusCode)
		}
		works(http.StatusNotFound, "another owner")
	}
}

// Everything that a save of the settings changed is in the audit log,
// without the credentials of the mail server.
func TestSettingsAudit(t *testing.T) {
	e := newEnv(t)
	s, err := e.svc.Settings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	after := s
	after.DeviceKeysOnly, after.HistoryDays, after.DNS = true, 0, []string{"9.9.9.9"}
	after.SMTP.Host, after.SMTP.Username, after.SMTP.Password = "mail.example.com", "t0ken", "sealed"
	after.Amnezia.Jc = 4
	diff := func(after core.Settings) string {
		d := &auditDetails{}
		d.fields(s, after)
		return strings.Join(d.entries(), "\n")
	}
	got := diff(after)
	want := `dns: [1.1.1.1, 2606:4700:4700::1111] -> [9.9.9.9]; amnezia.Jc: 0 -> 4; device_keys_only: false -> true; history_days: 90 -> 0; ` +
		`smtp.host: "" -> mail.example.com; smtp.username changed; smtp.password changed`
	if got != want {
		t.Errorf("%s", got)
	}
	if got := diff(s); got != "" {
		t.Error(got)
	}
	// A list that is long is not written twice, and never cut.
	for i := range 300 {
		s.DNS = append(s.DNS, fmt.Sprintf("2001:db8:1111:2222:3333:4444:5555:%x", i))
	}
	after = s
	after.DNS = append(slices.Clone(s.DNS[1:]), "192.0.2.53")
	if got := diff(after); got != "dns added=[192.0.2.53]; dns removed=[1.1.1.1]" {
		t.Error(got)
	}
	after.DNS = slices.Clone(s.DNS)
	slices.Reverse(after.DNS)
	if got := diff(after); got != "dns: in another order" {
		t.Error(got)
	}
	after.DNS = append([]string{"192.0.2.53"}, after.DNS...)
	if got := diff(after); got != "dns added=[192.0.2.53]; dns: in another order" {
		t.Error(got)
	}
	after.DNS = append(slices.Clone(s.DNS), s.DNS[7])
	if got := diff(after); got != "dns added=["+s.DNS[7]+"]" {
		t.Error(got)
	}
	after.DNS = nil
	if got := diff(after); strings.Count(got, "2001:db8") != 300 || strings.Contains(got, "[cut]") {
		t.Error(got)
	}

	admin := e.login("admin")
	if r := admin.saveSettings("/settings", url.Values{"endpoint": {"vpn.example.com"}, "listen_port": {"51820"}, "addresses": {"10.8.0.1/24"}, "mtu": {"1420"},
		"one_time_link_hours": {"24"}, "audit_retention_days": {"365"}, "firewall_backend": {"none"}, "device_keys_only": {"on"}, "history_days": {"30"}, "default_user_quota": {"5"},
		"invite_link_hours": {"72"}, "worker_offline_hours": {"24"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("%d", r.StatusCode)
	}
	if d := lastAudit(t, e, "settings.updated").Details; !strings.Contains(d, "device_keys_only: false -> true") || !strings.Contains(d, "history_days: 90 -> 30") {
		t.Error(d)
	}

	// Also of the mail server's, which have a form of their own.
	form := url.Values{"smtp_host": {"mail.example.com"}, "smtp_port": {"587"}, "smtp_security": {"starttls"}, "smtp_from": {"vpn@example.com"},
		"smtp_username": {"t0ken"}, "smtp_password": {"Secret-9"}, "invite_link_hours": {"48"}, "expiry_warning_days": {"7"}, "self_service_reset": {"on"},
		"password": {testPassword}}
	if r := admin.saveSettings("/settings/mail", form); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("%d %s", r.StatusCode, r.Body)
	}
	d := lastAudit(t, e, "settings.smtp_updated").Details
	for _, want := range []string{"invite_link_hours: 72 -> 48", "smtp.username changed", "smtp.password changed", "security_notifications: true -> false"} {
		if !strings.Contains(d, want) {
			t.Errorf("%q is not in %q", want, d)
		}
	}
	if strings.Contains(d, "t0ken") || strings.Contains(d, "Secret-9") {
		t.Errorf("a credential is in %q", d)
	}
	// The form is saved as a whole or not at all.
	form.Set("smtp_host", "other.example.com")
	form.Set("invite_link_hours", "-1")
	if r := admin.saveSettings("/settings/mail", form); r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("%d", r.StatusCode)
	}
	if st, err := e.svc.Settings(context.Background()); err != nil || st.SMTP.Host != "mail.example.com" || st.InviteLinkHours != 48 {
		t.Errorf("%+v %v", st, err)
	}
}

// failingDevice cannot be configured.
type failingDevice struct{ wg.Device }

func (failingDevice) Sync(context.Context, wg.DeviceConfig) error { return errors.New("no device") }

// What is stored is recorded, also when it could not be applied: it will be.
func TestAuditNotApplied(t *testing.T) {
	e := mainEnv(t)
	admin := e.login("admin")
	c := e.client("laptop", "", "")
	e.svc.Device = failingDevice{e.svc.Device}
	if r := admin.saveSettings("/settings", url.Values{"endpoint": {"vpn.example.com"}, "listen_port": {"51820"}, "addresses": {"10.8.0.1/24, fd42:42:42::1/64"}, "mtu": {"1420"},
		"one_time_link_hours": {"24"}, "audit_retention_days": {"365"}, "firewall_backend": {"none"}, "history_days": {"30"}, "default_user_quota": {"5"}}); r.StatusCode != http.StatusUnprocessableEntity ||
		!regexp.MustCompile(`(?s)class="alert[^"]*error.*The settings are saved, but could not be applied.*no device`).MatchString(r.Body) {
		t.Fatalf("%d %s", r.StatusCode, regexp.MustCompile(`(?s)class="alert.*?</div>`).FindString(r.Body))
	}
	if a := lastAudit(t, e, "settings.updated"); a == nil || !strings.Contains(a.Details, "history_days: 90 -> 30") {
		t.Errorf("%+v", a)
	}
	for path, form := range map[string]url.Values{
		"/clients/" + c.ID + "/keys": {"action": {"generate"}},
		"/clients/" + c.ID + "/psk":  {"action": {"set"}},
		"/locations":                 {"name": {"Paris"}, "enabled": {"on"}, "endpoint": {"paris.example.com"}, "listen_port": {"51820"}, "firewall_backend": {"nftables"}, "mtu": {"1420"}},
	} {
		if r := admin.post(path, form); r.StatusCode != http.StatusInternalServerError {
			t.Errorf("%s: %d", path, r.StatusCode)
		}
	}
	for _, action := range []string{"client.keys_rotated", "client.psk_added", "location.created"} {
		if lastAudit(t, e, action) == nil {
			t.Errorf("no entry of %s", action)
		}
	}
	if got := e.reload(c); got.PublicKey == c.PublicKey || !got.HasPSK() {
		t.Errorf("%+v", got)
	}
}

// A link is not said to be used up or ended when that could not be checked.
func TestLinkNotChecked(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin")
	c := e.client("laptop", "", "")
	path := admin.newLink(c, url.Values{"setup": {"on"}})
	kp, _ := wg.GenerateKeyPair()
	a := e.anon()
	a.get(path)
	for _, table := range []string{"one_time_links", "group_members"} {
		storetest.Exec(t, e.svc.Store, "ALTER TABLE "+table+" RENAME TO moved_away")
		if r := a.post(path+"/setup", url.Values{"public_key": {kp.Public}}); r.StatusCode != http.StatusInternalServerError {
			t.Errorf("%s: %d", table, r.StatusCode)
		}
		storetest.Exec(t, e.svc.Store, "ALTER TABLE moved_away RENAME TO "+table)
	}
	if r := a.post(path+"/setup", url.Values{"public_key": {kp.Public}}); r.StatusCode != http.StatusOK {
		t.Errorf("%d", r.StatusCode)
	}
}

// The token of a link is not in the log, however the path is written.
func TestLogPath(t *testing.T) {
	token := strings.Repeat("t", 43)
	for p, want := range map[string]string{
		"/l/" + token:             "/l/[token]",
		"/l/" + token + "/setup":  "/l/[token]/setup",
		"//l/" + token + "/setup": "/l/[token]/setup",
		"/./l/" + token:           "/l/[token]",
		"/x/../l//" + token + "/": "/l/[token]",
		"//account/" + token:      "/account/[token]",
		"/clients/abc":            "/clients/abc",
	} {
		if got := logPath(&http.Request{URL: &url.URL{Path: p}}); got != want {
			t.Errorf("%q: %q", p, got)
		}
	}
}

// A link to a configuration does not register a key, and a client with a
// stored key loses it to the device only through a setup link.
func TestSetupLinkKinds(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin")
	c := e.client("laptop", "", "")
	kp, _ := wg.GenerateKeyPair()
	a := e.anon()
	config := admin.newLink(c, nil)
	if r := a.get(config); strings.Contains(r.Body, "data-setup") {
		t.Error("the wrong page")
	}
	if r := a.post(config+"/setup", url.Values{"public_key": {kp.Public}}); r.StatusCode != http.StatusNotFound {
		t.Errorf("a key through a link to the configuration: %d", r.StatusCode)
	}
	if got := e.reload(c); got.PublicKey != c.PublicKey || !got.Managed() {
		t.Errorf("%+v", got)
	}
	setup := admin.newLink(c, url.Values{"setup": {"on"}})
	if r := a.get(setup); !strings.Contains(r.Body, "already uses this configuration") {
		t.Error("does not warn that the old key stops working")
	}
	for _, p := range []string{"/download", "/qr"} {
		if r := a.post(setup+p, nil); r.StatusCode != http.StatusNotFound || strings.Contains(r.Body, "data:image") {
			t.Errorf("%s: %d", p, r.StatusCode)
		}
	}
	if r := a.post(setup+"/setup", url.Values{"public_key": {kp.Public}}); r.StatusCode != http.StatusOK || strings.Contains(r.Body, "PrivateKey = "+kp.Private) {
		t.Fatalf("%d %s", r.StatusCode, r.Body)
	}
	if got := e.reload(c); got.PublicKey != kp.Public || got.Managed() {
		t.Errorf("%+v", got)
	}
	if r := a.get(config); r.StatusCode != http.StatusNotFound {
		t.Errorf("the link to the old configuration: %d", r.StatusCode)
	}
}

// The setting is offered to administrators and applies to every way of
// making a client or a key.
func TestDeviceKeysOnlySetting(t *testing.T) {
	e := newEnv(t)
	old := e.client("old", "", "")
	e.deviceKeysOnly()
	admin, dave := e.login("admin"), e.login(e.user("dave", "user").Username)
	if !regexp.MustCompile(`name="device_keys_only" checked`).MatchString(admin.get("/settings").Body) {
		t.Error("the settings do not show it")
	}
	if form := dave.get("/clients/new").Body; strings.Contains(form, `value="generate"`) || !strings.Contains(form, `value="setup" checked`) {
		t.Error("the form offers a key made here")
	}
	if r := dave.post("/clients", url.Values{"name": {"mine"}, "key_mode": {"generate"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("create: %d", r.StatusCode)
	}
	if c := e.clientsByName(t)["mine"]; c == nil || !c.KeyPending || c.Managed() {
		t.Fatalf("%+v", c)
	}
	if page := admin.get("/clients/" + old.ID).Body; strings.Contains(page, `value="generate"`) {
		t.Error("the page offers a key made here")
	}
	if r := admin.post("/clients/"+old.ID+"/keys", url.Values{"action": {"generate"}}); !strings.Contains(r.Header.Get("Location"), "err_device_keys_only") {
		t.Errorf("%d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if got := e.reload(old); got.PublicKey != old.PublicKey {
		t.Error("the key was changed")
	}
	if r := e.anon().get(admin.newLink(old, nil)); !strings.Contains(r.Body, "data-setup") {
		t.Error("a link to a stored key")
	}
}

// The email with a setup link says to open it on the device.
func TestSetupLinkEmail(t *testing.T) {
	e := newEnv(t)
	rec := e.enableMail()
	c := e.client("laptop", "", "")
	c.Email = "laptop@example.test"
	if err := e.save(c); err != nil {
		t.Fatal(err)
	}
	admin := e.login("admin")
	if r := admin.post("/clients/"+c.ID+"/otl", url.Values{"action": {"email"}, "setup": {"on"}}); !strings.Contains(r.Header.Get("Location"), "link_emailed") {
		t.Fatalf("%d %s", r.StatusCode, r.Header.Get("Location"))
	}
	m := waitMail(t, rec, 1)[0]
	path := linkRe.FindString(m.Body)
	if path == "" || !strings.Contains(m.Body, "on the device you want to connect") {
		t.Errorf("%s", m.Body)
	}
	if r := e.anon().get(path); !strings.Contains(r.Body, "data-setup") {
		t.Error("not a setup link")
	}
}

// A link that was not used up still works, so its token is not logged.
func TestLinkTokensAreNotLogged(t *testing.T) {
	e := newEnv(t)
	var buf bytes.Buffer
	e.srv.log = slog.New(slog.NewTextHandler(&buf, nil))
	token := strings.Repeat("t", 43)
	for _, p := range []string{"/l/" + token + "/setup", "/l/" + token, "/account/" + token} {
		if r := e.anon().post(p, url.Values{"csrf_token": {"x"}}); r.StatusCode != http.StatusForbidden && r.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s: %d", p, r.StatusCode)
		}
	}
	if s := buf.String(); strings.Contains(s, token) || !strings.Contains(s, "/l/[token]/setup") || !strings.Contains(s, "/account/[token]") {
		t.Error(s)
	}
}

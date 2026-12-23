package web

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

var linkRe = regexp.MustCompile(`/l/[A-Za-z0-9_-]{43}`)

// newLink creates a one-time link on the page of c and returns its path.
func (b *browser) newLink(c *store.Client, form url.Values) string {
	b.e.t.Helper()
	r := b.post("/clients/"+c.ID+"/otl", form)
	path := linkRe.FindString(r.Body)
	if r.StatusCode != http.StatusOK || path == "" {
		b.e.t.Fatalf("no link: %d", r.StatusCode)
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
	if r := a.post(path+"/setup", url.Values{"public_key": {kp.Public}}); r.StatusCode != http.StatusNotFound || strings.Contains(r.Body, "[Interface]") {
		t.Errorf("used twice: %d", r.StatusCode)
	}
	if n := e.auditCount("otl.setup", "phone"); n != 1 {
		t.Errorf("%d entries", n)
	}
	if page := admin.get("/clients/" + c.ID).Body; strings.Contains(page, "Key pending") || !strings.Contains(page, "/config") {
		t.Error("the page still waits for a key")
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

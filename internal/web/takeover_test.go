package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

func hidden(t *testing.T, body, name string) string {
	t.Helper()
	m := regexp.MustCompile(`name="` + name + `" value="([^"]*)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no field %s", name)
	}
	return m[1]
}

func testKeys(t *testing.T) wg.KeyPair {
	t.Helper()
	k, err := wg.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestTakeOver(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	server, alice, bob := testKeys(t), testKeys(t), testKeys(t)
	psk := wg.GeneratePresharedKey()
	conf := fmt.Sprintf("[Interface]\nAddress = 10.7.0.1/24\nPrivateKey = %s\nListenPort = 51821\nPostUp = x\n\n### Client <b>alice</b>\n[Peer]\nPublicKey = %s\nPresharedKey = %s\nAllowedIPs = 10.7.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.7.0.3/32, 192.168.9.0/24, 64.0.0.0/2\n",
		server.Private, alice.Public, psk, bob.Public)

	// Only administrators, and only after a recent sign-in.
	e.user("olga", rbac.RoleOperator)
	op := e.login("olga")
	if r := op.get("/settings/takeover"); r.StatusCode != http.StatusForbidden {
		t.Errorf("operator GET: %d", r.StatusCode)
	}
	for _, p := range []string{"/settings/takeover", "/settings/takeover/confirm"} {
		if r := op.post(p, url.Values{"config": {conf}}); r.StatusCode != http.StatusForbidden {
			t.Errorf("operator POST %s: %d", p, r.StatusCode)
		}
	}
	stale := e.sessionWithoutProof("admin")
	if r := stale.post("/settings/takeover", url.Values{"config": {conf}}); r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), "/reauth") {
		t.Errorf("POST without a recent sign-in: %d", r.StatusCode)
	}
	admin, sales, listed := e.login("admin"), e.group("Sales"), e.group("Listed")
	if _, _, err := e.svc.Store.UpdateGroupAccess(ctx, listed.ID, store.GroupAccess{}, store.GroupAccess{Restricted: true}); err != nil {
		t.Fatal(err)
	}
	if r := admin.get("/settings/takeover"); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "/etc/wireguard/wg0.conf") {
		t.Fatalf("GET: %d", r.StatusCode)
	}

	// Mistakes are named without what is in the file.
	bad := strings.Replace(conf, "PrivateKey = ", "PrivateKey = x", 1)
	if r := admin.postMultipart("/settings/takeover", nil, "wg0.conf", []byte(bad)); r.StatusCode != http.StatusUnprocessableEntity ||
		!strings.Contains(r.Body, "Line 3: the value of PrivateKey is not valid.") || strings.Contains(r.Body, server.Private[:10]) {
		t.Errorf("a mistake: %d", r.StatusCode)
	}
	if r := admin.post("/settings/takeover", url.Values{"config": {" "}}); r.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("nothing: %d", r.StatusCode)
	}

	r := admin.postMultipart("/settings/takeover", nil, "wg0.conf", []byte(conf))
	if r.StatusCode != http.StatusOK {
		t.Fatalf("preview: %d %s", r.StatusCode, r.Body)
	}
	for _, want := range []string{"10.7.0.1/24", "51821", "10.7.0.2", "&lt;b&gt;alice&lt;/b&gt;", "PostUp", server.Public, "Networks behind clients", "this server needs it itself): 64.0.0.0/2"} {
		if !strings.Contains(r.Body, strings.ReplaceAll(want, "+", "&#43;")) {
			t.Errorf("the preview has no %q", want)
		}
	}
	for _, secret := range []string{server.Private, psk} {
		if strings.Contains(r.Body, strings.ReplaceAll(secret, "+", "&#43;")) || strings.Contains(r.Body, secret) {
			t.Error("a key is in the preview")
		}
	}
	if cs, _ := e.svc.Store.ListClients(ctx, store.ClientScope{All: true}); len(cs) != 0 {
		t.Fatal("the preview made clients")
	}
	form := func() url.Values {
		return url.Values{"config": {strings.ReplaceAll(hidden(t, r.Body, "config"), "&#43;", "+")}, "at": {hidden(t, r.Body, "at")}, "peers": {"2"},
			"take_0": {"on"}, "name_0": {"alice"}, "name_1": {"bob"}}
	}
	// The file is bound to the session and time it was uploaded in and at.
	for name, f := range map[string]func(url.Values){
		"other time": func(v url.Values) { v.Set("at", "1") },
		"changed":    func(v url.Values) { v.Set("config", v.Get("config")[1:]) },
		"plain":      func(v url.Values) { v.Set("config", conf) },
	} {
		v := form()
		f(v)
		if r := admin.post("/settings/takeover/confirm", v); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "no longer valid") {
			t.Errorf("%s: %d", name, r.StatusCode)
		}
	}
	e.user("anna", rbac.RoleAdmin)
	if r := e.login("anna").post("/settings/takeover/confirm", form()); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "no longer valid") {
		t.Errorf("another administrator: %d", r.StatusCode)
	}
	if r := stale.post("/settings/takeover/confirm", form()); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "no longer valid") {
		t.Errorf("another session of the same account: %d", r.StatusCode)
	}
	if !strings.Contains(r.Body, "Sales</option>") || strings.Contains(r.Body, "Listed</option>") || !strings.Contains(r.Body, "Listed (") {
		t.Error("the groups are not as they should be")
	}
	// In a container, the server's own port can stay.
	if !strings.Contains(r.Body, `name="keep_port"`) || !strings.Contains(r.Body, "WGSUI_WG_PORT=51821") {
		t.Error("the preview does not offer to keep the port")
	}
	// What is wrong with the choice is shown with the choice kept.
	v := form()
	v.Set("name_0", strings.Repeat("x", 65))
	v.Set("keep_port", "on")
	if r := admin.post("/settings/takeover/confirm", v); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, `name="keep_port" checked`) || !strings.Contains(r.Body, strings.Repeat("x", 65)) || !strings.Contains(r.Body, "Line 8:") {
		t.Errorf("a long name: %d", r.StatusCode)
	}

	// Looking at the preview takes longer than a sign-in is recent.
	e.later()
	if r := admin.get("/settings/takeover"); r.StatusCode != http.StatusSeeOther {
		t.Errorf("the sign-in is still recent: %d", r.StatusCode)
	}
	v = form()
	v.Set("group_id", sales.ID)
	if r := admin.post("/settings/takeover/confirm", v); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "Clients taken over: 1") || !strings.Contains(r.Body, "wg-quick@wg0") {
		t.Fatalf("take over: %d %s", r.StatusCode, r.Body)
	}
	// A double click.
	if r := admin.post("/settings/takeover/confirm", v); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "already been taken over") || !strings.Contains(r.Body, "wg-quick@wg0") {
		t.Errorf("again: %d %s", r.StatusCode, r.Body)
	}
	e.srv.now = time.Now
	cs, err := e.svc.Store.ListClients(ctx, store.ClientScope{All: true})
	if err != nil || len(cs) != 1 || cs[0].Name != "alice" || cs[0].PublicKey != alice.Public || cs[0].GroupID != sales.ID || !cs[0].HasPSK() {
		t.Fatalf("clients: %v %+v", err, cs)
	}
	if k, _ := e.svc.ServerPublicKey(ctx); k != server.Public {
		t.Errorf("server key %s", k)
	}
	log, _, err := e.svc.Store.ListAudit(ctx, store.AuditFilter{}, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	var text strings.Builder
	for _, a := range log {
		fmt.Fprintf(&text, "%s %s %s\n", a.Action, a.Target, a.Details)
	}
	for _, want := range []string{"settings.server_taken_over server public_key=" + server.Public + " clients=1", "client.created alice id=" + cs[0].ID, "10.7.0.1/24"} {
		if !strings.Contains(text.String(), want) {
			t.Errorf("the audit log has no %q:\n%s", want, text.String())
		}
	}
	if strings.Contains(text.String(), server.Private) || strings.Contains(text.String(), psk) {
		t.Error("a key is in the audit log")
	}
	// The device has its key: there is no configuration to hand out again.
	if r := admin.get("/clients/" + cs[0].ID); r.StatusCode != http.StatusOK {
		t.Errorf("the client's page: %d", r.StatusCode)
	}
	// Again adds the one that was left out.
	r = admin.post("/settings/takeover", url.Values{"config": {conf}})
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "Already a client here") || strings.Contains(r.Body, `name="take_0"`) {
		t.Fatalf("again: %d", r.StatusCode)
	}
	v = form()
	v.Set("take_1", "on")
	if r := admin.post("/settings/takeover/confirm", v); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "Clients taken over: 1") {
		t.Errorf("the other one: %d", r.StatusCode)
	}
	// The same again, once a client was deleted, does not bring it back.
	if cs, err = e.svc.Store.ListClients(ctx, store.ClientScope{All: true}); err != nil || len(cs) != 2 {
		t.Fatalf("%v, %d clients", err, len(cs))
	}
	if _, err := e.svc.DeleteClients(ctx, cs[1:], nil); err != nil {
		t.Fatal(err)
	}
	if r := admin.post("/settings/takeover/confirm", v); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "was confirmed before") || !strings.Contains(r.Body, "Configuration file") {
		t.Errorf("sent again: %d", r.StatusCode)
	}
	if n, _ := e.svc.Store.ListClients(ctx, store.ClientScope{All: true}); len(n) != 1 {
		t.Fatalf("the deleted client is back: %d clients", len(n))
	}
	r = admin.post("/settings/takeover", url.Values{"config": {conf}})
	if !strings.Contains(r.Body, `name="take_1" data-check  aria`) || !strings.Contains(r.Body, "None is chosen yet") {
		t.Error("a deleted client is chosen")
	}
	v = form()
	v.Set("take_1", "on")
	if r := admin.post("/settings/takeover/confirm", v); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "Clients taken over: 1") {
		t.Errorf("a new preview: %d", r.StatusCode)
	}
	// The network behind it has a route, and an administrator can take it
	// back.
	st, err := e.svc.Settings(ctx)
	if err != nil || !slices.Equal(st.RoutedNetworks, []string{"192.168.9.0/24"}) {
		t.Fatalf("%v, routes %v", err, st.RoutedNetworks)
	}
	if d := lastAudit(t, e, "settings.updated").Details; !strings.Contains(d, "routed_networks: [] -> [192.168.9.0/24]") {
		t.Errorf("not in the audit log: %q", d)
	}
	if r := admin.get("/settings"); !strings.Contains(r.Body, `name="routed_networks" value="192.168.9.0/24"`) {
		t.Error("the settings do not show the network")
	}
	cs, err = e.svc.Store.ListClients(ctx, store.ClientScope{All: true})
	if err != nil || len(cs) != 2 || cs[1].PublicKey != bob.Public {
		t.Fatalf("%v, %d clients", err, len(cs))
	}
	c := cs[1]
	if r := admin.get("/clients/" + c.ID); strings.Contains(r.Body, "makes no route to") || !strings.Contains(r.Body, "64.0.0.0/2") {
		t.Errorf("the client's page: %d", r.StatusCode)
	}
	if _, _, err := e.svc.UpdateSettings(ctx, func(s *core.Settings) error { s.RoutedNetworks = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	if r := admin.get("/clients/" + c.ID); !strings.Contains(r.Body, "makes no route to 192.168.9.0/24.") {
		t.Errorf("the client's page without the setting: %d", r.StatusCode)
	}
	// One that the database is in would cut this server off from it.
	v = settingsForm(t, admin)
	v.Set("routed_networks", "192.168.9.0/24, 198.51.100.0/24")
	e.svc.Cfg.WireGuard.Implementation = "wireguard"
	e.svc.Cfg.Database.Driver, e.svc.Cfg.Database.DSN = "postgres", "postgres://u:p@198.51.100.7/db"
	if r := admin.saveSettings("/settings", v); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "The network 198.51.100.0/24 contains 198.51.100.7") {
		t.Errorf("a network with the database: %d", r.StatusCode)
	}
	v.Set("routed_networks", "192.168.9.0/24")
	was := v.Get("addresses")
	v.Set("addresses", was+", 198.51.100.1/24")
	if r := admin.saveSettings("/settings", v); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "The network 198.51.100.0/24 contains 198.51.100.7") {
		t.Errorf("a VPN with the database: %d", r.StatusCode)
	}
	v.Set("addresses", was)
	e.svc.Cfg.Database.DSN = "postgres://u:p@db.example.invalid/db"
	if r := admin.saveSettings("/settings", v); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "The address of the database could not be looked up") {
		t.Errorf("a database that is not known: %d", r.StatusCode)
	}
	e.svc.Cfg.Database.DSN = "postgres://u:p@198.51.100.7/db"
	if r := admin.saveSettings("/settings", v); r.StatusCode != http.StatusSeeOther {
		t.Errorf("another network: %d", r.StatusCode)
	}
	// Nor from the administrator, who comes through a proxy on this host.
	e.trustProxy()
	admin.c.Transport = forwarded("203.0.113.50")
	v = settingsForm(t, admin)
	v.Set("routed_networks", "192.168.9.0/24, 203.0.113.0/24")
	if r := admin.saveSettings("/settings", v); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "The network 203.0.113.0/24 contains 203.0.113.50") {
		t.Errorf("a network with the administrator: %d", r.StatusCode)
	}
}

// What a proxy elsewhere says is not an address that this host reaches.
func TestAdminAddrs(t *testing.T) {
	for _, tc := range []struct {
		from, ip string
		unsure   bool
		want     string
	}{
		{"127.0.0.1:5", "203.0.113.50", false, "[127.0.0.1 203.0.113.50]"},
		{"[::1]:5", "2001:db8::5", false, "[::1 2001:db8::5]"},
		{"127.0.0.1:5", "127.0.0.1", true, "[127.0.0.1]"},
		{"127.0.0.1:5", "127.0.0.1", false, "[127.0.0.1]"},
		{"198.51.100.4:5", "203.0.113.50", false, "[198.51.100.4]"},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = tc.from
		r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, &reqCtx{ip: tc.ip, unsure: tc.unsure}))
		if got := fmt.Sprint(adminAddrs(r)); got != tc.want {
			t.Errorf("from %s, %s: %s, want %s", tc.from, tc.ip, got, tc.want)
		}
	}
}

// The preview shows what else changes, and what this server cannot do.
func TestTakeOverPreview(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	admin := e.login("admin")
	e.svc.Cfg.WireGuard.Implementation = "amneziawg"
	if _, _, err := e.svc.UpdateSettings(ctx, func(s *core.Settings) error {
		s.Endpoint = "vpn.example.com:443"
		s.Amnezia = wg.Amnezia{Jc: 4, Jmin: 8, Jmax: 80}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	alice := testKeys(t)
	conf := fmt.Sprintf("[Interface]\nAddress = 10.7.0.1/24\nPrivateKey = %s\nListenPort = 51821\nTable = off\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.7.0.2/32, 192.168.9.0/24\n",
		testKeys(t).Private, alice.Public)
	r := admin.post("/settings/takeover", url.Values{"config": {conf}})
	for want, there := range map[string]bool{
		"<code>vpn.example.com:51821</code>":    true,
		"before: vpn.example.com:443":           true,
		"turned off, as the configuration has":  true,
		"The file has Table = off":              true,
		"as the old one did":                    false,
		"Gets no route from this server":        false,
		`data-check-all checked aria`:           true,
		`name="take_0" data-check checked aria`: true,
	} {
		if strings.Contains(r.Body, want) != there {
			t.Errorf("%q in the preview: %t", want, !there)
		}
	}
	v := url.Values{"config": {strings.ReplaceAll(hidden(t, r.Body, "config"), "&#43;", "+")}, "at": {hidden(t, r.Body, "at")}, "peers": {"1"}, "take_0": {"on"}, "name_0": {"alice"}}
	if r := admin.post("/settings/takeover/confirm", v); r.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", r.StatusCode, r.Body)
	}
	cs, err := e.svc.Store.ListClients(ctx, store.ClientScope{All: true})
	st, _ := e.svc.Settings(ctx)
	if err != nil || len(cs) != 1 || len(st.RoutedNetworks) != 0 || !slices.Equal(cs[0].RoutedIPs, []string{"192.168.9.0/24"}) {
		t.Fatalf("%v %+v, routes %v", err, cs, st.RoutedNetworks)
	}
	// It got another key: its old peer in the file cannot be taken, and
	// the others can.
	if err := e.svc.RotateKeys(ctx, cs[0], ""); err != nil {
		t.Fatal(err)
	}
	conf += fmt.Sprintf("[Peer]\nPublicKey = %s\nAllowedIPs = 10.7.0.3/32\n", testKeys(t).Public)
	r = admin.post("/settings/takeover", url.Values{"config": {conf}})
	if r.StatusCode != http.StatusOK || strings.Contains(r.Body, `name="take_0"`) || !strings.Contains(r.Body, "Cannot be taken over. Line 6: the address 10.7.0.2 is already used") || !strings.Contains(r.Body, `name="take_1"`) {
		t.Errorf("after new keys: %d %s", r.StatusCode, r.Body)
	}
}

// A network that contains the administrator gets no route, from wherever the
// file was uploaded or confirmed.
func TestTakeOverKeepsAdministrator(t *testing.T) {
	const near, far = "203.0.113.50", "198.51.100.9"
	for _, tt := range []struct{ upload, confirm string }{{near, far}, {far, near}, {far, far}} {
		e := newEnv(t)
		e.trustProxy()
		e.svc.Cfg.WireGuard.Implementation = "wireguard"
		admin := e.login("admin")
		conf := fmt.Sprintf("[Interface]\nAddress = 10.7.0.1/24\nPrivateKey = %s\nListenPort = 51821\n[Peer]\nPublicKey = %s\nAllowedIPs = 10.7.0.2/32, 203.0.113.0/24, 192.168.9.0/24\n",
			testKeys(t).Private, testKeys(t).Public)
		r := admin.from(tt.upload).post("/settings/takeover", url.Values{"config": {conf}})
		if shown := strings.Contains(r.Body, "this server needs it itself): 203.0.113.0/24"); r.StatusCode != http.StatusOK || shown != (tt.upload == near) {
			t.Errorf("uploaded from %s: %d, shown %t", tt.upload, r.StatusCode, shown)
		}
		v := url.Values{"config": {strings.ReplaceAll(hidden(t, r.Body, "config"), "&#43;", "+")}, "at": {hidden(t, r.Body, "at")}, "peers": {"1"}, "take_0": {"on"}, "name_0": {"alice"}}
		if r := admin.from(tt.confirm).post("/settings/takeover/confirm", v); r.StatusCode != http.StatusOK {
			t.Fatalf("%d %s", r.StatusCode, r.Body)
		}
		st, err := e.svc.Settings(context.Background())
		want := []string{"192.168.9.0/24"}
		if tt.upload == far && tt.confirm == far {
			want = []string{"192.168.9.0/24", "203.0.113.0/24"}
		}
		slices.Sort(st.RoutedNetworks)
		if err != nil || !slices.Equal(st.RoutedNetworks, want) {
			t.Errorf("uploaded from %s, confirmed from %s: routes %v, want %v (%v)", tt.upload, tt.confirm, st.RoutedNetworks, want, err)
		}
	}
}

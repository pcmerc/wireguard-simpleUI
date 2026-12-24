package web

import (
	"context"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// Who is given a client sees nothing of what its device did before, but
// those who may see all clients of its group do.
func TestNewOwnerSeesNothingOld(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.user("alice", "user"), e.user("bob", "user")
	c := e.client("laptop", "", alice.ID)
	ingest := func(at time.Time, endpoint string, handshake time.Time, rx int64) {
		e.svc.Collector.Ingest([]wg.PeerStat{{PublicKey: c.PublicKey, Endpoint: endpoint, LatestHandshake: handshake, RxBytes: rx, TxBytes: 7 << 30}}, at)
	}
	start := time.Now().Add(-time.Minute)
	ingest(start, "192.0.2.77:4500", start, 5<<30)
	ingest(start.Add(10*time.Second), "192.0.2.77:4500", start, 6<<30)
	admin := e.login("admin")
	if r := admin.saveClient(c.ID, url.Values{"name": {"laptop"}, "enabled": {"on"}, "owner_id": {bob.ID}}); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	at := e.reload(c).HandedAt
	if at < start.Unix() {
		t.Fatal(at)
	}
	b := e.login("bob")
	stats := func(b *browser) map[string]any {
		t.Helper()
		var v map[string]any
		if err := json.Unmarshal([]byte(b.get("/clients/"+c.ID+"/stats.json").Body), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	check := func(b *browser, old bool) {
		t.Helper()
		for _, path := range []string{"/", "/clients", "/clients/" + c.ID} {
			body := b.get(path).Body
			for _, s := range []string{"192.0.2.77", "6.0 GiB", "7.0 GiB"} {
				if strings.Contains(body, s) && !old {
					t.Errorf("%s shows %s", path, s)
				}
			}
		}
		if r := b.get("/clients?q=192.0.2.77"); strings.Contains(r.Body, "laptop") != old {
			t.Errorf("found by its address: %t", !old)
		}
		if r := b.get("/clients?status=connected"); strings.Contains(r.Body, "laptop") != old {
			t.Errorf("connected: %t", !old)
		}
		v := stats(b)
		if _, ok := v["rx"]; ok != old || v["connected"] != old || (v["handshake"] != nil) != old || (len(v["samples"].([]any)) > 0) != old {
			t.Errorf("statistics: %v", v)
		}
	}
	check(b, false)
	check(admin, true)

	// What it does from then on is the new owner's to see, but not the
	// counters, which run on.
	later := time.Unix(at, 0).Add(time.Minute)
	ingest(later, "198.51.100.7:4500", later, 6<<30+1000)
	page := b.get("/clients/" + c.ID).Body
	if !strings.Contains(page, "198.51.100.7:4500") || strings.Contains(page, "6.0 GiB") {
		t.Error("the new address is not shown, or the old traffic is")
	}
	if v := stats(b); v["rx"] != nil || v["connected"] != true || len(v["samples"].([]any)) != 1 {
		t.Errorf("statistics: %v", v)
	}

	// Of a new key everything is.
	if r := admin.post("/clients/"+c.ID+"/keys", url.Values{"action": {"generate"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if c = e.reload(c); c.HandedAt != 0 {
		t.Error("still counted from", c.HandedAt)
	}
}

// A new owner cannot make the client's key count as new: not by registering
// it again, or after another one, nor by making the client anew.
func TestNewOwnerKeepsKey(t *testing.T) {
	for name, act := range map[string]func(*env, *browser, *store.Client) string{
		"the same key": func(e *env, b *browser, c *store.Client) string {
			b.post("/clients/"+c.ID+"/keys", url.Values{"action": {"register"}, "public_key": {c.PublicKey}})
			return c.ID
		},
		"another key between": func(e *env, b *browser, c *store.Client) string {
			kp, _ := wg.GenerateKeyPair()
			b.post("/clients/"+c.ID+"/keys", url.Values{"action": {"register"}, "public_key": {kp.Public}})
			if n := e.reload(c); n.PublicKey != kp.Public || n.HandedAt != 0 {
				t.Errorf("a new key counts from %d", n.HandedAt)
			}
			b.post("/clients/"+c.ID+"/keys", url.Values{"action": {"register"}, "public_key": {c.PublicKey}})
			return c.ID
		},
		"made anew": func(e *env, b *browser, c *store.Client) string {
			b.post("/clients/"+c.ID+"/delete", nil)
			r := b.post("/clients", url.Values{"name": {"again"}, "key_mode": {"device"}, "public_key": {c.PublicKey}})
			id, _, _ := strings.Cut(strings.TrimPrefix(r.Header.Get("Location"), "/clients/"), "?")
			return id
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			alice, bob := e.user("alice", "user"), e.user("bob", "user")
			c := e.client("laptop", "", alice.ID)
			start := time.Now().Add(-time.Minute)
			e.svc.Collector.Ingest([]wg.PeerStat{{PublicKey: c.PublicKey, Endpoint: "192.0.2.77:4500", LatestHandshake: start, RxBytes: 5 << 30, TxBytes: 1}}, start)
			if r := e.login("admin").saveClient(c.ID, url.Values{"name": {"laptop"}, "enabled": {"on"}, "owner_id": {bob.ID}}); r.StatusCode != http.StatusSeeOther {
				t.Fatal(r.StatusCode)
			}
			b := e.login("bob")
			id := act(e, b, c)
			got, err := e.svc.Store.GetClient(context.Background(), id)
			if err != nil || got.PublicKey != c.PublicKey || got.HandedAt == 0 {
				t.Fatalf("%+v %v", got, err)
			}
			if page := b.get("/clients/" + id).Body; !strings.Contains(page, got.Name) || strings.Contains(page, "192.0.2.77") || strings.Contains(page, "5.0 GiB") {
				t.Error("the last owner's address or traffic is shown")
			}
		})
	}
}

// Whoever had a client between a backup and its restore stays apart from who
// has it then.
func TestRestoreIsHandover(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	alice, bob := e.user("alice", "user"), e.user("bob", "user")
	c, same := e.client("laptop", "", alice.ID), e.client("phone", "", alice.ID)
	d, err := e.svc.Store.Export(ctx, store.ExportLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if r := e.login("admin").saveClient(c.ID, url.Values{"name": {"laptop"}, "enabled": {"on"}, "owner_id": {bob.ID}}); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	now := time.Now()
	e.svc.Collector.Ingest([]wg.PeerStat{{PublicKey: c.PublicKey, Endpoint: "198.51.100.7:4500", LatestHandshake: now, RxBytes: 5 << 30}}, now)
	if err := e.svc.Store.Import(ctx, d, nil); err != nil {
		t.Fatal(err)
	}
	if e.reload(c).OwnerID != alice.ID || e.reload(same).HandedAt != 0 {
		t.Fatal("not restored")
	}
	if page := e.login("alice").get("/clients/" + c.ID).Body; !strings.Contains(page, "laptop") || strings.Contains(page, "198.51.100.7") {
		t.Error("alice sees where bob's device was")
	}
}

// Who was just given a client is not told that nobody used it for long.
func TestUnusedSinceHandover(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	bob := e.user("bob", "user")
	c := e.client("laptop", "", bob.ID)
	old := strconv.FormatInt(time.Now().AddDate(0, 0, -80).Unix(), 10)
	if err := e.svc.Store.BeginHistory(ctx, 1); err != nil {
		t.Fatal(err)
	}
	storetest.Exec(t, e.svc.Store, "UPDATE client_activity SET last_seen = "+old+" WHERE client_id = ''")
	storetest.Exec(t, e.svc.Store, "UPDATE clients SET created_at = "+old)
	for handed, want := range map[int64]bool{0: true, time.Now().Unix(): false} {
		storetest.Exec(t, e.svc.Store, "UPDATE clients SET handed_at = "+strconv.FormatInt(handed, 10))
		if got := strings.Contains(e.login("bob").get("/activity?tab=unused").Body, c.Name); got != want {
			t.Errorf("handed over at %d: listed %t", handed, got)
		}
		if !strings.Contains(e.login("admin").get("/activity?tab=unused").Body, c.Name) {
			t.Error("not listed for the administrator")
		}
	}
}

// Saving the settings from a page that is not up to date would undo what
// someone else changed: it is refused, and the page shows the current ones.
func TestStaleSettings(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin")
	e.user("root2", "admin")
	other := e.login("root2")
	stored := func() (days int, keys, notify bool) {
		t.Helper()
		s, err := e.svc.Settings(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return s.HistoryDays, s.DeviceKeysOnly, s.SecurityNotifications
	}
	version := func(b *browser) string { return formField(t, b.get("/settings").Body, "version") }
	st, err := e.svc.Settings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	stale := settingsForm(t, other)
	stale.Set("version", version(other))
	if stale.Get("version") != settingsVersion(st) {
		t.Fatal(stale.Get("version"))
	}

	now := settingsForm(t, admin)
	now.Set("version", version(admin))
	now.Set("device_keys_only", "on")
	now.Set("history_days", "0")
	if r := admin.post("/settings", now); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode, r.Body)
	}
	stale.Set("mtu", "1380")
	r := other.post("/settings", stale)
	if r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "were changed while you were editing them") || !strings.Contains(r.Body, `name="device_keys_only" checked`) {
		t.Fatal(r.StatusCode)
	}
	if days, keys, _ := stored(); days != 0 || !keys {
		t.Errorf("history %d days, device keys only %t", days, keys)
	}
	mailForm := url.Values{"smtp_host": {"mail.example.com"}, "smtp_port": {"587"}, "smtp_security": {"starttls"}, "smtp_from": {"vpn@example.com"},
		"invite_link_hours": {"48"}, "expiry_warning_days": {"7"}, "password": {testPassword}, "version": {mailVersion(st)}}
	if _, _, err := e.svc.UpdateSettings(context.Background(), func(s *core.Settings) error { s.InviteLinkHours = 24; return nil }); err != nil {
		t.Fatal(err)
	}
	m := other.post("/settings/mail", mailForm)
	if m.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(m.Body, "were changed while you were editing them") {
		t.Fatal(m.StatusCode)
	}
	if _, _, notify := stored(); !notify {
		t.Error("a stale form was saved")
	}

	// Each form is up to date for itself.
	mailForm.Set("version", formField(t, m.Body[strings.Index(m.Body, `id="email"`):], "version"))
	if r := other.post("/settings/mail", mailForm); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}

	// The page that was shown then can be saved; so can one that had a
	// mistake, once it is put right.
	stale.Set("version", formField(t, r.Body, "version"))
	stale.Set("device_keys_only", "on")
	for _, days := range []string{"", " ", "x"} {
		stale.Set("history_days", days)
		if r = other.post("/settings", stale); r.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("history_days %q: %d", days, r.StatusCode)
		}
		stale.Set("version", formField(t, r.Body, "version"))
	}
	stale.Set("history_days", "30")
	if r = other.post("/settings", stale); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if days, keys, _ := stored(); days != 30 || !keys {
		t.Errorf("history %d days, device keys only %t", days, keys)
	}
}

// formField returns the value of a hidden field in a page.
func formField(t *testing.T, page, name string) string {
	t.Helper()
	m := regexp.MustCompile(`type="hidden" name="` + name + `" value="([^"]*)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no field %s", name)
	}
	return html.UnescapeString(m[1])
}

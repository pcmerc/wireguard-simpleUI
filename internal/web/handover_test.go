package web

import (
	"context"
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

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
		"invite_link_hours": {"48"}, "expiry_warning_days": {"7"}, "password": {testPassword}, "version": {stale.Get("version")}}
	if r := other.post("/settings/mail", mailForm); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "were changed while you were editing them") {
		t.Fatal(r.StatusCode)
	}
	if _, _, notify := stored(); !notify {
		t.Error("a stale form was saved")
	}

	// The page that was shown then can be saved; so can one that had a
	// mistake, once it is put right.
	stale.Set("version", formField(t, r.Body, "version"))
	stale.Set("device_keys_only", "on")
	for _, days := range []string{"", "x"} {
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

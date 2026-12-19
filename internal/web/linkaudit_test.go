package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// A one-time link is created, emailed and used up only with its audit
// entry: while entries cannot be written, it is neither created nor sent,
// and using it fails without using it up.
func TestOneTimeLinkNeedsItsAuditEntry(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	rec := e.enableMail()
	c := e.client("laptop", "", "")
	c.Email = "laptop@example.test"
	if err := e.save(c); err != nil {
		t.Fatal(err)
	}
	admin := e.login("admin")
	tok, _, err := e.svc.CreateOneTimeLink(ctx, c, e.users["admin"], "")
	if err != nil {
		t.Fatal(err)
	}
	path := "/l/" + tok
	a := e.anon()
	if r := a.get(path); r.StatusCode != http.StatusOK {
		t.Fatalf("link page: %d", r.StatusCode)
	}

	storetest.Exec(t, e.svc.Store, "ALTER TABLE audit_log RENAME TO audit_log_off")
	for _, p := range []string{path + "/download", path + "/qr"} {
		if r := a.post(p, nil); r.StatusCode != http.StatusInternalServerError || strings.Contains(r.Body, "PrivateKey") {
			t.Fatalf("%s while the audit log fails: %d", p, r.StatusCode)
		}
	}
	if r := admin.post("/clients/"+c.ID+"/otl", nil); r.StatusCode != http.StatusInternalServerError || strings.Contains(r.Body, "/l/") {
		t.Fatalf("link created while the audit log fails: %d", r.StatusCode)
	}
	if r := admin.post("/clients/"+c.ID+"/otl", url.Values{"action": {"email"}}); !strings.Contains(r.Header.Get("Location"), "flash.err_link_not_sent") {
		t.Fatalf("link emailed while the audit log fails: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	time.Sleep(200 * time.Millisecond)
	noMoreMail(t, rec, 0)
	if n, err := e.svc.Store.CountActiveOneTimeLinks(ctx, c.ID, time.Now().Unix()); err != nil || n != 1 {
		t.Fatalf("active links %d (%v), want the first one only", n, err)
	}
	storetest.Exec(t, e.svc.Store, "ALTER TABLE audit_log_off RENAME TO audit_log")

	// The link still works, once.
	if r := a.post(path+"/download", nil); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "[Interface]") {
		t.Fatalf("download after the audit log recovered: %d", r.StatusCode)
	}
	if r := a.post(path+"/download", nil); r.StatusCode == http.StatusOK {
		t.Fatal("link reusable")
	}
	if n := e.auditCount("otl.used", c.Name); n != 1 {
		t.Fatalf("%d otl.used entries, want 1", n)
	}
	if n := e.auditCount("client.link_created", c.Name); n != 1 {
		t.Fatalf("%d client.link_created entries, want 1", n)
	}
	if n := e.auditCount("client.link_emailed", c.Name); n != 0 {
		t.Fatalf("%d client.link_emailed entries, want 0", n)
	}
}

// Zones are dropped from client addresses, direct or forwarded: they name
// an interface of the sender and can be of any length.
func TestClientIPDropsZone(t *testing.T) {
	e := newEnv(t)
	e.srv.cfg.TrustedProxies = []string{"127.0.0.1/32"}
	if err := e.srv.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ remote, xff, want string }{
		{"[fe80::1%eth0]:4000", "", "fe80::1"},
		{"127.0.0.1:4000", "fe80::2%" + strings.Repeat("z", 200), "fe80::2"},
		{"127.0.0.1:4000", "2001:db8::3%x, 127.0.0.1", "2001:db8::3"},
		{"127.0.0.1:4000", "198.51.100.7", "198.51.100.7"},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = tc.remote
		if tc.xff != "" {
			r.Header.Set("X-Forwarded-For", tc.xff)
		}
		if got := e.srv.clientIP(r); got != tc.want {
			t.Errorf("%s / %q: %q, want %q", tc.remote, tc.xff, got, tc.want)
		}
	}
}

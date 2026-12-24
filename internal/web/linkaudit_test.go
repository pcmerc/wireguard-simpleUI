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
	link, err := e.svc.CreateOneTimeLink(ctx, c, false, e.users["admin"], "")
	if err != nil {
		t.Fatal(err)
	}
	path := "/l/" + link.Token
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
		if got, unsure := e.srv.clientIP(r); got != tc.want || unsure {
			t.Errorf("%s / %q: %q, want %q", tc.remote, tc.xff, got, tc.want)
		}
	}
}

// Some proxies send the port with the address. One that names a client in a
// way that cannot be read does not say where it is, and neither does what the
// client itself may have written before.
func TestClientIPForwarded(t *testing.T) {
	e := newEnv(t)
	e.trustProxy()
	for _, tc := range []struct {
		xff    []string
		want   string
		unsure bool
	}{
		{nil, "127.0.0.1", false},
		{[]string{"203.0.113.9:51234"}, "203.0.113.9", false},
		{[]string{"[2001:db8::9]:51234"}, "2001:db8::9", false},
		{[]string{"[2001:db8::9]"}, "2001:db8::9", false},
		{[]string{"[::ffff:203.0.113.9]:1"}, "203.0.113.9", false},
		{[]string{"10.8.0.4", "junk, 203.0.113.9:1"}, "203.0.113.9", false},
		{[]string{"203.0.113.9:1, 127.0.0.1:2"}, "203.0.113.9", false},
		{[]string{"127.0.0.1"}, "127.0.0.1", false},
		{[]string{""}, "127.0.0.1", true},
		{[]string{"unknown"}, "127.0.0.1", true},
		{[]string{"10.8.0.4, unknown"}, "127.0.0.1", true},
		{[]string{"10.8.0.4, _hidden, 127.0.0.1"}, "127.0.0.1", true},
		{[]string{"10.8.0.4,"}, "127.0.0.1", true},
		{[]string{"\"10.8.0.4\""}, "127.0.0.1", true},
		{[]string{"[10.8.0.4]"}, "127.0.0.1", true},
		{[]string{"10.8.0.4:99999"}, "127.0.0.1", true},
		{[]string{"[10.8.0.4"}, "127.0.0.1", true},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = "127.0.0.1:4000"
		for _, v := range tc.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		if got, unsure := e.srv.clientIP(r); got != tc.want || unsure != tc.unsure {
			t.Errorf("%q: %q, %t, want %q, %t", tc.xff, got, unsure, tc.want, tc.unsure)
		}
	}
}

// A link-local proxy is trusted only on its own interface: the same
// address on another link is another host. A forwarded address with a
// zone is never a trusted proxy, and a range without a zone does not
// match a sender with one.
func TestClientIPZonedProxy(t *testing.T) {
	for _, tc := range []struct {
		trusted           []string
		remote, xff, want string
	}{
		{[]string{"fe80::1%eth0"}, "[fe80::1%eth0]:4000", "203.0.113.99", "203.0.113.99"},
		{[]string{"fe80::1%eth0"}, "[fe80::1%eth1]:4000", "203.0.113.99", "fe80::1"},
		{[]string{"fe80::1%eth0"}, "[fe80::2%eth0]:4000", "203.0.113.99", "fe80::2"},
		{[]string{"fe80::1%eth0"}, "[fe80::1%eth0]:4000", "203.0.113.9, fe80::1%eth0", "fe80::1"},
		{[]string{"127.0.0.1/32", "fe80::1%eth0"}, "127.0.0.1:4000", "203.0.113.9, fe80::1%eth0", "fe80::1"},
		{[]string{"127.0.0.1/32", "fd00::/8"}, "127.0.0.1:4000", "203.0.113.9, fd00::1%eth0", "fd00::1"},
		{[]string{"127.0.0.1/32", "fd00::/8"}, "127.0.0.1:4000", "203.0.113.9, fd00::1", "203.0.113.9"},
		{[]string{"fe80::/10"}, "[fe80::1%eth0]:4000", "203.0.113.99", "fe80::1"},
		{[]string{"fe80::1"}, "[fe80::1%eth0]:4000", "203.0.113.99", "fe80::1"},
		{[]string{"127.0.0.1/32", "fe80::/10"}, "127.0.0.1:4000", "203.0.113.9, fe80::5", "fe80::5"},
		// A forwarded hop with a zone is never a trusted proxy, also when
		// it is an IPv4-mapped address of one.
		{[]string{"127.0.0.0/8", "10.0.0.0/8"}, "127.0.0.1:4000", "203.0.113.9, ::ffff:10.0.0.2%eth0", "10.0.0.2"},
		{[]string{"127.0.0.0/8", "10.0.0.0/8"}, "127.0.0.1:4000", "203.0.113.9, ::ffff:10.0.0.2", "203.0.113.9"},
	} {
		e := newEnv(t)
		e.srv.cfg.TrustedProxies = tc.trusted
		if err := e.srv.cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = tc.remote
		r.Header.Set("X-Forwarded-For", tc.xff)
		if got, unsure := e.srv.clientIP(r); got != tc.want || unsure {
			t.Errorf("trusted %v, %s / %q: %q, want %q", tc.trusted, tc.remote, tc.xff, got, tc.want)
		}
	}
}

// A revocation that fails is answered as an error, not reported or
// recorded as done.
func TestRevokeFailureNotReported(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	c := e.client("laptop", "", "")
	if _, err := e.svc.CreateOneTimeLink(ctx, c, false, e.users["admin"], ""); err != nil {
		t.Fatal(err)
	}
	admin := e.login("admin")
	admin.get("/clients/" + c.ID)
	storetest.Exec(t, e.svc.Store, "ALTER TABLE one_time_links RENAME TO otl_away")
	r := admin.post("/clients/"+c.ID+"/otl", url.Values{"action": {"revoke"}})
	storetest.Exec(t, e.svc.Store, "ALTER TABLE otl_away RENAME TO one_time_links")
	if r.StatusCode != http.StatusInternalServerError {
		t.Errorf("a failed revocation answered %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if n := e.auditCount("client.links_revoked", c.Name); n != 0 {
		t.Errorf("%d client.links_revoked entries for a failed revocation", n)
	}
	r = admin.post("/clients/"+c.ID+"/otl", url.Values{"action": {"revoke"}})
	if loc := r.Header.Get("Location"); !strings.Contains(loc, "flash.links_revoked") {
		t.Errorf("revocation answered %d %s", r.StatusCode, loc)
	}
	if n, err := e.svc.Store.CountActiveOneTimeLinks(ctx, c.ID, time.Now().Unix()); err != nil || n != 0 {
		t.Errorf("%d links left (%v)", n, err)
	}
	if n := e.auditCount("client.links_revoked", c.Name); n != 1 {
		t.Errorf("%d client.links_revoked entries, want 1", n)
	}
}

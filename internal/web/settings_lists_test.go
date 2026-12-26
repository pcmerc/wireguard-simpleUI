package web

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The list fields on the settings page are shown joined with ", ". Saving
// them back must not keep the space after each comma, or every save adds
// another one (and DNS entries with a leading space fail validation).
func TestSettingsListsRoundTrip(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin")
	st, err := e.svc.Settings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	form := func(addresses, allowed, dns string) url.Values {
		v := url.Values{
			"endpoint": {"vpn.example.com"}, "listen_port": {strconv.Itoa(st.ListenPort)},
			"addresses": {addresses}, "allowed_ips": {allowed}, "dns": {dns},
			"persistent_keepalive": {strconv.Itoa(st.PersistentKeepalive)},
			"firewall_backend":     {st.FirewallBackend}, "one_time_link_hours": {strconv.Itoa(st.OneTimeLinkHours)},
			"audit_retention_days": {strconv.Itoa(st.AuditRetentionDays)}, "history_days": {"90"}, "default_user_quota": {strconv.FormatInt(st.DefaultUserQuota, 10)},
		}
		if st.NAT {
			v.Set("nat", "on")
		}
		return v
	}
	field := func(body, name string) string {
		m := regexp.MustCompile(`name="` + name + `" value="([^"]*)"`).FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("field %s not found", name)
		}
		return html.UnescapeString(m[1])
	}

	r := admin.saveSettings("/settings", form("10.8.0.1/24, fd00:8::1/64", "0.0.0.0/0, ::/0", "1.1.1.1, 2606:4700:4700::1111"))
	if r.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d\n%s", r.StatusCode, r.Body)
	}
	got, _ := e.svc.Settings(context.Background())
	if !slices.Equal(got.DNS, []string{"1.1.1.1", "2606:4700:4700::1111"}) ||
		!slices.Equal(got.Addresses, []string{"10.8.0.1/24", "fd00:8::1/64"}) ||
		!slices.Equal(got.AllowedIPs, []string{"0.0.0.0/0", "::/0"}) {
		t.Fatalf("stored: addresses %q, allowed %q, dns %q", got.Addresses, got.AllowedIPs, got.DNS)
	}

	// Saving the page as shown, twice, leaves the fields unchanged.
	for i := 0; i < 2; i++ {
		body := admin.get("/settings").Body
		a, al, d := field(body, "addresses"), field(body, "allowed_ips"), field(body, "dns")
		if a != "10.8.0.1/24, fd00:8::1/64" || al != "0.0.0.0/0, ::/0" || d != "1.1.1.1, 2606:4700:4700::1111" {
			t.Fatalf("round %d shown: %q | %q | %q", i, a, al, d)
		}
		if r := admin.saveSettings("/settings", form(a, al, d)); r.StatusCode != http.StatusSeeOther {
			t.Fatalf("round %d save: %d", i, r.StatusCode)
		}
	}

	// A rejected save shows the entries as typed, without extra spaces.
	r = admin.saveSettings("/settings", form("10.8.0.1/24, fd00:8::1/64", "0.0.0.0/0, ::/0", "1.1.1.1, not a host"))
	if r.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("invalid DNS saved: %d", r.StatusCode)
	}
	if a := field(r.Body, "addresses"); strings.Contains(a, "  ") {
		t.Fatalf("error page addresses: %q", a)
	}
}

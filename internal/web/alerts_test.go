package web

import (
	"context"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

func (e *env) channels() []*store.AlertChannel {
	e.t.Helper()
	list, err := e.svc.Store.ListAlertChannels(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	return list
}

func channelValues(name, format, target string) url.Values {
	return url.Values{"name": {name}, "format": {format}, "target": {target}, "language": {"en"}, "kinds": {core.AlertBackup, core.AlertNotApplied}, "enabled": {"on"}}
}

const hookURL = "https://localhost:9/hooks/T0/s3cret-token"

// Only administrators see the problems and channels, and change them.
func TestAlertsAccess(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.user("op", rbac.RoleOperator)
	e.user("viewer", rbac.RoleViewer)
	e.user("bob", rbac.RoleUser)
	a := e.login("admin")
	if r := a.post("/alerts/channels", channelValues("ops", "slack", hookURL)); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("create: %d %s", r.StatusCode, r.Body)
	}
	id := e.channels()[0].ID
	if _, err := e.svc.Store.RaiseAlert(ctx, &store.Alert{Kind: core.AlertBackup, Detail: "disk <full>", RaisedAt: time.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	page := "/alerts/channels/" + id
	for _, name := range []string{"op", "viewer", "bob"} {
		b := e.login(name)
		if strings.Contains(b.get("/").Body, `href="/alerts"`) {
			t.Errorf("%s: the dashboard links to the alerts", name)
		}
		for _, p := range []string{"/alerts", "/alerts/channels/new", page} {
			if r := b.get(p); r.StatusCode != http.StatusForbidden {
				t.Errorf("%s GET %s: %d", name, p, r.StatusCode)
			}
		}
		for _, p := range []string{"/alerts/channels", page, page + "/test", page + "/delete"} {
			if r := b.post(p, channelValues("x", "email", "x@example.com")); r.StatusCode != http.StatusForbidden {
				t.Errorf("%s POST %s: %d", name, p, r.StatusCode)
			}
		}
	}
	if c := e.channels(); len(c) != 1 || c[0].Name != "ops" {
		t.Error("someone else changed the channels")
	}
	if b := a.get("/").Body; !strings.Contains(b, "Open problems: 1") {
		t.Error("the dashboard does not tell of the problem")
	}
	if b := a.get("/alerts").Body; !strings.Contains(b, "disk &lt;full&gt;") || !strings.Contains(b, "localhost:9") || strings.Contains(b, "s3cret") {
		t.Error("the page lacks the problem or shows the address")
	}
	if r := a.get("/alerts/channels/missing"); r.StatusCode != http.StatusNotFound {
		t.Error(r.StatusCode)
	}
	for _, p := range []string{"/alerts/channels/missing", "/alerts/channels/missing/test", "/alerts/channels/missing/delete"} {
		if r := a.post(p, channelValues("x", "slack", hookURL)); r.StatusCode != http.StatusNotFound {
			t.Errorf("POST %s: %d", p, r.StatusCode)
		}
	}
	if r := a.post(page+"/delete", url.Values{"csrf_token": {"wrong"}}); r.StatusCode != http.StatusForbidden || len(e.channels()) != 1 {
		t.Error("deleted without a CSRF token")
	}

	// Where the server sends to is changed only after a recent confirmation.
	e.srv.stepUp.at = nil
	for _, p := range []string{"/alerts/channels", page, page + "/delete"} {
		if r := a.post(p, channelValues("x", "email", "x@example.com")); r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), "/reauth?next=%2Falerts") {
			t.Errorf("POST %s without a confirmation: %d %s", p, r.StatusCode, r.Header.Get("Location"))
		}
	}
	if c := e.channels(); len(c) != 1 || c[0].Name != "ops" {
		t.Error("changed without a confirmation")
	}
}

// The address of a webhook and its signing secret are not shown again, and
// are in no audit entry.
func TestAlertChannelSecrets(t *testing.T) {
	e := newEnv(t)
	a := e.login("admin")
	r := a.post("/alerts/channels", channelValues("ops", "json", hookURL))
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Body, `value="whsec_`) || strings.Contains(r.Body, "s3cret") {
		t.Fatalf("create: %d", r.StatusCode)
	}
	if r.Header.Get("Cache-Control") != "no-store" {
		t.Error("the page with the secret can be stored:", r.Header)
	}
	c := e.channels()[0]
	page := "/alerts/channels/" + c.ID
	for _, p := range []string{"/alerts", page} {
		if b := a.get(p).Body; strings.Contains(b, "s3cret") || strings.Contains(b, "whsec_") || strings.Contains(b, c.Target) {
			t.Errorf("%s shows a secret", p)
		}
	}
	// A mistake elsewhere on the form does not send the address back.
	bad := channelValues("", "json", hookURL)
	if r := a.post("/alerts/channels", bad); r.StatusCode != http.StatusUnprocessableEntity || strings.Contains(r.Body, "s3cret") {
		t.Errorf("mistake: %d", r.StatusCode)
	}
	// An email address stays in the form.
	bad = channelValues("", "email", "ops@example.com")
	if r := a.post("/alerts/channels", bad); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "ops@example.com") {
		t.Errorf("mistake: %d", r.StatusCode)
	}
	for _, target := range []string{"http://example.com/s3cret", "https://169.254.169.254/latest", "https://[::1]/", "https://10.0.0.1/s3cret", "https://a:b@example.com/"} {
		if r := a.post("/alerts/channels", channelValues("x", "teams", target)); r.StatusCode != http.StatusUnprocessableEntity || strings.Contains(r.Body, "s3cret") {
			t.Errorf("%s: %d", target, r.StatusCode)
		}
	}

	// Sending is refused when the name stands for this host.
	r = a.post(page+"/test", nil)
	if r.StatusCode != http.StatusBadGateway || !strings.Contains(r.Body, "not a public one") || strings.Contains(r.Body, "s3cret") {
		t.Errorf("test: %d", r.StatusCode)
	}

	// Another address, and a new secret, in the audit log by name only.
	v := channelValues("ops", "slack", "https://example.com/other-s3cret")
	v.Set("new_secret", "on")
	v.Del("enabled")
	stale := maps.Clone(v)
	v.Set("version", versionRe.FindStringSubmatch(a.get(page).Body)[1])
	if r = a.post(page, v); r.StatusCode != http.StatusOK || !strings.Contains(r.Body, `value="whsec_`) {
		t.Errorf("update: %d", r.StatusCode)
	}
	if got := e.channels()[0]; got.Format != "json" || got.Host != "example.com" || got.Enabled || got.Secret == c.Secret {
		t.Errorf("%+v", got)
	}
	// A form that was opened before that change does not undo it.
	stale.Set("enabled", "on")
	for _, version := range []string{"", v.Get("version")} {
		stale.Set("version", version)
		if r = a.post(page, stale); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "was changed while you were editing it") || e.channels()[0].Enabled {
			t.Errorf("stale form (%q): %d", version, r.StatusCode)
		}
	}
	if r = a.post(page+"/delete", nil); r.StatusCode != http.StatusSeeOther || len(e.channels()) != 0 {
		t.Error("delete:", r.StatusCode)
	}
	log, _, err := e.svc.Store.ListAudit(context.Background(), store.AuditFilter{Actions: []string{"alert."}}, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, l := range log {
		actions = append(actions, l.Action)
		if strings.Contains(l.Details, "s3cret") || strings.Contains(l.Details, "whsec") {
			t.Errorf("%+v", l)
		}
	}
	slices.Sort(actions)
	if !slices.Equal(actions, []string{"alert.channel_created", "alert.channel_deleted", "alert.channel_test_failed", "alert.channel_updated"}) {
		t.Error(actions)
	}
	if u := lastAudit(t, e, "alert.channel_updated"); !strings.Contains(u.Details, "localhost:9 -> example.com") || !strings.Contains(u.Details, "new signing secret") || !strings.Contains(u.Details, "turned off") {
		t.Error(u.Details)
	}
}

func TestAlertChannelTestMail(t *testing.T) {
	e := newEnv(t)
	rec := &mail.Recorder{}
	cfg := mail.Config{}
	e.svc.Mailer = mail.NewMailer(func(context.Context) (mail.Config, error) { return cfg, nil }, rec, nil)
	a := e.login("admin")
	if r := a.post("/alerts/channels", channelValues("ops", "email", "ops@example.com")); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("create: %d", r.StatusCode)
	}
	page := "/alerts/channels/" + e.channels()[0].ID
	if r := a.post(page+"/test", nil); r.StatusCode != http.StatusBadGateway || !strings.Contains(r.Body, "Email is not configured") {
		t.Error("without a mail server:", r.StatusCode)
	}
	cfg = mail.Config{Host: "mail.example.com", From: "vpn@example.com"}
	if r := a.post(page+"/test", nil); r.StatusCode != http.StatusOK {
		t.Error(r.StatusCode)
	}
	if m := rec.Messages(); len(m) != 1 || m[0].To != "ops@example.com" || !strings.Contains(m[0].Body, "This is a test.") {
		t.Error(m)
	}
	limited := false
	for range 30 {
		limited = limited || a.post(page+"/test", nil).StatusCode == http.StatusTooManyRequests
	}
	if !limited {
		t.Error("tests are not limited")
	}
}

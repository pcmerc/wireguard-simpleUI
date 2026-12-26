package web

import (
	"context"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/mail"
)

var (
	fieldTag  = regexp.MustCompile(`(?s)<(input|select|textarea)\b([^>]*)>`)
	fieldOff  = regexp.MustCompile(`\sdisabled(\s|$)`)
	fieldAttr = regexp.MustCompile(`([a-z-]+)="([^"]*)"`)
)

// sentForm is what a browser sends of the form with this action on the page.
func sentForm(t *testing.T, page, action string) url.Values {
	t.Helper()
	i := strings.Index(page, `action="`+action+`"`)
	if i < 0 {
		t.Fatalf("no form %s", action)
	}
	part := page[i:]
	part = part[:strings.Index(part, "</form>")]
	v := url.Values{}
	for _, m := range fieldTag.FindAllStringSubmatchIndex(part, -1) {
		kind, attrs := part[m[2]:m[3]], part[m[4]:m[5]]
		a := map[string]string{}
		for _, x := range fieldAttr.FindAllStringSubmatch(attrs, -1) {
			a[x[1]] = html.UnescapeString(x[2])
		}
		if a["name"] == "" || fieldOff.MatchString(attrs) {
			continue
		}
		switch {
		case kind == "select":
			body := part[m[1]:]
			body = body[:strings.Index(body, "</select>")]
			opt := regexp.MustCompile(`<option value="([^"]*)"[^>]* selected`).FindStringSubmatch(body)
			if opt == nil {
				opt = regexp.MustCompile(`<option value="([^"]*)"`).FindStringSubmatch(body)
			}
			if opt != nil {
				v.Add(a["name"], html.UnescapeString(opt[1]))
			}
		case kind == "textarea":
			body := part[m[1]:]
			v.Add(a["name"], html.UnescapeString(body[:strings.Index(body, "</textarea>")]))
		case a["type"] == "checkbox" || a["type"] == "radio":
			if strings.Contains(attrs, "checked") {
				val := a["value"]
				if val == "" {
					val = "on"
				}
				v.Add(a["name"], val)
			}
		default:
			v.Add(a["name"], a["value"])
		}
	}
	return v
}

// A form with a mistake comes back with everything as it was entered: what is
// put right then is saved with the rest.
func TestFormsKeepInput(t *testing.T) {
	e := newEnv(t)
	e.enableMail()
	g := e.group("staff")
	u := e.user("uma", "user", "staff")
	c := e.client("phone", g.ID, u.ID)
	b := e.login("admin")
	for _, x := range []struct {
		page, action string
		set          url.Values
	}{
		{"/users/new", "/users", url.Values{"username": {"bad name!"}, "display_name": {"MARK1"}, "email": {"mark2@example.test"}, "role": {"operator"}, "groups": {g.ID}, "client_quota": {"17"}, "bandwidth_own": {"on"}, "bandwidth_data": {"33"}, "bandwidth_period": {"week"}, "bandwidth_action": {"slow"}, "bandwidth_slow": {"2"}, "bandwidth_down": {"44"}, "bandwidth_up": {"99999999999"}}},
		{"/users/" + u.ID, "/users/" + u.ID, url.Values{"username": {""}, "display_name": {"MARK1"}, "email": {"mark2@example.test"}, "role": {"operator"}, "client_quota": {"17"}, "bandwidth_own": {"on"}, "bandwidth_data": {"33"}, "bandwidth_period": {"week"}, "bandwidth_action": {"warn"}, "bandwidth_down": {"44"}, "disabled": {"on"}, "must_change_password": {"on"}}},
		{"/groups/new", "/groups", url.Values{"name": {""}, "description": {"MARK1"}, "client_quota": {"17"}, "members": {u.ID}, "restricted": {"on"}, "sign_in": {"on"}, "sign_in_hours": {"13"}, "client_data": {"33"}, "client_period": {"week"}, "client_action": {"warn"}, "member_down": {"44"}}},
		{"/groups/" + g.ID, "/groups/" + g.ID, url.Values{"name": {""}, "description": {"MARK1"}, "client_quota": {"17"}, "restricted": {"on"}, "sign_in": {"on"}, "sign_in_hours": {"13"}, "client_data": {"33"}, "client_period": {"week"}, "client_action": {"warn"}, "member_down": {"44"}}},
		{"/resources/new", "/resources", url.Values{"name": {"MARK1"}, "description": {"MARK2"}, "rules": {"nonsense rule"}, "groups": {g.ID}}},
		{"/resources", "/resources/no-group", url.Values{"restricted": {"on"}, "sign_in": {"on"}, "sign_in_hours": {"99999"}, "client_data": {"33"}, "client_period": {"week"}, "client_action": {"warn"}, "client_down": {"44"}, "member_data": {"12"}, "member_period": {"day"}, "member_action": {"warn"}}},
		{"/clients/new", "/clients", url.Values{"name": {""}, "email": {"mark2@example.test"}, "notes": {"MARK1"}, "group_id": {g.ID}, "owner_id": {u.ID}, "allowed_ips": {"10.1.0.0/16"}, "dns": {"9.9.9.9"}, "mtu": {"1333"}, "keepalive": {"44"}, "bandwidth_own": {"on"}, "bandwidth_data": {"33"}, "bandwidth_period": {"week"}, "bandwidth_action": {"warn"}, "filter_enabled": {"on"}, "filter_rules": {"10.1.2.3 tcp 443"}}},
		{"/clients/" + c.ID + "/edit", "/clients/" + c.ID, url.Values{"name": {""}, "email": {"mark2@example.test"}, "notes": {"MARK1"}, "group_id": {""}, "owner_id": {""}, "allowed_ips": {"10.1.0.0/16"}, "dns": {"9.9.9.9"}, "mtu": {"1333"}, "keepalive": {"44"}, "bandwidth_own": {"on"}, "bandwidth_data": {"33"}, "bandwidth_period": {"week"}, "bandwidth_action": {"warn"}, "filter_enabled": {"on"}, "filter_rules": {"10.1.2.3 tcp 443"}}},
		{"/alerts/channels/new", "/alerts/channels", url.Values{"name": {"MARK1"}, "target": {"not a target"}, "language": {"de"}, "enabled": {"on"}}},
		{"/profile", "/profile", url.Values{"display_name": {"MARK1"}, "email": {"mark2@example.test"}, "password": {"wrong"}, "language": {"de"}}},
		{"/settings", "/settings", url.Values{"endpoint": {"mark.example.test"}, "listen_port": {"0"}, "dns": {"9.9.9.9"}, "mtu": {"1333"}, "history_days": {"17"}, "unused_days": {"33"}, "client_isolation": {"on"}, "gravatar": {"on"}, "require_2fa": {"viewer"}, "one_time_link_hours": {"13"}}},
		{"/settings", "/settings/mail", url.Values{"smtp_host": {"new.example.test"}, "smtp_port": {"2525"}, "smtp_username": {"MARK1"}, "smtp_from": {"mark2@example.test"}, "smtp_from_name": {"MARK2"}, "smtp_security": {"tls"}, "invite_link_hours": {"900"}, "expiry_warning_days": {"3"}, "self_service_reset": {"on"}, "security_notifications": {}, "password": {testPassword}}},
		{"/settings", "/settings/mail", url.Values{"smtp_host": {"new.example.test"}, "smtp_port": {"2525"}, "smtp_from": {"mark2@example.test"}, "smtp_security": {"tls"}, "expiry_warning_days": {"3"}, "password": {"wrong"}}},
	} {
		sent := sentForm(t, b.get(x.page).Body, x.action)
		for k, val := range x.set {
			if _, ok := sent[k]; !ok && len(val) > 0 && !strings.Contains(b.get(x.page).Body, `name="`+k+`"`) {
				t.Errorf("%s has no field %s", x.page, k)
			}
			sent[k] = val
		}
		r := b.post(x.action, sent)
		if r.StatusCode < 400 {
			t.Errorf("%s: no error: %d %s", x.page, r.StatusCode, r.Header.Get("Location"))
			continue
		}
		again := sentForm(t, r.Body, x.action)
		for k := range sent {
			if k != "password" && k != "csrf_token" && !slices.Equal(again[k], sent[k]) && strings.Join(again[k], "")+strings.Join(sent[k], "") != "" {
				t.Errorf("%s: %s was %q, comes back as %q", x.page, k, sent[k], again[k])
			}
		}
	}
}

// The Email form that comes back with a mistake is saved as it is shown then,
// and says that a new password has to be entered again.
func TestMailFormSecondSave(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	rec := e.enableMail()
	b := e.login("admin")
	const again = "Enter the new password again"
	form := func(r result) url.Values { return sentForm(t, r.Body, "/settings/mail") }

	v := form(b.get("/settings"))
	v.Set("smtp_host", "new.example.test")
	v.Set("smtp_username", "sender")
	v.Set("smtp_security", mail.SecurityStartTLS)
	v.Set("smtp_password", "mail-secret")
	v.Set("password", "wrong")
	r := b.post("/settings/mail", v)
	if r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, again) || strings.Contains(r.Body, "mail-secret") {
		t.Fatalf("a wrong password: status %d, asks again: %t", r.StatusCode, strings.Contains(r.Body, again))
	}
	v = form(r)
	v.Set("smtp_password", "mail-secret")
	v.Set("password", testPassword)
	if r = b.post("/settings/mail", v); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", r.StatusCode)
	}
	if c, err := e.svc.MailConfig(ctx); err != nil || c.Host != "new.example.test" || c.Username != "sender" || c.Password != "mail-secret" {
		t.Errorf("saved: %+v %v", c, err)
	}

	// The test email would use what is stored, not what is on the page.
	admin, err := e.svc.Store.GetUserByUsername(ctx, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if admin.Email = "admin@example.test"; e.svc.Store.UpdateUser(ctx, admin) != nil {
		t.Fatal("no address")
	}
	for name, value := range map[string]string{"smtp_host": "other.example.test", "smtp_port": "2525", "smtp_username": "x", "smtp_from": "x@example.test", "smtp_from_name": "x", "smtp_security": "tls", "smtp_password": "other", "smtp_clear_password": "on"} {
		v := form(b.get("/settings"))
		v.Set(name, value)
		r := b.post("/settings/mail/test", v)
		if r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "Save what you changed first") || len(rec.Messages()) > 0 {
			t.Errorf("a test with another %s: status %d, %d emails", name, r.StatusCode, len(rec.Messages()))
		}
		if got := form(r).Get(name); name != "smtp_password" && got != value {
			t.Errorf("%s comes back as %q", name, got)
		}
	}
	v = form(b.get("/settings"))
	v.Set("invite_link_hours", "48") // makes no difference to the test
	if r := b.post("/settings/mail/test", v); r.StatusCode != http.StatusOK || len(rec.Messages()) != 1 || form(r).Get("invite_link_hours") != "48" {
		t.Errorf("the test: status %d, %d emails, hours %q", r.StatusCode, len(rec.Messages()), form(r).Get("invite_link_hours"))
	}

	// Somebody else saved meanwhile: the page shows that.
	v = form(b.get("/settings"))
	if _, _, err := e.svc.UpdateSettings(ctx, func(st *core.Settings) error {
		return e.svc.SetSMTP(st, core.SMTPSettings{Host: "third.example.test", Security: mail.SecurityTLS, From: "vpn@example.test"}, "", true)
	}); err != nil {
		t.Fatal(err)
	}
	v.Set("smtp_host", "mine.example.test")
	v.Set("password", testPassword)
	if r = b.post("/settings/mail", v); r.StatusCode != http.StatusUnprocessableEntity || form(r).Get("smtp_host") != "third.example.test" {
		t.Errorf("after a change by somebody else: status %d, %q", r.StatusCode, form(r).Get("smtp_host"))
	}
}

// Nothing in a number of the settings is refused where it would mean what
// nobody chose.
func TestEmptyNumbers(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	b := e.login("admin")
	if _, _, err := e.svc.UpdateSettings(ctx, func(st *core.Settings) error {
		st.Endpoint, st.AuditRetentionDays, st.DefaultUserQuota, st.HistoryDays = "vpn.example.com", 3650, 7, 200
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"audit_retention_days", "default_user_quota", "history_days"} {
		page := b.get("/settings")
		if !regexp.MustCompile(`name="` + name + `" [^>]* required>`).MatchString(page.Body) {
			t.Errorf("%s is not required", name)
		}
		v := sentForm(t, page.Body, "/settings")
		before := v.Get(name)
		v.Set(name, " ")
		r := b.post("/settings", v)
		if got := sentForm(t, r.Body, "/settings").Get(name); r.StatusCode != http.StatusUnprocessableEntity || got != before {
			t.Errorf("%s: status %d, comes back as %q", name, r.StatusCode, got)
		}
	}
	if st, _ := e.svc.Settings(ctx); st.AuditRetentionDays != 3650 || st.DefaultUserQuota != 7 || st.HistoryDays != 200 {
		t.Errorf("saved: %d %d %d", st.AuditRetentionDays, st.DefaultUserQuota, st.HistoryDays)
	}
}

// An administrator changes the name while the user enters something else and
// makes a mistake: the name stays when that is put right.
func TestProfileSecondSave(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	u := e.user("uma", "user")
	b := e.login("uma")
	v := sentForm(t, b.get("/profile").Body, "/profile")
	v.Set("email", "uma@example.test")
	v.Set("language", "de")
	v.Set("password", "wrong")
	u, err := e.svc.Store.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if u.DisplayName = "Uma U."; e.svc.Store.UpdateUser(ctx, u) != nil {
		t.Fatal("not renamed")
	}
	r := b.post("/profile", v)
	if v = sentForm(t, r.Body, "/profile"); r.StatusCode != http.StatusUnprocessableEntity || v.Get("email") != "uma@example.test" || v.Get("language") != "de" {
		t.Fatalf("status %d: %v", r.StatusCode, v)
	}
	v.Set("password", testPassword)
	if r = b.post("/profile", v); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d", r.StatusCode)
	}
	if u, _ = e.svc.Store.GetUser(ctx, u.ID); u.DisplayName != "Uma U." || u.Email != "uma@example.test" || u.Language != "de" {
		t.Errorf("saved: %q %q %q", u.DisplayName, u.Email, u.Language)
	}
}

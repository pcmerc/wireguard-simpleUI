package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// contents is everything that is stored, without the audit log and what a
// request changes of its own session.
func (e *env) contents(clients []*store.Client, users []*store.User) string {
	e.t.Helper()
	ctx := context.Background()
	d, err := e.svc.Store.Export(ctx, store.ExportLimits{})
	if err != nil {
		e.t.Fatal(err)
	}
	delete(d.Tables, "audit_log")
	var links []int64
	for _, c := range clients {
		n, err := e.svc.Store.CountActiveOneTimeLinks(ctx, c.ID, time.Now().Unix())
		if err != nil {
			e.t.Fatal(err)
		}
		links = append(links, int64(n))
	}
	for _, u := range users {
		n, err := e.svc.Store.LatestAccountToken(ctx, u.ID)
		if err != nil {
			e.t.Fatal(err)
		}
		links = append(links, n, int64(len(e.sessions(u.Username))))
	}
	var joins []string
	ls, err := e.svc.Store.ListLocations(ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, l := range ls {
		joins = append(joins, l.JoinHash)
	}
	b, err := json.Marshal(struct {
		T any
		L []int64
		J []string
	}{d.Tables, links, joins})
	if err != nil {
		e.t.Fatal(err)
	}
	return string(b)
}

// A request that is refused, for its role, its scope or for want of a recent
// sign-in, changes nothing, whatever it is answered with. The same requests
// change something when they are allowed.
func TestRefusedRequestsChangeNothing(t *testing.T) {
	e := mainEnv(t)
	mails := e.enableMail()
	e.group("g1")
	g2 := e.group("g2")
	e.user("op", rbac.RoleOperator, "g1")
	e.user("viewer", rbac.RoleViewer, "g2")
	e.user("eve", rbac.RoleUser)
	bob := e.user("bob", rbac.RoleUser)
	e.setEmail(bob, "bob@example.test")
	c := e.client("other", g2.ID, bob.ID)
	admin := e.login("admin")
	if r := admin.post("/resources", url.Values{"name": {"files"}, "rules": {"10.9.0.1/32"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	res := e.resource("files")
	if r := admin.post("/alerts/channels", channelValues("ops", "slack", hookURL)); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	ch := e.channels()[0]
	place := func(name string) url.Values {
		v := sentAsShown(t, admin.get("/locations/new").Body, "/locations")
		v.Set("name", name)
		v.Set("endpoint", name+".example.test")
		v.Del("csrf_token")
		return v
	}
	if r := admin.post("/locations", place("far")); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	loc := e.location("far")

	page := func(path, action string, kv ...string) url.Values {
		t.Helper()
		v := sentAsShown(t, admin.get(path).Body, action)
		for i := 0; i < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		v.Del("csrf_token")
		return v
	}
	client, user, group := "/clients/"+c.ID, "/users/"+bob.ID, "/groups/"+g2.ID
	type req struct {
		path string
		form url.Values
		// free: an administrator needs no recent sign-in for it.
		free bool
	}
	reqs := []req{
		{path: "/clients", form: url.Values{"name": {"new"}, "group_id": {g2.ID}, "enabled": {"on"}}, free: true},
		{path: "/clients/import", form: url.Values{"csv": {"name,group\nimported,g2\n"}}, free: true},
		{path: client, form: page(client+"/edit", client, "name", "renamed"), free: true},
		{path: client + "/disable", free: true}, {path: client + "/enable", free: true},
		{path: "/clients/bulk", form: url.Values{"action": {"disable"}, "ids": {c.ID}}, free: true},
		{path: client + "/keys", form: url.Values{"action": {"generate"}}, free: true}, {path: client + "/psk", form: url.Values{"action": {"set"}}, free: true},
		{path: client + "/otl", free: true}, {path: client + "/otl", form: url.Values{"action": {"revoke"}}, free: true},
		{path: "/users", form: url.Values{"username": {"mallory"}, "role": {"admin"}, "password": {testPassword}}},
		{path: "/users/import", form: url.Values{"csv": {"username,email,role\nimported,i@example.test,operator\n"}, "access": {importInvite}}},
		{path: user, form: page(user, user, "role", "admin", "email", "mallory@example.test")},
		{path: user + "/action", form: url.Values{"action": {"reset_password"}}},
		{path: user + "/action", form: url.Values{"action": {"revoke_sessions"}}},
		{path: user + "/action", form: url.Values{"action": {"send_link"}}},
		{path: "/groups", form: url.Values{"name": {"new"}}},
		{path: group, form: page(group, group, "name", "renamed", "client_quota", "7")},
		{path: "/resources", form: url.Values{"name": {"all"}, "rules": {"0.0.0.0/0"}, "groups": {g2.ID}}},
		{path: "/resources/" + res.ID, form: page("/resources/"+res.ID, "/resources/"+res.ID, "rules", "0.0.0.0/0")},
		{path: "/alerts/channels", form: channelValues("new", "slack", hookURL)},
		{path: "/alerts/channels/" + ch.ID, form: page("/alerts/channels/"+ch.ID, "/alerts/channels/"+ch.ID, "target", "https://localhost:9/elsewhere")},
		{path: "/settings", form: page("/settings", "/settings", "endpoint", "evil.example.test")},
		{path: "/settings/mail", form: page("/settings", "/settings/mail", "smtp_from", "mallory@example.test", "password", testPassword)},
		{path: "/locations", form: place("new")},
		{path: "/locations/" + loc.ID, form: page("/locations/"+loc.ID, "/locations/"+loc.ID, "name", "renamed")},
		{path: "/locations/" + loc.ID + "/token"},
		{path: "/locations/" + loc.ID + "/delete"}, {path: "/alerts/channels/" + ch.ID + "/delete"}, {path: "/resources/" + res.ID + "/delete"},
		{path: group + "/delete"}, {path: client + "/delete", free: true}, {path: user + "/action", form: url.Values{"action": {"delete"}}},
	}
	contents := func() string {
		return e.contents([]*store.Client{c}, []*store.User{bob, e.users["eve"], e.users["op"], e.users["viewer"]})
	}
	who := map[string]*browser{"op": e.login("op"), "viewer": e.login("viewer"), "eve": e.login("eve"), "stale": e.sessionWithoutProof("admin")}
	before := contents()
	n := len(mails.Messages())
	form := func(r req) url.Values {
		v := url.Values{}
		for k, x := range r.form {
			v[k] = slices.Clone(x)
		}
		return v
	}
	for _, r := range reqs {
		for name, b := range who {
			if name == "stale" && r.free || name == "eve" && r.path == "/clients" { // an own client
				continue
			}
			v := form(r)
			if r.path == "/settings/mail" {
				v.Set("password", "wrong")
			}
			got := b.post(r.path, v)
			if now := contents(); now != before {
				t.Errorf("%s POST %s: answered %d %s, but it changed something", name, r.path, got.StatusCode, got.Header.Get("Location"))
				before = now
			}
			if name == "stale" && !strings.HasPrefix(got.Header.Get("Location"), "/reauth") && r.path != "/settings/mail" {
				t.Errorf("stale POST %s: %d %s", r.path, got.StatusCode, got.Header.Get("Location"))
			}
		}
	}
	if len(mails.Messages()) != n {
		t.Error("an email was sent")
	}
	for _, r := range reqs {
		if r.form.Get("action") == "revoke_sessions" {
			e.sessionWithoutProof("bob")
			before = contents()
		}
		got := admin.post(r.path, form(r))
		now := contents()
		if now == before {
			t.Errorf("admin POST %s %v: %d %s changed nothing %s", r.path, r.form["action"], got.StatusCode, got.Header.Get("Location"), regexp.MustCompile(`(?s)<ul><li>.*?</ul>`).FindString(got.Body))
		}
		before = now
	}
}

package web

import (
	"context"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

var (
	formRe   = regexp.MustCompile(`(?s)<form[^>]*action="([^"]*)"[^>]*>(.*?)</form>`)
	inputRe  = regexp.MustCompile(`<input[^>]*>`)
	attrRe   = regexp.MustCompile(`([a-z_-]+)(?:="([^"]*)")?`)
	selectRe = regexp.MustCompile(`(?s)<select[^>]*name="([^"]*)"[^>]*>(.*?)</select>`)
	optionRe = regexp.MustCompile(`<option value="([^"]*)"([^>]*)>`)
	areaRe   = regexp.MustCompile(`(?s)<textarea[^>]*name="([^"]*)"[^>]*>(.*?)</textarea>`)
)

// sentAsShown is what a browser sends for the form with action on a page when
// nobody changes anything on it.
func sentAsShown(t *testing.T, body, action string) url.Values {
	t.Helper()
	for _, m := range formRe.FindAllStringSubmatch(body, -1) {
		if m[1] != action {
			continue
		}
		v := url.Values{}
		for _, in := range inputRe.FindAllString(m[2], -1) {
			a := map[string]string{}
			for _, x := range attrRe.FindAllStringSubmatch(in, -1) {
				a[x[1]] = html.UnescapeString(x[2])
			}
			box := a["type"] == "checkbox" || a["type"] == "radio"
			if _, checked := a["checked"]; a["name"] == "" || box && !checked {
				continue
			}
			if box && a["value"] == "" {
				a["value"] = "on"
			}
			v.Add(a["name"], a["value"])
		}
		for _, s := range selectRe.FindAllStringSubmatch(m[2], -1) {
			val := ""
			for i, o := range optionRe.FindAllStringSubmatch(s[2], -1) {
				if i == 0 || strings.Contains(o[2], "selected") {
					val = html.UnescapeString(o[1])
				}
			}
			v.Add(s[1], val)
		}
		for _, s := range areaRe.FindAllStringSubmatch(m[2], -1) {
			v.Add(s[1], html.UnescapeString(s[2]))
		}
		return v
	}
	t.Fatalf("no form %s", action)
	return nil
}

func (e *env) served(c *store.Client) bool {
	e.t.Helper()
	ps, err := e.svc.Device.Peers(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	for _, p := range ps {
		if p.PublicKey == c.PublicKey {
			return true
		}
	}
	return false
}

func (e *env) setDisabled(name string, off bool) {
	e.t.Helper()
	u := e.fresh(name)
	u.Disabled = off
	if err := e.svc.Store.UpdateUser(context.Background(), u); err != nil {
		e.t.Fatal(err)
	}
	if err := e.svc.Sync(context.Background()); err != nil {
		e.t.Fatal(err)
	}
}

// Operators may not make everyone the owner of a client, but its owner stays
// when they save the form, whoever that is.
func TestFormKeepsOwner(t *testing.T) {
	e := newEnv(t)
	staff := e.group("staff")
	e.user("olga", rbac.RoleOperator, "staff")
	zoe, other := e.user("zoe", rbac.RoleUser), e.user("somebody-else", rbac.RoleUser)
	c := e.client("laptop", staff.ID, zoe.ID)
	e.setDisabled("zoe", true)
	b := e.login("olga")
	path := "/clients/" + c.ID
	page := b.get(path + "/edit")
	v := sentAsShown(t, page.Body, path)
	if v.Get("owner_id") != zoe.ID || !strings.Contains(page.Body, "zoe · Disabled</option>") || strings.Contains(page.Body, "somebody-else") {
		t.Errorf("the form: owner %q", v.Get("owner_id"))
	}
	v.Set("notes", "blue")
	if r := b.post(path, v); !strings.Contains(r.Header.Get("Location"), "flash.client_updated") {
		t.Fatalf("save: %d", r.StatusCode)
	}
	if got := e.reload(c); got.OwnerID != zoe.ID || got.Notes != "blue" || !got.Enabled || e.served(c) {
		t.Errorf("after: owner %q, notes %q, served %t", got.OwnerID, got.Notes, e.served(c))
	}
	// A form that names somebody else is refused, and does not say who that
	// is when it is shown again; the owner is still a choice.
	v = sentAsShown(t, b.get(path+"/edit").Body, path)
	v.Set("owner_id", other.ID)
	r := b.post(path, v)
	if r.StatusCode != http.StatusUnprocessableEntity || strings.Contains(r.Body, "somebody-else") || !strings.Contains(r.Body, "zoe · Disabled</option>") {
		t.Errorf("somebody else as the owner: %d", r.StatusCode)
	}
	if got := e.reload(c); got.OwnerID != zoe.ID {
		t.Errorf("owner %q", got.OwnerID)
	}
}

// A client that is cut off with its owner's account does not work again
// because the owner is taken off it: that is for somebody to decide.
func TestOwnerTakenOff(t *testing.T) {
	e := newEnv(t)
	staff := e.group("staff")
	olga := e.user("olga", rbac.RoleOperator, "staff")
	zoe := e.user("zoe", rbac.RoleUser)
	e.user("max", rbac.RoleOperator, "staff")
	browsers := map[string]*browser{"olga": e.login("olga"), "admin": e.login("admin")}
	for name, tt := range map[string]struct {
		owner           string // before; default zoe
		off, keep, idle bool   // the account is disabled; the client works without it; it is disabled
		by              string
		change          url.Values
		enabled, served bool
		email           string
	}{
		"the account is disabled":           {off: true, by: "olga", change: url.Values{"owner_id": {""}}},
		"by an administrator":               {off: true, by: "admin", change: url.Values{"owner_id": {""}}},
		"it works without its owner now":    {off: true, by: "admin", change: url.Values{"owner_id": {""}, "keep_without_owner": {"on"}}, enabled: true, served: true},
		"it worked without its owner":       {off: true, keep: true, by: "olga", change: url.Values{"owner_id": {""}}, enabled: true, served: true},
		"it is enabled with it":             {off: true, idle: true, by: "olga", change: url.Values{"owner_id": {""}, "enabled": {"on"}}, enabled: true, served: true},
		"it stays disabled":                 {off: true, idle: true, by: "olga", change: url.Values{"owner_id": {""}}},
		"another owner":                     {off: true, by: "olga", change: url.Values{"owner_id": {olga.ID}}, enabled: true, served: true},
		"the account is not disabled":       {by: "olga", change: url.Values{"owner_id": {""}}, enabled: true, served: true},
		"with another address":              {by: "olga", change: url.Values{"owner_id": {""}, "email": {"new@corp.test"}}, enabled: true, served: true, email: "new@corp.test"},
		"the owner may write to anyone":     {owner: "max", by: "olga", change: url.Values{"owner_id": {""}}, enabled: true, served: true, email: "chosen@corp.test"},
		"that one's account is disabled":    {owner: "max", off: true, by: "olga", change: url.Values{"owner_id": {""}}, email: "chosen@corp.test"},
		"the owner stays":                   {off: true, by: "olga", change: url.Values{"notes": {"x"}}, enabled: true, email: "chosen@corp.test"},
		"the owner stays, not cut off, too": {by: "olga", change: url.Values{"notes": {"x"}}, enabled: true, served: true, email: "chosen@corp.test"},
	} {
		t.Run(name, func(t *testing.T) {
			e.t = t
			owner := zoe
			if tt.owner != "" {
				owner = e.users[tt.owner]
			}
			c := e.client(name, staff.ID, owner.ID)
			x := e.reload(c)
			x.KeepWithoutOwner, x.Enabled, x.Email = tt.keep, !tt.idle, "chosen@corp.test"
			if err := e.save(x); err != nil {
				t.Fatal(err)
			}
			e.setDisabled(owner.Username, tt.off)
			defer e.setDisabled(owner.Username, false)
			b, path := browsers[tt.by], "/clients/"+c.ID
			v := sentAsShown(t, b.get(path+"/edit").Body, path)
			for k, s := range tt.change {
				v[k] = s
			}
			r := b.post(path, v)
			turnedOff := !tt.idle && !tt.enabled
			want := path + "?flash=flash.client_updated"
			if turnedOff {
				want += "_off"
			}
			if r.Header.Get("Location") != want {
				t.Fatalf("save: %d %s", r.StatusCode, r.Header.Get("Location"))
			}
			got := e.reload(c)
			if got.Enabled != tt.enabled || e.served(c) != tt.served || got.Email != tt.email {
				t.Errorf("enabled %t, served %t, address %q", got.Enabled, e.served(c), got.Email)
			}
			if d := lastAudit(t, e, "client.updated").Details; strings.Contains(d, "it was cut off with the account") != turnedOff {
				t.Errorf("audit: %s", d)
			}
			if !turnedOff {
				return
			}
			if r := b.post(path+"/enable", nil); r.StatusCode != http.StatusSeeOther || !e.served(c) {
				t.Errorf("enabled afterwards: %d", r.StatusCode)
			}
		})
	}
	e.t = t
}

// A form that cannot offer all there is, because the database does not answer
// for a moment, is neither shown nor saved: it would take off what it does not
// name.
func TestFormsNeedTheirLists(t *testing.T) {
	for _, list := range []string{"groups", "users"} {
		t.Run(list, func(t *testing.T) {
			if list == "users" && os.Getenv("WGSUI_TEST_DB_DRIVER") != "" {
				t.Skip("no way to make only the list unreadable there")
			}
			e := mainEnv(t)
			ctx := context.Background()
			st := e.svc.Store
			g := e.group("staff")
			olga := e.user("olga", rbac.RoleOperator, "staff")
			e.user("zoe", rbac.RoleUser)
			c := e.client("phone", g.ID, olga.ID)
			a := e.login("admin")
			if r := a.post("/locations", url.Values{"name": {"Away"}, "enabled": {"on"}, "endpoint": {"x.example.com"}, "listen_port": {"51820"}, "firewall_backend": {"auto"}, "groups": {g.ID}}); r.StatusCode >= 400 {
				t.Fatalf("location: %d %s", r.StatusCode, r.Body)
			}
			away := e.location("Away")
			forms := map[string]string{"/clients/" + c.ID: "/clients/" + c.ID + "/edit", "/users/" + olga.ID: "", "/groups/" + g.ID: "", "/locations/" + away.ID: ""}
			if list == "users" {
				delete(forms, "/users/"+olga.ID)
				delete(forms, "/locations/"+away.ID)
			} else {
				delete(forms, "/groups/"+g.ID) // is not found then
			}
			sent := map[string]url.Values{}
			for path, page := range forms {
				if page == "" {
					forms[path] = path
				}
				sent[path] = sentAsShown(t, a.get(forms[path]).Body, path)
			}
			state := func() string {
				u, err1 := st.UserGroupIDs(ctx, olga.ID)
				m, err2 := st.GroupMemberIDs(ctx, g.ID)
				l, err3 := st.LocationGroups(ctx)
				x, err4 := st.GetClient(ctx, c.ID)
				if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
					t.Fatal(err1, err2, err3, err4)
				}
				return fmt.Sprint(u, m, l[g.ID], x.GroupID, x.OwnerID, x.Name)
			}
			was := state()
			broken, whole := "ALTER TABLE app_groups RENAME TO app_groups_away", "ALTER TABLE app_groups_away RENAME TO app_groups"
			if list == "users" {
				broken, whole = "UPDATE app_users SET client_quota = 'x' WHERE username = 'zoe'", "UPDATE app_users SET client_quota = -1 WHERE username = 'zoe'"
			}
			storetest.Exec(t, st, broken)
			for path, page := range forms {
				if r := a.get(page); r.StatusCode != http.StatusInternalServerError {
					t.Errorf("%s: %d", page, r.StatusCode)
				}
				if path == "/clients/"+c.ID {
					sent[path].Set("mtu", "none") // refused: shown again
				}
				if r := a.post(path, sent[path]); r.StatusCode != http.StatusInternalServerError {
					t.Errorf("saving %s: %d %s", path, r.StatusCode, r.Header.Get("Location"))
				}
			}
			if r := a.get("/clients/new"); r.StatusCode != http.StatusInternalServerError {
				t.Errorf("a new client: %d", r.StatusCode)
			}
			storetest.Exec(t, st, whole)
			if now := state(); now != was {
				t.Errorf("changed: %s, was %s", now, was)
			}
			for path, page := range forms {
				if r := a.post(path, sentAsShown(t, a.get(page).Body, path)); r.StatusCode != http.StatusSeeOther {
					t.Errorf("then %s: %d", path, r.StatusCode)
				}
			}
			if now := state(); now != was {
				t.Errorf("changed by forms sent as they were shown: %s, was %s", now, was)
			}
		})
	}
}

// Operators are offered the locations of their groups, and those that the
// client has, not the names of others.
func TestOperatorLocationChoices(t *testing.T) {
	e := mainEnv(t)
	ctx := context.Background()
	staff, others := e.group("staff"), e.group("others")
	e.user("olga", rbac.RoleOperator, "staff")
	a := e.login("admin")
	for name, g := range map[string][]string{"Ours": {staff.ID}, "Theirs": {others.ID}, "Before": {others.ID}, "Both": {staff.ID, others.ID}} {
		if r := a.post("/locations", url.Values{"name": {name}, "enabled": {"on"}, "endpoint": {"x.example.com"}, "listen_port": {"51820"}, "firewall_backend": {"auto"}, "groups": g}); r.StatusCode >= 400 {
			t.Fatalf("location: %d", r.StatusCode)
		}
	}
	c := e.client("phone", staff.ID, "")
	if err := e.svc.SetClientLocations(ctx, c, []string{e.location("Before").ID, e.location("Ours").ID}); err != nil {
		t.Fatal(err)
	}
	names := func(b *browser, page string) (out []string) {
		body := b.get(page).Body
		for _, l := range []string{"Before", "Both", "Ours", "Theirs"} {
			if strings.Contains(body, "<span>"+l+"</span>") {
				out = append(out, l)
			}
		}
		return out
	}
	b, path := e.login("olga"), "/clients/"+c.ID
	if got := names(b, path+"/edit"); !slices.Equal(got, []string{"Before", "Both", "Ours"}) {
		t.Errorf("editing: %v", got)
	}
	if got := names(b, "/clients/new"); !slices.Equal(got, []string{"Both", "Ours"}) {
		t.Errorf("a new one: %v", got)
	}
	if got := names(a, "/clients/new"); len(got) != 4 {
		t.Errorf("an administrator: %v", got)
	}
	// Saved as shown, it has the same locations.
	was, _ := e.svc.Store.ClientLocationIDs(ctx, c.ID)
	if r := b.post(path, sentAsShown(t, b.get(path+"/edit").Body, path)); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if now, _ := e.svc.Store.ClientLocationIDs(ctx, c.ID); len(was) != 2 || !slices.Equal(now, was) {
		t.Errorf("locations %v, were %v", now, was)
	}
	// Shown again after an error, too.
	v := sentAsShown(t, b.get(path+"/edit").Body, path)
	v.Set("mtu", "none")
	if r := b.post(path, v); r.StatusCode != http.StatusUnprocessableEntity || strings.Contains(r.Body, "Theirs") || !strings.Contains(r.Body, "Before") {
		t.Errorf("shown again: %d", r.StatusCode)
	}
}

// What gives an account more, and ending somebody's sessions, need a recent
// sign-in: otherwise a session that was left open lasts beyond itself. What
// takes something away does not.
func TestRecentSignInForMoreRights(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	staff, ops := e.group("staff"), e.group("ops")
	bob := e.user("bob", rbac.RoleUser, "staff")
	e.user("eve", rbac.RoleUser)
	e.login("bob")
	a := e.login("admin")
	e.later()
	user, group := "/users/"+bob.ID, "/groups/"+staff.ID
	state := func() string {
		u := e.fresh("bob")
		g, _ := e.svc.Store.UserGroupIDs(ctx, bob.ID)
		slices.Sort(g)
		m, _ := e.svc.Store.GroupMemberIDs(ctx, staff.ID)
		slices.Sort(m)
		return fmt.Sprint(u.Role, u.Disabled, g, m, len(e.sessions("bob")), len(e.sessions("admin")))
	}
	send := func(path string, change func(url.Values)) result {
		v := sentAsShown(t, a.get(path).Body, path)
		change(v)
		return a.post(path, v)
	}
	set := func(k string, v ...string) func(url.Values) { return func(f url.Values) { f[k] = v } }
	action := func(what string, more ...string) func() result {
		return func() result {
			v := url.Values{"action": {what}}
			if len(more) > 0 {
				v.Set("session", more[0])
			}
			return a.post(user+"/action", v)
		}
	}
	asked := func(name, page string, do func() result) {
		t.Helper()
		was := state()
		r := do()
		if now := state(); r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/reauth?next="+url.QueryEscape(page) || now != was {
			t.Errorf("%s: %d %s; %s, was %s", name, r.StatusCode, r.Header.Get("Location"), now, was)
		}
	}
	free := func(name string, do func() result) {
		t.Helper()
		was := state()
		r := do()
		if now := state(); r.StatusCode != http.StatusSeeOther || strings.HasPrefix(r.Header.Get("Location"), "/reauth") || now == was {
			t.Errorf("%s: %d %s; %s, was %s", name, r.StatusCode, r.Header.Get("Location"), now, was)
		}
	}
	asked("another role", user, func() result { return send(user, set("role", rbac.RoleOperator)) })
	asked("another group", user, func() result { return send(user, set("groups", staff.ID, ops.ID)) })
	asked("another member", group, func() result {
		return send(group, func(f url.Values) { f.Add("members", e.users["eve"].ID) })
	})
	asked("its sessions", user, action("revoke_sessions"))
	asked("a session", user, action("end_session", sessionRef(e.sessions("bob")[0].IDHash)))
	e.login("admin")
	asked("one's own sessions", "/profile", func() result { return a.post("/profile/sessions", url.Values{"all": {"1"}}) })
	asked("one's own session", "/profile", func() result {
		return a.post("/profile/sessions", url.Values{"session": {sessionRef(e.sessions("admin")[0].IDHash)}})
	})
	free("no group", func() result { return send(user, set("groups")) })
	free("disabled", func() result { return send(user, set("disabled", "on")) })
	asked("enabled", user, func() result { return send(user, func(f url.Values) { f.Del("disabled") }) })
	if err := e.svc.Store.SetUserGroups(ctx, bob.ID, []string{staff.ID}); err != nil {
		t.Fatal(err)
	}
	free("no member", func() result { return send(group, set("members")) })
	if r := send(user, set("display_name", "Bob")); strings.HasPrefix(r.Header.Get("Location"), "/reauth") {
		t.Error("asked for a name")
	}

	// With one, all of them work.
	if r := a.post("/reauth", url.Values{"password": {testPassword}}); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	free("enabled, signed in", func() result { return send(user, func(f url.Values) { f.Del("disabled") }) })
	free("another role, signed in", func() result { return send(user, set("role", rbac.RoleOperator)) })
	free("another group, signed in", func() result { return send(user, set("groups", ops.ID)) })
	free("one's own sessions, signed in", func() result { return a.post("/profile/sessions", url.Values{"all": {"1"}}) })
}

// A session is asked to confirm whose it is as often as it wants to, but the
// audit log says so once for each page.
func TestAskedToConfirmOnce(t *testing.T) {
	e := newEnv(t)
	a, b := e.login("admin"), e.login("admin")
	var paths []string
	for i := range maxRepeats + 5 {
		paths = append(paths, "/groups/"+e.group(fmt.Sprint("g", i)).ID+"/delete")
	}
	at := time.Now().Add(time.Hour)
	e.srv.now = func() time.Time { return at }
	ask := func(b *browser, path string) {
		t.Helper()
		if r := b.post(path, nil); !strings.HasPrefix(r.Header.Get("Location"), "/reauth") {
			t.Fatalf("%s: %d", path, r.StatusCode)
		}
	}
	for range 5 {
		if r := a.get("/groups/new"); !strings.HasPrefix(r.Header.Get("Location"), "/reauth") {
			t.Fatal(r.StatusCode)
		}
	}
	if n := e.auditCount("reauth.required", ""); n != 1 {
		t.Errorf("%d entries for one page", n)
	}
	for _, p := range paths {
		ask(a, p)
	}
	if n := e.auditCount("reauth.required", ""); n != maxRepeats {
		t.Errorf("%d entries for many pages", n)
	}
	ask(b, paths[0])
	if n := e.auditCount("reauth.required", ""); n != maxRepeats+1 {
		t.Errorf("%d entries with another session", n)
	}
	at = at.Add(reauthWindow + time.Second)
	ask(a, paths[0])
	if d := lastAudit(t, e, "reauth.required").Details; !strings.HasPrefix(d, "10 more in this session were not recorded since ") {
		t.Errorf("the next one: %q", d)
	}
	ask(a, paths[1])
	if d := lastAudit(t, e, "reauth.required").Details; d != "" {
		t.Errorf("the one after that: %q", d)
	}
	if n := len(e.srv.asked.by); n != 1 {
		t.Errorf("%d sessions are kept", n)
	}
}

// onLog calls f when msg is logged.
type onLog struct {
	msg string
	f   func()
}

func (h onLog) Enabled(context.Context, slog.Level) bool { return true }
func (h onLog) Handle(_ context.Context, r slog.Record) error {
	if r.Message == h.msg {
		h.f()
	}
	return nil
}
func (h onLog) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h onLog) WithGroup(string) slog.Handler      { return h }

// A form that was not saved, as a list could not be read, is shown again with
// what was ticked: saving it as it is then removes nobody.
func TestFormShownAgainKeepsMembers(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	st := e.svc.Store
	g := e.group("staff")
	olga := e.user("olga", rbac.RoleOperator, "staff")
	e.user("zoe", rbac.RoleUser)
	a := e.login("admin")
	save := func(path, field, broken, whole, says string) {
		t.Helper()
		form := sentAsShown(t, a.get(path).Body, path)
		if !slices.Equal(form["groups"], []string{g.ID}) && !slices.Equal(form["members"], []string{olga.ID}) {
			t.Fatalf("%s: %v", path, form)
		}
		form.Set(field, "changed")
		storetest.Exec(t, st, broken)
		e.srv.log = slog.New(onLog{says, func() { storetest.Exec(t, st, whole) }})
		r := a.post(path, form)
		if r.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("%s: %d", path, r.StatusCode)
		}
		if r = a.post(path, sentAsShown(t, r.Body, path)); r.StatusCode != http.StatusSeeOther {
			t.Errorf("%s, saved again: %d", path, r.StatusCode)
		}
		if ids, err := st.UserGroupIDs(ctx, olga.ID); err != nil || !slices.Equal(ids, []string{g.ID}) {
			t.Errorf("%s: groups %v, %v", path, ids, err)
		}
	}
	save("/users/"+olga.ID, "display_name", "ALTER TABLE app_groups RENAME TO app_groups_away", "ALTER TABLE app_groups_away RENAME TO app_groups", "listing the groups failed")
	if os.Getenv("WGSUI_TEST_DB_DRIVER") == "" { // no way to make only the list unreadable elsewhere
		save("/groups/"+g.ID, "description", "UPDATE app_users SET client_quota = 'x' WHERE username = 'zoe'", "UPDATE app_users SET client_quota = -1 WHERE username = 'zoe'", "listing the users failed")
	}
}

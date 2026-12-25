package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

func (e *env) resource(name string) *store.Resource {
	e.t.Helper()
	list, err := e.svc.Store.ListResources(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	for _, r := range list {
		if r.Name == name {
			return r
		}
	}
	e.t.Fatalf("no resource %s", name)
	return nil
}

func (e *env) access(id string) store.GroupAccess {
	e.t.Helper()
	a, err := e.svc.Store.GroupAccess(context.Background(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return a
}

// When the access of the groups cannot be read, no page shows it as open.
func TestUnreadableAccess(t *testing.T) {
	e := newEnv(t)
	r, _ := http.NewRequest(http.MethodGet, "/", nil)
	if restricts(e.srv.access(r), "") {
		t.Error("restricted from the start")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !restricts(e.srv.access(r.WithContext(ctx)), "") {
		t.Error("shown as open")
	}
}

// Only administrators see and change what groups can reach.
func TestResourcesAccess(t *testing.T) {
	e := newEnv(t)
	g := e.group("staff")
	e.user("op", rbac.RoleOperator, "staff")
	e.user("viewer", rbac.RoleViewer, "staff")
	e.user("bob", rbac.RoleUser, "staff")
	a := e.login("admin")
	if r := a.post("/resources", url.Values{"name": {"NAS"}, "rules": {"192.168.1.10 tcp 445"}, "groups": {g.ID}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("create: %d", r.StatusCode)
	}
	id := e.resource("NAS").ID
	for _, name := range []string{"op", "viewer", "bob"} {
		b := e.login(name)
		if strings.Contains(b.get("/").Body, `href="/resources"`) {
			t.Errorf("%s: the navigation links to resources", name)
		}
		for _, p := range []string{"/resources", "/resources/new", "/resources/" + id} {
			if r := b.get(p); r.StatusCode != http.StatusForbidden {
				t.Errorf("%s GET %s: %d", name, p, r.StatusCode)
			}
		}
		for _, p := range []string{"/resources", "/resources/no-group", "/resources/" + id, "/resources/" + id + "/delete", "/groups/" + g.ID} {
			if r := b.post(p, url.Values{"name": {"x"}, "rules": {"0.0.0.0/0"}, "restricted": {"on"}, "shown": {"{}"}}); r.StatusCode != http.StatusForbidden {
				t.Errorf("%s POST %s: %d", name, p, r.StatusCode)
			}
		}
	}
	if r := e.resource("NAS"); r.Rules[0] != "192.168.1.10/32 tcp 445" || e.access("").Restricted || e.access(g.ID).Restricted {
		t.Error("someone else changed the access")
	}
	for _, p := range []string{"/resources/missing", "/resources/no-group"} {
		if r := a.get(p); r.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: %d", p, r.StatusCode)
		}
	}
	for _, p := range []string{"/resources/missing", "/resources/missing/delete"} {
		if r := a.post(p, url.Values{"name": {"x"}, "rules": {"10.0.0.1"}, "shown": {a.shown("/resources/" + id)}}); r.StatusCode != http.StatusNotFound {
			t.Errorf("POST %s: %d", p, r.StatusCode)
		}
	}
	if r := a.post("/resources/"+id+"/delete", url.Values{"csrf_token": {"wrong"}}); r.StatusCode != http.StatusForbidden || e.resource("NAS") == nil {
		t.Errorf("deleted without a CSRF token: %d", r.StatusCode)
	}
}

func TestResourcePages(t *testing.T) {
	e := newEnv(t)
	g, h := e.group("staff"), e.group("guests")
	a := e.login("admin")

	// Mistakes are named, and the form keeps what was entered.
	for name, f := range map[string]url.Values{
		"without a name":   {"rules": {"10.0.0.1"}},
		"without rules":    {"name": {"NAS"}},
		"with a bad rule":  {"name": {"NAS"}, "rules": {"10.0.0.1 tcp http"}},
		"with a bad group": {"name": {"NAS"}, "rules": {"10.0.0.1"}, "groups": {"missing"}},
	} {
		if r := a.post("/resources", f); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "alert-error") {
			t.Errorf("%s: %d", name, r.StatusCode)
		}
	}
	if r := a.post("/resources", url.Values{"name": {"<b>x</b>"}, "description": {"files"}, "rules": {"junk"}, "groups": {g.ID}}); !strings.Contains(r.Body, "&lt;b&gt;x&lt;/b&gt;") ||
		strings.Contains(r.Body, "<b>x</b>") || !strings.Contains(r.Body, `value="`+g.ID+`" checked`) || !strings.Contains(r.Body, `>junk</textarea>`) {
		t.Error("the form lost what was entered, or did not escape it")
	}

	if r := a.post("/resources", url.Values{"name": {"NAS"}, "rules": {"192.168.1.10 tcp 445"}, "groups": {g.ID, ""}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("create: %d", r.StatusCode)
	}
	nas := e.resource("NAS")
	if got := lastAudit(t, e, "resource.created"); got == nil || got.Target != "NAS" || got.Details != "groups=[(clients without a group), staff]; rules=[192.168.1.10/32 tcp 445]" {
		t.Errorf("audit %+v", got)
	}
	if r := a.post("/resources", url.Values{"name": {"NAS"}, "rules": {"10.0.0.1"}}); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "already exists") {
		t.Errorf("a second NAS: %d", r.StatusCode)
	}
	list := a.get("/resources")
	if !strings.Contains(list.Body, "192.168.1.10/32 tcp 445") || !strings.Contains(list.Body, "staff: reaches everything") || strings.Contains(list.Body, "Some groups are restricted") {
		t.Error("the list does not show the resource and that its group is open")
	}

	// The form as shown is what a save is compared with.
	p := "/resources/" + nas.ID
	shown := a.shown(p)
	form := func(shown, desc, rules string, groups ...string) url.Values {
		return url.Values{"name": {"NAS"}, "description": {desc}, "rules": {rules}, "groups": groups, "shown": {shown}}
	}
	if r := a.post(p, form(shown, "files", "192.168.1.10/32 tcp 445", g.ID, h.ID)); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d", r.StatusCode)
	}
	if got := lastAudit(t, e, "resource.updated"); got.Details != `groups added=[guests]; groups removed=[(clients without a group)]; description="" -> "files"` {
		t.Errorf("audit %q", got.Details)
	}
	r := a.post(p, form(shown, "photos", "192.168.1.10/32 tcp 443", g.ID, ""))
	if r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "Description") {
		t.Fatalf("a stale form: %d", r.StatusCode)
	}
	if nas = e.resource("NAS"); nas.Description != "files" || nas.Rules[0] != "192.168.1.10/32 tcp 445" {
		t.Errorf("the stale form wrote %+v", nas)
	}
	// Saved again as shown now, it goes through.
	again := shownRe.FindStringSubmatch(r.Body)[1]
	if r := a.post(p, form(again, "files", "192.168.1.10/32 tcp 443", g.ID, h.ID)); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("saved again: %d", r.StatusCode)
	}
	if nas = e.resource("NAS"); nas.Rules[0] != "192.168.1.10/32 tcp 443" {
		t.Errorf("rules %v", nas.Rules)
	}
	if got := lastAudit(t, e, "resource.updated"); got.Details != "rules added=[192.168.1.10/32 tcp 443]; rules removed=[192.168.1.10/32 tcp 445]" {
		t.Errorf("audit %q", got.Details)
	}
	for _, s := range []string{"", "junk"} {
		if r := a.post(p, form(s, "x", "10.0.0.1")); r.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("shown %q: %d", s, r.StatusCode)
		}
	}

	// Clients without a group.
	shown = a.shown("/resources")
	if r := a.post("/resources/no-group", url.Values{"restricted": {"on"}, "resources": {"missing"}, "shown": {shown}}); r.StatusCode != http.StatusUnprocessableEntity || e.access("").Restricted ||
		!strings.Contains(r.Body, `name="restricted" checked`) || !strings.Contains(r.Body, `value="`+shown+`"`) {
		t.Errorf("a missing resource: %d", r.StatusCode)
	}
	if r := a.post("/resources/no-group", url.Values{"restricted": {"on"}, "resources": {nas.ID}}); r.StatusCode != http.StatusUnprocessableEntity || e.access("").Restricted {
		t.Errorf("without the shown fields: %d", r.StatusCode)
	}
	if r := a.post("/resources/no-group", url.Values{"restricted": {"on"}, "resources": {nas.ID}, "shown": {shown}}); r.StatusCode != http.StatusSeeOther {
		t.Errorf("no group: %d", r.StatusCode)
	}
	if got := e.access(""); !got.Restricted || !slices.Equal(got.Resources, []string{nas.ID}) {
		t.Errorf("no group: %+v", got)
	}
	if got := lastAudit(t, e, "group.access_updated"); got == nil || got.Target != "(clients without a group)" || got.Details != "clients unrestricted -> restricted; resources added=[NAS]; resources=[NAS]" {
		t.Errorf("audit %+v", got)
	}

	if r := a.post(p+"/delete", nil); r.StatusCode != http.StatusSeeOther {
		t.Errorf("delete: %d", r.StatusCode)
	}
	if got := lastAudit(t, e, "resource.deleted"); got == nil || !strings.Contains(got.Details, "443") || !strings.Contains(got.Details, "guests") {
		t.Errorf("audit %+v", got)
	}
}

func TestGroupFormAccess(t *testing.T) {
	e := newEnv(t)
	a := e.login("admin")
	for _, n := range []string{"NAS", "Git"} {
		if r := a.post("/resources", url.Values{"name": {n}, "rules": {"10.0.0.1"}}); r.StatusCode != http.StatusSeeOther {
			t.Fatal(r.StatusCode)
		}
	}
	nas, git := e.resource("NAS").ID, e.resource("Git").ID
	if r := a.post("/groups", url.Values{"name": {"staff"}, "restricted": {"on"}, "resources": {"missing"}}); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, `name="restricted" checked`) {
		t.Errorf("a missing resource: %d", r.StatusCode)
	}
	if r := a.post("/groups", url.Values{"name": {"staff"}, "restricted": {"on"}, "resources": {nas}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("create: %d", r.StatusCode)
	}
	if got := lastAudit(t, e, "group.created"); got.Details != "members=[]; clients restricted; resources=[NAS]" {
		t.Errorf("audit %q", got.Details)
	}
	g, err := e.svc.Store.GetGroupByName(context.Background(), "staff")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(a.get("/resources").Body, "Some groups are restricted") {
		t.Error("no warning that clients without a group are open")
	}
	if !strings.Contains(a.get("/groups").Body, "restricted</span>") {
		t.Error("the list of groups does not show the restriction")
	}
	p := "/groups/" + g.ID
	page := a.get(p)
	if !strings.Contains(page.Body, `name="restricted" checked`) || !strings.Contains(page.Body, `value="`+nas+`" checked`) || strings.Contains(page.Body, `value="`+git+`" checked`) {
		t.Error("the form does not show the access")
	}
	// Two administrators at once: each keeps the other's change.
	shown := a.shown(p)
	if r := a.post(p, url.Values{"name": {"staff"}, "restricted": {"on"}, "resources": {nas, git}, "shown": {shown}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d", r.StatusCode)
	}
	if got := lastAudit(t, e, "group.updated"); got.Details != "members=0 quota=-1; clients restricted; resources added=[Git]" {
		t.Errorf("audit %q", got.Details)
	}
	if r := a.post(p, url.Values{"name": {"staff"}, "description": {"x"}, "restricted": {"on"}, "resources": {nas}, "shown": {shown}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("stale save: %d", r.StatusCode)
	}
	if got := e.access(g.ID); !got.Restricted || len(got.Resources) != 2 {
		t.Errorf("the stale form undid it: %+v", got)
	}

	// A client's page says what it can reach and why; the lists mark it.
	c, open := e.client("laptop", g.ID, ""), e.client("phone", "", "")
	d := a.get("/clients/" + c.ID)
	for _, s := range []string{"Only these resources, set by its group staff.", "<b>NAS</b>", "<code>10.0.0.1/32</code>", ">Filtered</span>"} {
		if !strings.Contains(d.Body, s) {
			t.Errorf("the client's page lacks %q", s)
		}
	}
	if d := a.get("/clients/" + open.ID); !strings.Contains(d.Body, "Everything the VPN server can reach") || strings.Contains(d.Body, ">Filtered</span>") {
		t.Error("the page of a client without restrictions")
	}
	if n := strings.Count(a.get("/clients").Body, ">Filtered</span>"); n != 1 {
		t.Errorf("%d clients marked", n)
	}
	if f := a.get("/clients/new"); !strings.Contains(f.Body, "staff (restricted)") {
		t.Error("the client form does not mark the group")
	}

	// Its clients would reach everything without it.
	r := a.post(p+"/delete", nil)
	if r.StatusCode != http.StatusConflict || !strings.Contains(r.Body, "these could reach more") || !strings.Contains(r.Body, "laptop") || !strings.Contains(r.Body, `name="restricted" checked`) {
		t.Errorf("delete: %d", r.StatusCode)
	}
	if e.reload(c).GroupID != g.ID {
		t.Error("the refused deletion moved the client")
	}
	// Unticking it is a decision of its own, and is logged.
	if r := a.post(p, url.Values{"name": {"staff"}, "shown": {a.shown(p)}}); r.StatusCode != http.StatusSeeOther || e.access(g.ID).Restricted {
		t.Errorf("lifting it: %d", r.StatusCode)
	}
	if got := lastAudit(t, e, "group.updated"); !strings.HasSuffix(got.Details, "clients restricted -> unrestricted; resources removed=[Git, NAS]; resources=[]") {
		t.Errorf("audit %q", got.Details)
	}
	// What an open group lists takes effect once it is restricted: that is
	// logged too, also when the group is deleted.
	if r := a.post(p, url.Values{"name": {"staff"}, "resources": {git}, "shown": {a.shown(p)}}); r.StatusCode != http.StatusSeeOther {
		t.Errorf("listing one: %d", r.StatusCode)
	}
	if got := lastAudit(t, e, "group.updated"); !strings.HasSuffix(got.Details, "clients unrestricted; resources added=[Git]") {
		t.Errorf("audit %q", got.Details)
	}
	if r := a.post(p+"/delete", nil); r.StatusCode != http.StatusSeeOther {
		t.Errorf("delete: %d", r.StatusCode)
	}
	if got := lastAudit(t, e, "group.deleted"); got.Details != "members=[]; clients unrestricted; resources=[Git]" {
		t.Errorf("audit %q", got.Details)
	}
}

// However long a list is, the log has all of it: the change that matters
// could be the one that is left out.
func TestLongAuditDetails(t *testing.T) {
	e := newEnv(t)
	a := e.login("admin")
	var rules []string
	for i := range 60 {
		rules = append(rules, fmt.Sprintf("2001:db8:1111:2222:3333:4444:5555:%x/128 tcp 10000-20000", 0x1000+i))
	}
	if r := a.post("/resources", url.Values{"name": {"Lab"}, "rules": {strings.Join(rules, "\n")}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("create: %d", r.StatusCode)
	}
	lab := e.resource("Lab")
	form := url.Values{"name": {"Lab"}, "description": {"changed"}, "rules": {strings.Join(rules, "\n") + "\n0.0.0.0/0"}, "shown": {a.shown("/resources/" + lab.ID)}}
	if r := a.post("/resources/"+lab.ID, form); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("update: %d", r.StatusCode)
	}
	if got := lastAudit(t, e, "resource.updated"); got.Details != `rules added=[0.0.0.0/0]; description="" -> "changed"` {
		t.Errorf("audit %q", got.Details)
	}
	if r := a.post("/resources/"+lab.ID, url.Values{"name": {"Lab"}, "rules": {"10.0.0.1"}, "shown": {a.shown("/resources/" + lab.ID)}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("update: %d", r.StatusCode)
	}
	list, _, err := e.svc.Store.ListAudit(context.Background(), store.AuditFilter{Actions: []string{"resource."}}, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	created, removed := "", ""
	for _, en := range slices.Backward(list) {
		if len(en.Details) > store.MaxAuditDetails || strings.HasSuffix(en.Details, "[cut]") {
			t.Errorf("cut: %q", en.Details)
		}
		switch {
		case en.Action == "resource.created":
			created += en.Details
		case strings.Contains(en.Details, "removed"):
			removed += en.Details
		}
	}
	for _, r := range e.resource("Lab").Rules {
		if r != "10.0.0.1/32" {
			t.Errorf("rule %s", r)
		}
	}
	for _, r := range append(slices.Clone(lab.Rules), "0.0.0.0/0") {
		if r != "0.0.0.0/0" && strings.Count(created, r) != 1 {
			t.Errorf("%s was not recorded as created", r)
		}
		if strings.Count(removed, r) != 1 {
			t.Errorf("%s was not recorded as removed", r)
		}
	}
}

func TestAuditDetailParts(t *testing.T) {
	d := &auditDetails{}
	d.text("members=3")
	d.list("none", nil)
	d.list("resources", []string{"a", "b"})
	d.change("groups", []string{"x", "y"}, []string{"y"})
	if got := d.entries(); !slices.Equal(got, []string{"members=3; none=[]; resources=[a, b]; groups removed=[x]"}) {
		t.Errorf("%q", got)
	}
	long := strings.Repeat("n", 512)
	d = &auditDetails{}
	d.text(strings.Repeat("t", auditDetailBytes-100))
	var items []string
	for i := range 40 {
		items = append(items, fmt.Sprintf("%02d%s", i, long))
	}
	d.list("l", items)
	d.text("end")
	got := d.entries()
	for i, s := range got {
		if len(s) > store.MaxAuditDetails || !strings.HasPrefix(s, fmt.Sprintf("(part %d of %d) ", i+1, len(got))) {
			t.Errorf("part %d: %d bytes, %.40q", i+1, len(s), s)
		}
	}
	all := strings.Join(got, "")
	for _, it := range items {
		if strings.Count(all, it) != 1 {
			t.Errorf("%.4s is missing", it)
		}
	}
	if len(got) != 7 || strings.Count(all, "l=[") != 6 || !strings.HasSuffix(all, "]; end") {
		t.Errorf("%d parts: %.60q", len(got), got)
	}
}

// Changing what the clients of a group can reach needs a recent sign-in:
// whoever holds an administrator's session cannot widen it. Other changes of
// the same forms do not ask for one.
func TestAccessNeedsRecentSignIn(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	fresh := e.login("admin")
	if r := fresh.post("/resources", url.Values{"name": {"NAS"}, "rules": {"192.168.1.10 tcp 445"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("resource: %d", r.StatusCode)
	}
	nas := e.resource("NAS")
	if r := fresh.post("/groups", url.Values{"name": {"staff"}, "restricted": {"on"}, "sign_in": {"on"}, "sign_in_hours": {"8"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("group: %d", r.StatusCode)
	}
	groups, err := e.svc.Store.ListGroups(ctx)
	if err != nil || len(groups) != 1 {
		t.Fatalf("groups %v, %v", groups, err)
	}
	g := groups[0]
	bob := e.user("bob", rbac.RoleOperator)

	old := e.sessionWithoutProof("admin")
	state := func() string {
		t.Helper()
		groups, err := e.svc.Store.ListGroups(ctx)
		if err != nil {
			t.Fatal(err)
		}
		resources, err := e.svc.Store.ListResources(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%d groups, %d resources, %v %+v %+v", len(groups), len(resources), e.resource("NAS").Rules, e.access(g.ID), e.access(""))
	}
	was := state()
	asked := func(what string, r result, next string) {
		t.Helper()
		if want := "/reauth?next=" + url.QueryEscape(next); r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != want {
			t.Errorf("%s: %d %s, want %s", what, r.StatusCode, r.Header.Get("Location"), want)
		}
		if now := state(); now != was {
			t.Fatalf("%s: changed without a recent sign-in: %s, was %s", what, now, was)
		}
	}
	groupPath, resourcePath := "/groups/"+g.ID, "/resources/"+nas.ID
	// The group form as it is, with the fields changed.
	group := func(changed url.Values) url.Values {
		v := url.Values{"name": {"staff"}, "restricted": {"on"}, "sign_in": {"on"}, "sign_in_hours": {"8"}, "shown": {old.shown(groupPath)}}
		for k, x := range changed {
			v[k] = x
		}
		return v
	}
	resource := func(rules string, groups ...string) url.Values {
		return url.Values{"name": {"NAS"}, "rules": {rules}, "groups": groups, "shown": {old.shown(resourcePath)}}
	}
	const rules = "192.168.1.10/32 tcp 445"

	// The forms of new ones ask before they are filled in.
	asked("the form of a new group", old.get("/groups/new"), "/groups/new")
	asked("the form of a new resource", old.get("/resources/new"), "/resources/new")
	asked("a new group", old.post("/groups", url.Values{"name": {"open"}}), "/groups/new")
	asked("a new resource", old.post("/resources", url.Values{"name": {"all"}, "rules": {"0.0.0.0/0"}, "groups": {g.ID}}), "/resources/new")
	asked("a group without its restriction", old.post(groupPath, group(url.Values{"restricted": nil})), groupPath)
	asked("another resource of a group", old.post(groupPath, group(url.Values{"resources": {nas.ID}})), groupPath)
	asked("fewer sign-ins", old.post(groupPath, group(url.Values{"sign_in_hours": {"24"}})), groupPath)
	asked("no sign-ins", old.post(groupPath, group(url.Values{"sign_in": nil})), groupPath)
	asked("a deleted group", old.post(groupPath+"/delete", nil), groupPath)
	asked("another destination", old.post(resourcePath, resource("0.0.0.0/0")), resourcePath)
	asked("another group of a resource", old.post(resourcePath, resource(rules, g.ID)), resourcePath)
	asked("a resource for clients without a group", old.post(resourcePath, resource(rules, "")), resourcePath)
	asked("a deleted resource", old.post(resourcePath+"/delete", nil), resourcePath)
	asked("clients without a group", old.post("/resources/no-group", url.Values{"restricted": {"on"}, "shown": {old.shown("/resources")}}), "/resources")
	asked("another member", old.post(groupPath, group(url.Values{"members": {bob.ID}})), groupPath)
	// Single sign-on finds the groups of its mappings by their names.
	asked("another name", old.post(groupPath, group(url.Values{"name": {"team"}})), groupPath)
	// Each path once.
	if n := e.auditCount("reauth.required", ""); n != 9 {
		t.Errorf("%d entries in the audit log", n)
	}

	// Without a change of the access, nobody is asked.
	saved := func(what string, r result, to string) {
		t.Helper()
		if r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), to+"?flash=") {
			t.Errorf("%s: %d %s", what, r.StatusCode, r.Header.Get("Location"))
		}
	}
	saved("the group's description, quota and limits", old.post(groupPath, group(url.Values{"description": {"all of us"}, "client_quota": {"3"},
		"client_down": {"5"}})), "/groups")
	if got, err := e.svc.Store.GetGroup(ctx, g.ID); err != nil || got.Description != "all of us" || got.ClientQuota != 3 {
		t.Errorf("the group: %+v, %v", got, err)
	}
	v := resource("192.168.1.10 tcp 445\r\n")
	v.Set("description", "files")
	saved("a resource's description", old.post(resourcePath, v), "/resources")
	if got := e.resource("NAS"); got.Description != "files" || got.Rules[0] != rules {
		t.Errorf("the resource: %+v", got)
	}
	// What does not exist is not found, and what is refused anyway says why.
	for _, p := range []string{"/groups/missing", "/groups/missing/delete", "/resources/missing/delete"} {
		if r := old.post(p, group(nil)); r.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", p, r.StatusCode)
		}
	}
	if r := old.post("/resources/missing", resource("10.0.0.1")); r.StatusCode != http.StatusNotFound {
		t.Errorf("a missing resource: %d", r.StatusCode)
	}
	if r := old.post(resourcePath, resource("nonsense")); r.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("a wrong destination: %d", r.StatusCode)
	}

	// Confirmed, the same changes go through, and so do the pages.
	if r := old.post("/reauth", url.Values{"password": {testPassword}, "next": {"/groups/new"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("confirming: %d", r.StatusCode)
	}
	for _, p := range []string{"/groups/new", "/resources/new"} {
		if r := old.get(p); r.StatusCode != http.StatusOK {
			t.Errorf("%s after confirming: %d", p, r.StatusCode)
		}
	}
	saved("another destination", old.post(resourcePath, resource("10.0.0.0/8", g.ID)), "/resources")
	saved("no restriction", old.post(groupPath, group(url.Values{"restricted": nil, "resources": {nas.ID}})), "/groups")
	if a := e.access(g.ID); a.Restricted || e.resource("NAS").Rules[0] != "10.0.0.0/8" {
		t.Errorf("not changed after confirming: %+v", a)
	}
	saved("a deleted resource", old.post(resourcePath+"/delete", nil), "/resources")
	saved("a deleted group", old.post(groupPath+"/delete", nil), "/groups")
}

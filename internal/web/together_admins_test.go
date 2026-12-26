package web

import (
	"context"
	"fmt"
	"html"
	"math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

var (
	anyInputRe  = regexp.MustCompile(`<input[^>]*>`)
	anySelectRe = regexp.MustCompile(`(?s)<select[^>]*name="([^"]+)"[^>]*>(.*?)</select>`)
	anyOptionRe = regexp.MustCompile(`(?s)<option[^>]*>`)
	anyAreaRe   = regexp.MustCompile(`(?s)<textarea[^>]*name="([^"]+)"[^>]*>(.*?)</textarea>`)
	anyAttrRe   = regexp.MustCompile(`([a-z-]+)="([^"]*)"`)
)

// formOf returns what a browser would send of the form for action in page.
func formOf(page, action string) url.Values {
	i := strings.Index(page, `action="`+action+`"`)
	if i < 0 {
		return nil
	}
	page = page[i:]
	if j := strings.Index(page, "</form>"); j >= 0 {
		page = page[:j]
	}
	v := url.Values{}
	attrs := func(tag string) map[string]string {
		m := map[string]string{}
		for _, a := range anyAttrRe.FindAllStringSubmatch(tag, -1) {
			m[a[1]] = html.UnescapeString(a[2])
		}
		return m
	}
	for _, tag := range anyInputRe.FindAllString(page, -1) {
		a := attrs(tag)
		if a["name"] == "" || (a["type"] == "checkbox" || a["type"] == "radio") && !strings.Contains(tag, " checked") {
			continue
		}
		val, ok := a["value"]
		if !ok && a["type"] == "checkbox" {
			val = "on"
		}
		v.Add(a["name"], val)
	}
	for _, m := range anySelectRe.FindAllStringSubmatch(page, -1) {
		first := true
		for _, o := range anyOptionRe.FindAllString(m[2], -1) {
			if val := attrs(o)["value"]; first || strings.Contains(o, " selected") {
				v.Set(m[1], val)
				first = false
			}
		}
	}
	for _, m := range anyAreaRe.FindAllStringSubmatch(page, -1) {
		v.Set(m[1], strings.TrimPrefix(html.UnescapeString(m[2]), "\n"))
	}
	return v
}

// changesOf returns the changes "name: a -> b" and "name added=[...]" (or
// removed) that the details of the entries name.
func changesOf(entries []*store.AuditEntry) (fields map[string][][2]string, lists map[string]int) {
	fields, lists = map[string][][2]string{}, map[string]int{}
	fieldRe := regexp.MustCompile(`(?:^|; )([a-z_]+): (.*?) -> (.*?)(?:;|$)`)
	listRe := regexp.MustCompile(`(groups|members) (added|removed)=\[(.*?)\]`)
	for _, e := range entries {
		for part := range strings.SplitSeq(e.Details, "; ") {
			if m := fieldRe.FindStringSubmatch(part); m != nil {
				fields[m[1]] = append(fields[m[1]], [2]string{m[2], m[3]})
			}
			if m := listRe.FindStringSubmatch(part); m != nil {
				for _, n := range strings.Split(m[3], ", ") {
					key := n // the group, in an entry about the user
					if m[1] == "members" {
						if n != "bob" {
							continue
						}
						key = e.Target
					}
					lists[key] += map[string]int{"added": 1, "removed": -1}[m[2]]
				}
			}
		}
	}
	return fields, lists
}

// chain reports whether the changes lead from one value to the other, in some
// order.
func chain(changes [][2]string, from, to string) error {
	n := map[string]int{from: -1}
	n[to]++
	for _, c := range changes {
		n[c[0]]++
		n[c[1]]--
	}
	for v, k := range n {
		if k != 0 {
			return fmt.Errorf("%q: %+d", v, k)
		}
	}
	return nil
}

// Two administrators and the account itself change the same account and its
// groups at the same time, with forms opened before. Afterwards the audit log
// tells how the account came to be what it is: each change that was made is
// in it, and nobody undid one without an entry.
func TestAdminsChangeAnAccountTogether(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	seed := uint64(time.Now().UnixNano())
	t.Log("seed", seed)
	for _, g := range []string{"dev", "ops", "lab"} {
		e.group(g)
	}
	bob := e.user("bob", rbac.RoleUser, "dev")
	e.user("eve", rbac.RoleAdmin)
	const rounds = 40
	form := func(b *browser, page, action string) url.Values {
		r := b.get(page)
		v := formOf(r.Body, action)
		if r.StatusCode != http.StatusOK || v == nil {
			t.Errorf("%s: %d", page, r.StatusCode)
			return url.Values{}
		}
		return v
	}
	var mu sync.Mutex
	saved, refused := 0, 0
	admin := func(b *browser, rnd *rand.Rand) {
		for range rounds {
			page := "/users/" + bob.ID
			group := ""
			if rnd.IntN(3) == 0 {
				group = []string{"dev", "ops", "lab"}[rnd.IntN(3)]
				page = "/groups/" + e.groups[group].ID
			}
			v := form(b, page, page)
			if len(v) == 0 {
				return
			}
			toggle := func(name, val string) {
				if i := slices.Index(v[name], val); i >= 0 {
					v[name] = slices.Delete(v[name], i, i+1)
				} else {
					v[name] = append(v[name], val)
				}
			}
			switch {
			case group != "":
				toggle("members", bob.ID)
			case rnd.IntN(5) == 0:
				v.Set("role", []string{rbac.RoleUser, rbac.RoleOperator, rbac.RoleViewer}[rnd.IntN(3)])
			case rnd.IntN(4) == 0:
				toggle("disabled", "on")
			case rnd.IntN(3) == 0:
				v.Set("client_quota", strconv.Itoa(rnd.IntN(4)))
			case rnd.IntN(2) == 0:
				v.Set("display_name", fmt.Sprintf("Bob %d", rnd.IntN(4)))
			default:
				toggle("groups", e.groups[[]string{"dev", "ops", "lab"}[rnd.IntN(3)]].ID)
			}
			time.Sleep(time.Duration(rnd.IntN(8)) * time.Millisecond) // the form is open
			v.Del("csrf_token")
			r := b.post(page, v)
			mu.Lock()
			switch r.StatusCode {
			case http.StatusSeeOther:
				saved++
				if to := r.Header.Get("Location"); !strings.HasSuffix(to, "flash.user_updated") && !strings.HasSuffix(to, "flash.group_saved") {
					t.Errorf("%s: sent to %s", page, to)
				}
			case http.StatusUnprocessableEntity:
				refused++
			default:
				t.Errorf("%s: %d", page, r.StatusCode)
			}
			mu.Unlock()
		}
	}
	var wg sync.WaitGroup
	me := e.login("bob")
	for i, name := range []string{"admin", "eve"} {
		b := e.login(name)
		wg.Go(func() { admin(b, rand.New(rand.NewPCG(seed, uint64(i)))) })
	}
	wg.Go(func() {
		b := me
		for i := range rounds {
			if r := b.post("/profile", url.Values{"display_name": {fmt.Sprintf("Me %d", i%3)}}); r.StatusCode != http.StatusSeeOther && r.StatusCode != http.StatusUnprocessableEntity {
				t.Errorf("the profile: %d", r.StatusCode) // 422: signed out in that moment
			} else if r.Header.Get("Location") != "/profile?flash=flash.profile_saved" { // disabled, or another role
				if u, err := e.svc.Store.GetUser(ctx, bob.ID); err != nil || u.Disabled {
					time.Sleep(20 * time.Millisecond)
					continue
				}
				b = e.anon()
				b.get("/login")
				b.post("/login", url.Values{"username": {"bob"}, "password": {testPassword}})
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
	wg.Wait()
	t.Logf("%d saved, %d refused", saved, refused)

	now, err := e.svc.Store.GetUser(ctx, bob.ID)
	if err != nil {
		t.Fatal(err)
	}
	groups, err := e.svc.Store.UserGroupIDs(ctx, bob.ID)
	if err != nil {
		t.Fatal(err)
	}
	entries, _, err := e.svc.Store.ListAudit(ctx, store.AuditFilter{}, 5000, 0)
	if err != nil {
		t.Fatal(err)
	}
	entries = slices.DeleteFunc(entries, func(a *store.AuditEntry) bool {
		return a.Action != "user.updated" && a.Action != "profile.updated" && a.Action != "group.updated"
	})
	fields, lists := changesOf(entries)
	was, is := store.FormFields(bob, nil), store.FormFields(now, nil)
	for name, v := range map[string][2]any{"role": {was.Role, is.Role}, "disabled": {was.Disabled, is.Disabled},
		"client_quota": {was.ClientQuota, is.ClientQuota}} {
		if err := chain(fields[name], fmt.Sprint(v[0]), fmt.Sprint(v[1])); err != nil {
			t.Errorf("%s from %v to %v: %v in %q", name, v[0], v[1], err, fields[name])
		}
	}
	if err := chain(fields["display_name"], auditText(was.DisplayName), auditText(is.DisplayName)); err != nil {
		t.Errorf("the name from %q to %q: %v in %q", was.DisplayName, is.DisplayName, err, fields["display_name"])
	}
	for name, g := range e.groups {
		n := lists[name]
		if name == "dev" {
			n++ // it began there
		}
		if in := slices.Contains(groups, g.ID); n < 0 || n > 1 || in != (n == 1) {
			t.Errorf("%s: a member %t, by the audit log %d", name, in, n)
		}
	}
}

// Two administrators who send the same form at the same time, each with another
// change: whoever is told that it was saved finds it saved, with an entry in the
// audit log, and the other is told that it was not. When one of them deletes
// it instead, it is gone.
func TestTwoFormsSentTogether(t *testing.T) {
	e := mainEnv(t)
	ctx := context.Background()
	e.user("eve", rbac.RoleAdmin)
	a, b := e.login("admin"), e.login("eve")
	e.group("staff")
	e.user("bob", rbac.RoleUser)
	if r := a.post("/locations", url.Values{"name": {"fra"}, "enabled": {"on"}, "endpoint": {"fra.example.com"}, "listen_port": {"51820"}, "firewall_backend": {"auto"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("a location: %d", r.StatusCode)
	}
	loc := e.location("fra")
	res := func() string {
		if r := a.post("/resources", url.Values{"name": {"NAS"}, "rules": {"10.1.0.1"}}); r.StatusCode != http.StatusSeeOther {
			t.Fatalf("a resource: %d", r.StatusCode)
		}
		all, err := e.svc.Store.ListResources(ctx)
		if err != nil || len(all) == 0 {
			t.Fatal(err)
		}
		return all[len(all)-1].ID
	}
	rounds := 6
	for _, c := range []struct {
		name, page, action string // of the form; the entry in the audit log
		x, y               string // the fields
		values             func(i int) (x, y string)
		remove             url.Values // what deletes it; nil when nothing does
		removeAt           string
	}{
		{"client", "/clients/" + e.client("laptop", "", "").ID + "/edit", "client.updated", "name", "notes", nil, nil, "/delete"},
		{"settings", "/settings", "settings.updated", "endpoint", "default_user_quota",
			func(i int) (string, string) { return fmt.Sprintf("vpn%d.example.com", i), strconv.Itoa(3 + i) }, nil, ""},
		{"location", "/locations/" + loc.ID, "location.updated", "name", "endpoint",
			func(i int) (string, string) { return fmt.Sprintf("fra%d", i), fmt.Sprintf("fra%d.example.com", i) }, nil, "/delete"},
		{"group", "/groups/" + e.groups["staff"].ID, "group.updated", "name", "description", nil, nil, "/delete"},
		{"resource", "/resources/" + res(), "resource.updated", "name", "description", nil, nil, "/delete"},
		{"user", "/users/" + e.users["bob"].ID, "user.updated", "username", "display_name",
			func(i int) (string, string) { return fmt.Sprintf("bob%d", i), fmt.Sprintf("Bob %d", i) }, url.Values{"action": {"delete"}}, "/action"},
	} {
		action := strings.TrimSuffix(c.page, "/edit")
		values := c.values
		if values == nil {
			values = func(i int) (string, string) { return fmt.Sprintf("name %d", i), fmt.Sprintf("text %d", i) }
		}
		both := func(first, second func() result) (r1, r2 result) {
			var wg sync.WaitGroup
			start := make(chan struct{})
			wg.Go(func() { <-start; r1 = first() })
			wg.Go(func() { <-start; r2 = second() })
			close(start)
			wg.Wait()
			return r1, r2
		}
		open := func(b *browser) url.Values {
			r := b.get(c.page)
			v := formOf(r.Body, action)
			if v == nil {
				t.Fatalf("%s: no form, %d", c.name, r.StatusCode)
			}
			v.Del("csrf_token")
			return v
		}
		saved, refused := 0, 0
		for i := range rounds {
			fa, fb := open(a), open(b)
			x, y := values(i)
			if !fa.Has(c.x) || !fb.Has(c.y) {
				t.Fatalf("%s: %v", c.name, fa)
			}
			fa.Set(c.x, x)
			fb.Set(c.y, y)
			entries := e.auditCount(c.action, "")
			ra, rb := both(func() result { return a.post(action, fa) }, func() result { return b.post(action, fb) })
			now := open(a)
			done := 0
			for field, p := range map[string]struct {
				r    result
				want string
			}{c.x: {ra, x}, c.y: {rb, y}} {
				switch ok := now.Get(field) == p.want; p.r.StatusCode {
				case http.StatusSeeOther:
					done++
					if !ok {
						t.Errorf("%s: %s is %q, not %q, though it was saved (%s)", c.name, field, now.Get(field), p.want, p.r.Header.Get("Location"))
					}
				case http.StatusUnprocessableEntity:
					refused++
					if ok {
						t.Errorf("%s: %s is saved, though it was refused", c.name, field)
					}
				default:
					t.Errorf("%s: %s: %d", c.name, field, p.r.StatusCode)
				}
			}
			saved += done
			if n := e.auditCount(c.action, "") - entries; n != done || done == 0 {
				t.Errorf("%s: %d saved, %d entries", c.name, done, n)
			}
		}
		t.Logf("%s: %d saved, %d refused", c.name, saved, refused)
		if c.removeAt == "" {
			continue
		}
		fa := open(a)
		x, _ := values(rounds)
		fa.Set(c.x, x)
		ra, rb := both(func() result { return a.post(action, fa) }, func() result { return b.post(action+c.removeAt, c.remove) })
		if ra.StatusCode != http.StatusSeeOther && ra.StatusCode != http.StatusNotFound && ra.StatusCode != http.StatusUnprocessableEntity || rb.StatusCode != http.StatusSeeOther {
			t.Errorf("%s: saved %d, deleted %d", c.name, ra.StatusCode, rb.StatusCode)
		}
		if r := a.get(c.page); r.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d after it was deleted", c.name, r.StatusCode)
		}
	}
}

// Of two administrators who take the role from each other, or delete or
// disable each other, at the same time, one stays.
func TestAdministratorsRemoveEachOther(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admins := func() (n int) {
		us, err := e.svc.Store.ListUsers(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range us {
			if u.Role == rbac.RoleAdmin && !u.Disabled {
				n++
			}
		}
		return n
	}
	for i, how := range []string{"role", "disabled", "delete"} {
		one, two := fmt.Sprintf("one%d", i), fmt.Sprintf("two%d", i)
		e.user(one, rbac.RoleAdmin)
		e.user(two, rbac.RoleAdmin)
		b1, b2 := e.login(one), e.login(two)
		// The two are the only ones.
		us, err := e.svc.Store.ListUsers(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range us {
			if u.Username != one && u.Username != two && u.Role == rbac.RoleAdmin && !u.Disabled {
				shown := store.FormFields(u, nil)
				want := shown
				want.Role = rbac.RoleUser
				if _, err := e.svc.Store.UpdateUserForm(ctx, u.ID, shown, want); err != nil {
					t.Fatal(err)
				}
			}
		}
		against := func(b *browser, other string) func() result {
			page := "/users/" + e.users[other].ID
			if how == "delete" {
				return func() result { return b.post(page+"/action", url.Values{"action": {"delete"}}) }
			}
			v := formOf(b.get(page).Body, page)
			v.Del("csrf_token")
			if how == "role" {
				v.Set("role", rbac.RoleUser)
			} else {
				v.Set("disabled", "on")
			}
			return func() result { return b.post(page, v) }
		}
		f1, f2 := against(b1, two), against(b2, one)
		var r1, r2 result
		var wg sync.WaitGroup
		wg.Go(func() { r1 = f1() })
		wg.Go(func() { r2 = f2() })
		wg.Wait()
		if n := admins(); n != 1 {
			t.Errorf("%s: %d administrators, %d %q and %d %q", how, n, r1.StatusCode, r1.Header.Get("Location"), r2.StatusCode, r2.Header.Get("Location"))
		}
	}
}

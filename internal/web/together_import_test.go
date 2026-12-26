package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

var doneRe = regexp.MustCompile(`(?s)<tr>\s*<td>\d+</td>(.*?)</tr>`)

// Two administrators who import the same file at the same time: every account
// and client in it is made once, each of them is told which ones were
// theirs, and the audit log has each once.
func TestTwoImportsAtOnce(t *testing.T) {
	e := newEnv(t)
	e.enableMail()
	ctx := context.Background()
	e.user("eve", rbac.RoleAdmin)
	bs := []*browser{e.login("admin"), e.login("eve")}
	g := e.group("staff")
	set, err := e.svc.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	set.DefaultUserQuota = 100
	if err := e.svc.SaveSettingsRaw(ctx, set); err != nil {
		t.Fatal(err)
	}
	const n = 30
	users, clients := "username,email,groups\n", "name,owner,group\n"
	for i := range n {
		users += fmt.Sprintf("u%d,u%d@example.com,staff\n", i, i)
		clients += fmt.Sprintf("pc%d,u%d,staff\n", i, i)
	}
	together := func(path string, v url.Values) (pages []string) {
		pages = make([]string, len(bs))
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i, b := range bs {
			form := url.Values{}
			for k, x := range v {
				form[k] = x
			}
			wg.Go(func() {
				<-start
				r := b.post(path, form)
				if r.StatusCode != http.StatusOK && r.StatusCode != http.StatusUnprocessableEntity {
					t.Errorf("%s: %d", path, r.StatusCode)
				}
				pages[i] = r.Body
			})
		}
		close(start)
		wg.Wait()
		return pages
	}
	// madeIn counts the rows of the pages that say that they were made, by
	// the text that each has.
	madeIn := func(pages []string, badge string) map[string]int {
		out := map[string]int{}
		for _, p := range pages {
			for _, row := range doneRe.FindAllStringSubmatch(p, -1) {
				name := regexp.MustCompile(`<b>([^<]+)</b>`).FindStringSubmatch(row[1])
				if name == nil {
					t.Fatal(row[1])
				}
				if strings.Contains(row[1], badge) {
					out[name[1]]++
				} else if !strings.Contains(row[1], `class="hint"`) {
					t.Errorf("%s: neither made nor told why", name[1])
				}
			}
		}
		return out
	}

	pages := together("/users/import", url.Values{"access": {"invite"}, "create_client": {"on"}, "email_verified": {"on"}, "csv": {users}})
	made := madeIn(pages, `href="/users/`)
	withClient := madeIn(pages, `href="/clients/`)
	all, err := e.svc.Store.ListUsers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, u := range all {
		if !strings.HasPrefix(u.Username, "u") {
			continue
		}
		found++
		ids, _ := e.svc.Store.UserGroupIDs(ctx, u.ID)
		cs, err := e.svc.Store.ListClients(ctx, store.ClientScope{OwnerID: u.ID})
		if err != nil || len(cs) != withClient[u.Username] || len(ids) != 1 || ids[0] != g.ID || made[u.Username] != 1 {
			t.Errorf("%s: %d clients (told of %d), groups %v, told of %d times, %v", u.Username, len(cs), withClient[u.Username], ids, made[u.Username], err)
		}
		if k := e.auditCount("user.created", u.Username); k != 1 {
			t.Errorf("%s: %d entries", u.Username, k)
		}
	}
	if found != n || len(made) != n || len(withClient) != n {
		t.Errorf("%d accounts, told of %d, %d with clients", found, len(made), len(withClient))
	}

	// The name of a client need not be its own: an import that began before
	// the other one had made its clients makes them again, each with its own
	// address, and says so.
	pages = together("/clients/import", url.Values{"csv": {clients}})
	made = madeIn(pages, `href="/clients/`)
	for _, p := range pages {
		t.Logf("made here: %d", len(madeIn([]string{p}, `href="/clients/`)))
	}
	cs, err := e.svc.Store.ListClients(ctx, store.ClientScope{All: true})
	if err != nil {
		t.Fatal(err)
	}
	addrs, inDB := map[string]string{}, map[string]int{}
	for _, c := range cs {
		for _, a := range c.Addresses {
			if other, ok := addrs[a]; ok {
				t.Errorf("%s and %s have %s", other, c.Name, a)
			}
			addrs[a] = c.Name
		}
		if strings.HasPrefix(c.Name, "pc") {
			inDB[c.Name]++
		}
	}
	if len(inDB) != n {
		t.Errorf("%d clients", len(inDB))
	}
	for name, k := range inDB {
		if made[name] != k || e.auditCount("client.created", name) != k {
			t.Errorf("%s: %d of them, told of %d, %d entries", name, k, made[name], e.auditCount("client.created", name))
		}
	}
}

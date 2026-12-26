package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// connection records that c was connected from address, ago before now and
// for a minute, and moved rx bytes on that day.
func (e *env) connection(c *store.Client, address string, ago time.Duration, rx int64) {
	e.t.Helper()
	at := time.Now().Add(-ago).Unix()
	if err := e.svc.Store.BeginHistory(context.Background(), time.Now().AddDate(0, 0, -60).Unix()); err != nil {
		e.t.Fatal(err)
	}
	b := &store.HistoryBatch{
		New: []*store.Connection{{ClientID: c.ID, OwnerID: c.OwnerID, LocationID: store.MainLocation, Address: address, Network: address,
			StartedAt: at - 60, LastSeen: at, RxBytes: rx}},
		Usage:    []store.Usage{{ClientID: c.ID, OwnerID: c.OwnerID, LocationID: store.MainLocation, Day: at / 86400, RxBytes: rx}},
		Activity: []store.Activity{{ClientID: c.ID, OwnerID: c.OwnerID, LocationID: store.MainLocation, LastSeen: at}},
	}
	if err := e.svc.Store.SaveHistory(context.Background(), b); err != nil {
		e.t.Fatal(err)
	}
}

// When a client was last connected for the owner before is not shown to the
// one it has now.
func TestLastConnectedOwner(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.user("alice", "user"), e.user("bob", "user")
	c := e.client("phone", "", bob.ID)
	was := *c
	was.OwnerID = alice.ID
	e.connection(&was, "192.0.2.3", 40*24*time.Hour, 4000)
	storetest.Exec(t, e.svc.Store, "UPDATE clients SET created_at = 1")
	last := regexp.MustCompile(`(?s)Last connected</span><b>(.*?)</b>`)
	shown := func(who string) string {
		t.Helper()
		m := last.FindStringSubmatch(e.login(who).get("/clients/" + c.ID).Body)
		if m == nil {
			t.Fatal("not on the page")
		}
		return m[1]
	}
	if got := shown("bob"); got != "Never" && got != "never" {
		t.Errorf("the new owner sees %q", got)
	}
	if got := shown("admin"); !strings.Contains(got, "40") {
		t.Errorf("the administrator sees %q", got)
	}
}

// Everyone sees the history of the clients they may view, and of a client
// they own only what happened since it is theirs.
func TestActivityScope(t *testing.T) {
	e := newEnv(t)
	staff, other := e.group("staff"), e.group("other")
	alice, bob := e.user("alice", rbac.RoleUser), e.user("bob", rbac.RoleUser)
	e.user("op", rbac.RoleOperator, "staff")
	e.user("viewer", rbac.RoleViewer, "other")
	a, b := e.client("laptop", staff.ID, alice.ID), e.client("phone", other.ID, bob.ID)
	e.connection(a, "192.0.2.1", time.Hour, 1000)
	e.connection(b, "192.0.2.2", 2*time.Hour, 2000)
	// The phone was alice's before.
	was := *b
	was.OwnerID = alice.ID
	e.connection(&was, "192.0.2.3", 3*time.Hour, 4000)

	sees := map[string][]string{
		"admin": {"192.0.2.1", "192.0.2.2", "192.0.2.3"}, "op": {"192.0.2.1"}, "viewer": {"192.0.2.2", "192.0.2.3"},
		"alice": {"192.0.2.1"}, "bob": {"192.0.2.2"},
	}
	for name, want := range sees {
		br := e.login(name)
		contains := func(what, body string, want ...string) {
			t.Helper()
			for _, addr := range sees["admin"] {
				has := false
				for _, w := range want {
					has = has || w == addr
				}
				if strings.Contains(body, addr) != has {
					t.Errorf("%s, %s: %s shown: %t", name, what, addr, !has)
				}
			}
		}
		contains("activity", br.get("/activity").Body, want...)
		contains("filter", br.get("/activity?q=192.0.2").Body, want...)
		usage := br.get("/activity?tab=usage").Body
		if strings.Contains(usage, a.ID) != (name != "viewer" && name != "bob") || strings.Contains(usage, b.ID) != (name != "op" && name != "alice") {
			t.Errorf("%s: usage of the wrong clients", name)
		}
		for _, c := range []*store.Client{a, b} {
			mine := c == a && name != "viewer" && name != "bob" || c == b && name != "op" && name != "alice"
			for _, path := range []string{"/activity?client=" + c.ID, "/clients/" + c.ID, "/clients/" + c.ID + "/usage.json"} {
				if r := br.get(path); (r.StatusCode == http.StatusOK) != mine || (!mine && r.StatusCode != http.StatusNotFound) {
					t.Errorf("%s: %s: %d", name, path, r.StatusCode)
				}
			}
		}
	}
	// What bob's phone moved while it was alice's is not his to see.
	for name, want := range map[string]int64{"bob": 2000, "admin": 6000} {
		var u struct {
			Days []struct{ Rx int64 }
		}
		if err := json.Unmarshal([]byte(e.login(name).get("/clients/"+b.ID+"/usage.json").Body), &u); err != nil {
			t.Fatal(err)
		}
		var sum int64
		for _, d := range u.Days {
			sum += d.Rx
		}
		if sum != want || len(u.Days) != usageChartDays {
			t.Errorf("%s: %d bytes on %d days", name, sum, len(u.Days))
		}
	}
	if r := e.anon().get("/activity"); r.StatusCode != http.StatusSeeOther {
		t.Error("signed out:", r.StatusCode)
	}
}

func TestActivityFilters(t *testing.T) {
	e := newEnv(t)
	a := e.client("laptop", "", "")
	idle, never, off := e.client("idle", "", ""), e.client("never", "", ""), e.client("off", "", "")
	if err := e.svc.Store.SetClientEnabled(context.Background(), off, false); err != nil {
		t.Fatal(err)
	}
	e.connection(a, "192.0.2.1", 0, 5<<20)
	e.connection(a, "198.51.100.1", 49*time.Hour, 0)
	e.connection(idle, "192.0.2.2", 40*24*time.Hour, 3<<20)
	admin := e.login("admin")
	list := func(q url.Values) string { return admin.get("/activity?" + q.Encode()).Body }

	if body := list(nil); !strings.Contains(body, "New network") || strings.Count(body, "status.") != 0 {
		t.Error("the new network is not marked")
	}
	if body := list(url.Values{"new": {"1"}}); strings.Contains(body, "192.0.2.1<") || !strings.Contains(body, "198.51.100.1") {
		t.Error("new networks only")
	}
	if body := list(url.Values{"q": {"LAPT"}}); !strings.Contains(body, "192.0.2.1<") || strings.Contains(body, "192.0.2.2<") {
		t.Error("search by name")
	}
	if body := list(url.Values{"q": {"%"}}); strings.Contains(body, "192.0.2") {
		t.Error("% is not taken literally")
	}
	day := time.Now().UTC().AddDate(0, 0, -30).Format(time.DateOnly)
	if body := list(url.Values{"to": {day}}); strings.Contains(body, "192.0.2.1<") || !strings.Contains(body, "192.0.2.2<") {
		t.Error("until a day")
	}
	if body := list(url.Values{"from": {day}}); !strings.Contains(body, "192.0.2.1<") || strings.Contains(body, "192.0.2.2<") {
		t.Error("from a day")
	}
	if body := list(url.Values{"tab": {"usage"}}); !strings.Contains(body, "5.0 MiB") {
		t.Error("the usage of this month")
	}
	month := time.Now().UTC().AddDate(0, 0, -40).Format("2006-01")
	if body := list(url.Values{"tab": {"usage"}, "month": {month}}); !strings.Contains(body, "3.0 MiB") || strings.Contains(body, "5.0 MiB") {
		t.Error("the usage of " + month)
	}

	// Clients are unused since they were made, or since the history began.
	if body := list(url.Values{"tab": {"unused"}}); strings.Contains(body, never.ID) || strings.Contains(body, idle.ID) {
		t.Error("clients made just now are unused")
	}
	storetest.Exec(t, e.svc.Store, `UPDATE clients SET created_at = 1`)
	for days, want := range map[string][2]bool{"30": {true, true}, "60": {false, true}, "31": {true, true}} {
		body := list(url.Values{"tab": {"unused"}, "days": {days}})
		if strings.Contains(body, idle.ID) != want[0] || strings.Contains(body, never.ID) != want[1] || strings.Contains(body, a.ID) || strings.Contains(body, off.ID) {
			t.Errorf("unused for %s days", days)
		}
	}

	// Turned off, no page shows any.
	if _, _, err := e.svc.UpdateSettings(context.Background(), func(s *core.Settings) error { s.HistoryDays = 0; return nil }); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/activity", "/activity?tab=usage", "/activity?client=" + a.ID, "/clients/" + a.ID} {
		if r := admin.get(path); r.StatusCode != http.StatusOK || strings.Contains(r.Body, "192.0.2.1") || strings.Contains(r.Body, "usage-chart") {
			t.Errorf("%s while it is off: %d", path, r.StatusCode)
		}
	}
}

// A month of which the first days are not kept any more is not shown as if it
// were whole.
func TestActivityMonthNotWhole(t *testing.T) {
	e := newEnv(t)
	c := e.client("phone", "", "")
	now := time.Now().UTC()
	b := e.login("admin")
	short := func(month string) string {
		body := b.get("/activity?tab=usage&month=" + month).Body
		m := regexp.MustCompile(`<div class="alert alert-info">([^<]*)</div>`).FindStringSubmatch(body)
		if !strings.Contains(body, `value="`+month+`" selected`) || len(m) == 0 {
			return ""
		}
		return m[1]
	}
	whole := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	if got := short(whole.Format("2006-01")); got != "" {
		t.Errorf("this month, with 90 days kept: %q", got)
	}
	kept := now.AddDate(0, 0, -90)
	if got := short(kept.Format("2006-01")); kept.Day() > 1 && !strings.Contains(got, "from "+kept.Format(time.DateOnly)+" on") || kept.Day() == 1 && got != "" {
		t.Errorf("the first month, with 90 days kept: %q", got)
	}
	if _, _, err := e.svc.UpdateSettings(context.Background(), func(s *core.Settings) error { s.HistoryDays = 1; return nil }); err != nil {
		t.Fatal(err)
	}
	if got := short(whole.Format("2006-01")); (got != "") != (now.Day() > 2) {
		t.Errorf("this month, with 1 day kept: %q", got)
	}
	if got := strings.Contains(b.get("/clients/"+c.ID).Body, "Of this month, only the days from "); got != (now.Day() > 2) {
		t.Errorf("the client's page says so: %t", got)
	}
}

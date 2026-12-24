package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// moved records that c moved n bytes today.
func (e *env) moved(c *store.Client, mark, n int64) {
	e.t.Helper()
	if err := e.svc.Store.SaveHistory(context.Background(), &store.HistoryBatch{Mark: 1<<40 + mark, Usage: []store.Usage{{ClientID: c.ID, OwnerID: c.OwnerID, LocationID: store.MainLocation, Day: time.Now().Unix() / 86400, RxBytes: n}}}); err != nil {
		e.t.Fatal(err)
	}
}

func limitValues(prefix string, kv ...string) url.Values {
	v := url.Values{prefix + "_period": {store.PeriodMonth}, prefix + "_action": {store.ActionCut}}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Set(prefix+"_"+kv[i], kv[i+1])
	}
	return v
}

func merged(vs ...url.Values) url.Values {
	out := url.Values{}
	for _, v := range vs {
		for k, x := range v {
			out[k] = x
		}
	}
	return out
}

func TestParseBandwidth(t *testing.T) {
	for _, tt := range []struct {
		v    url.Values
		want store.Bandwidth
		ok   bool
	}{
		{limitValues("x"), store.Bandwidth{}, true},
		{limitValues("x", "data", " 1.5 ", "action", store.ActionSlow, "slow", "0.5", "down", "100", "up", "0"),
			store.Bandwidth{Bytes: 3 << 29, Period: store.PeriodMonth, Action: store.ActionSlow, Slow: 500, Down: 100000}, true},
		// Its fields are hidden from what is saved when they do not apply.
		{limitValues("x", "slow", "5", "data", "2"), store.Bandwidth{Bytes: 2 << 30, Period: store.PeriodMonth, Action: store.ActionCut}, true},
		{limitValues("x", "slow", "5"), store.Bandwidth{}, true},
		{limitValues("x", "data", "-1"), store.Bandwidth{Bytes: -1, Period: store.PeriodMonth, Action: store.ActionCut}, false},
		{limitValues("x", "data", "nan"), store.Bandwidth{Bytes: -1, Period: store.PeriodMonth, Action: store.ActionCut}, false},
		{limitValues("x", "data", "inf"), store.Bandwidth{Bytes: -1, Period: store.PeriodMonth, Action: store.ActionCut}, false},
		{limitValues("x", "data", "1e400"), store.Bandwidth{Bytes: -1, Period: store.PeriodMonth, Action: store.ActionCut}, false},
		{limitValues("x", "up", "ten"), store.Bandwidth{Up: -1}, false},
		// Too little to be anything is not taken for no limit.
		{limitValues("x", "down", "0.0001"), store.Bandwidth{Down: -1}, false},
		{limitValues("x", "down", "10001"), store.Bandwidth{Down: -1}, false},
	} {
		r := &http.Request{Method: http.MethodPost, PostForm: tt.v, Form: tt.v}
		got := parseBandwidth(r, "x")
		if got != tt.want || got.Valid() != tt.ok {
			t.Errorf("%v: %+v (valid %t), want %+v", tt.v, got, got.Valid(), tt.want)
		}
	}
}

// Only administrators set limits, and only an owner and those who manage the
// accounts see what all of the owner's clients moved.
func TestBandwidthAccess(t *testing.T) {
	e := newEnv(t)
	staff := e.group("staff")
	e.group("other")
	bob := e.user("bob", rbac.RoleUser)
	e.user("carol", rbac.RoleUser)
	e.user("op", rbac.RoleOperator, "staff")
	e.user("away", rbac.RoleOperator, "other")
	e.user("viewer", rbac.RoleViewer, "staff")
	laptop := e.client("laptop", staff.ID, bob.ID)
	as := map[string]*browser{}
	for _, name := range []string{"admin", "op", "away", "viewer", "bob", "carol"} {
		as[name] = e.login(name)
	}
	admin, op := as["admin"], as["op"]

	own := merged(limitValues("bandwidth", "data", "1"), url.Values{"bandwidth_own": {"on"}})
	form := func(more ...url.Values) url.Values {
		c := e.reload(laptop)
		return merged(append([]url.Values{{"name": {c.Name}, "enabled": {"on"}, "group_id": {c.GroupID}, "owner_id": {c.OwnerID}}}, more...)...)
	}
	if strings.Contains(op.get("/clients/"+laptop.ID+"/edit").Body, `name="bandwidth_`) || !strings.Contains(admin.get("/clients/"+laptop.ID+"/edit").Body, `name="bandwidth_own"`) {
		t.Error("limits are not for administrators only")
	}
	if r := op.saveClient(laptop.ID, form(own)); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if b := e.reload(laptop).Bandwidth; b.Set {
		t.Errorf("an operator set %v", b)
	}
	if r := admin.saveClient(laptop.ID, form(own)); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	want := store.OwnBandwidth{Set: true, Bandwidth: store.Bandwidth{Bytes: 1 << 30, Period: store.PeriodMonth, Action: store.ActionCut}}
	if b := e.reload(laptop).Bandwidth; b != want {
		t.Errorf("saved as %v", b)
	}
	if d := lastAudit(t, e, "client.updated").Details; !strings.Contains(d, "Bandwidth: as the groups -> 1 GiB per month and then cut off") {
		t.Error(d)
	}
	// An operator's save leaves it as it is, and so does its owner's.
	for _, b := range []*browser{op, as["bob"]} {
		if r := b.saveClient(laptop.ID, form()); r.StatusCode != http.StatusSeeOther {
			t.Fatal(r.StatusCode)
		}
	}
	if b := e.reload(laptop).Bandwidth; b != want {
		t.Errorf("then it is %v", b)
	}
	if r := op.post("/clients", merged(own, url.Values{"name": {"new"}, "enabled": {"on"}, "group_id": {staff.ID}})); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if b := e.clientsByName(t)["new"].Bandwidth; b.Set {
		t.Errorf("an operator made one with %v", b)
	}

	// The user.
	if r := admin.saveUser(bob.ID, merged(userValues(bob), url.Values{"bandwidth_own": {"on"}}, limitValues("bandwidth", "data", "2", "action", store.ActionSlow, "slow", "1", "up", "50"))); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if d := lastAudit(t, e, "user.updated").Details; !strings.Contains(d, "as the groups -> 2 GiB per month and then slowed down to 1 Mbit/s, upload 50 Mbit/s") {
		t.Error(d)
	}
	e.moved(laptop, 1, 512<<20)
	total := "All clients of bob"
	for name, sees := range map[string]bool{"admin": true, "bob": true, "op": false, "viewer": false} {
		body := as[name].get("/clients/" + laptop.ID).Body
		if !strings.Contains(body, "512.0 MiB") || !strings.Contains(body, "This client") {
			t.Errorf("%s does not see what the client moved", name)
		}
		if strings.Contains(body, total) != sees {
			t.Errorf("%s sees what the owner's clients moved: %t", name, !sees)
		}
		if strings.Contains(body, "reset_data") != (name == "admin") {
			t.Errorf("%s: the reset is offered, or not to an administrator", name)
		}
	}
	for _, name := range []string{"op", "viewer", "bob", "carol", "away"} {
		b := as[name]
		if r := b.post("/clients/"+laptop.ID+"/bandwidth", url.Values{}); r.StatusCode != http.StatusForbidden {
			t.Errorf("%s resets a client: %d", name, r.StatusCode)
		}
		if r := b.post("/users/"+bob.ID+"/action", url.Values{"action": {"reset_data"}}); r.StatusCode != http.StatusForbidden {
			t.Errorf("%s resets a user: %d", name, r.StatusCode)
		}
	}
	for _, name := range []string{"carol", "away"} {
		if r := as[name].get("/clients/" + laptop.ID); r.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", name, r.StatusCode)
		}
	}
	if body := as["bob"].get("/profile").Body; !strings.Contains(body, total) || !strings.Contains(body, "512.0 MiB") || strings.Contains(body, "reset_data") {
		t.Error("bob's profile does not show what they moved")
	}
	if body := as["carol"].get("/profile").Body; strings.Contains(body, "512.0 MiB") {
		t.Error("carol sees it too")
	}
	if r := admin.post("/clients/missing/bandwidth", url.Values{}); r.StatusCode != http.StatusNotFound {
		t.Error(r.StatusCode)
	}
	if r := admin.post("/clients/"+laptop.ID+"/bandwidth", url.Values{"csrf_token": {"wrong"}}); r.StatusCode != http.StatusForbidden {
		t.Error(r.StatusCode)
	}

	// Whoever gets the client is not told how much was moved before, but
	// those who manage it are.
	cur := e.reload(laptop)
	carol, err := e.svc.Store.GetUserByUsername(context.Background(), "carol")
	if err != nil {
		t.Fatal(err)
	}
	for _, to := range []string{carol.ID, bob.ID} {
		version := store.ClientVersion(cur, nil)
		cur.OwnerID = to
		if err := e.svc.Store.UpdateClient(context.Background(), cur, version); err != nil {
			t.Fatal(err)
		}
		for name, sees := range map[string]bool{"admin": true, "op": true, "carol": false, "bob": false} {
			if to == carol.ID && name == "bob" || to == bob.ID && name == "carol" {
				continue
			}
			body := as[name].get("/clients/" + laptop.ID).Body
			own, _, _ := strings.Cut(body, "All clients of ")
			if strings.Contains(own, "512.0 MiB") != sees || strings.Contains(own, "Up to 1.0 GiB") == sees {
				t.Errorf("%s sees what was moved: %t", name, !sees)
			}
		}
	}
	// Also with a new key, for which there is nothing from before.
	if owner := e.login("bob"); owner.post("/clients/"+laptop.ID+"/keys", url.Values{"action": {"generate"}}).StatusCode != http.StatusSeeOther || e.reload(laptop).HandedAt != 0 {
		t.Fatal("no new key")
	} else if body := owner.get("/clients/" + laptop.ID).Body; !strings.Contains(body, "Up to 1.0 GiB") {
		t.Error("the owner sees what was moved before")
	}
	storetest.Exec(t, e.svc.Store, "UPDATE clients SET owned_from = 0")

	// The data is used up.
	e.moved(laptop, 2, 512<<20)
	if body := op.get("/clients?status=data_used").Body; !strings.Contains(body, "laptop") || strings.Contains(body, ">new<") || !strings.Contains(body, "badge-warn") {
		t.Error("not listed as out of data")
	}
	if body := op.get("/clients?status=enabled").Body; !strings.Contains(body, "laptop") {
		t.Error("no longer listed as enabled")
	}
	if body := op.get("/clients/" + laptop.ID).Body; !strings.Contains(body, "until") {
		t.Error("the page does not say until when")
	}
	if r := admin.post("/clients/"+laptop.ID+"/bandwidth", url.Values{}); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if d := lastAudit(t, e, "client.data_reset").Details; !strings.Contains(d, "1073741824 bytes on this day") {
		t.Error(d)
	}
	if body := op.get("/clients?status=data_used").Body; strings.Contains(body, "laptop") {
		t.Error("still out of data")
	}
	if r := admin.post("/users/"+bob.ID+"/action", url.Values{"action": {"reset_data"}}); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if a := lastAudit(t, e, "user.data_reset"); a.Target != "bob" {
		t.Error(a)
	}
}

func TestGroupBandwidth(t *testing.T) {
	e := newEnv(t)
	g := e.group("staff")
	admin := e.login("admin")
	save := func(path, page string, vs ...url.Values) result {
		v := merged(append(vs, url.Values{"name": {"staff"}, "client_quota": {""}, "shown": {admin.shown(page)}})...)
		return admin.post(path, v)
	}
	path := "/groups/" + g.ID
	clients, members := limitValues("client", "down", "20"), limitValues("member", "data", "0.5", "period", store.PeriodDay)
	if r := save(path, path, clients, members); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode, r.Body)
	}
	a := e.access(g.ID)
	if a.ClientBandwidth != (store.Bandwidth{Down: 20000}) || a.MemberBandwidth != (store.Bandwidth{Bytes: 1 << 29, Period: store.PeriodDay, Action: store.ActionCut}) {
		t.Errorf("%+v", a)
	}
	if d := lastAudit(t, e, "group.updated").Details; !strings.Contains(d, "each client: no limit -> download 20 Mbit/s") || !strings.Contains(d, "each user: no limit -> 0.5 GiB per day and then cut off") {
		t.Error(d)
	}
	body := admin.get(path).Body
	for _, s := range []string{`name="client_down" min="0" step="any" value="20"`, `name="member_data" min="0" step="any" value="0.5"`, `<option value="day" selected>`} {
		if !strings.Contains(body, s) {
			t.Errorf("%s is not shown", s)
		}
	}
	// Mistakes are named, and nothing is saved.
	for _, bad := range []url.Values{limitValues("client", "up", "0.01"), limitValues("client", "data", "-3"), limitValues("client", "data", "3", "period", "year"), limitValues("client", "data", "3", "action", store.ActionSlow)} {
		if r := save(path, path, bad, members); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "alert") {
			t.Errorf("%v: %d", bad, r.StatusCode)
		}
	}
	if got := e.access(g.ID); got.ClientBandwidth != a.ClientBandwidth {
		t.Errorf("%+v", got)
	}

	// Those without a group.
	if r := save("/resources/no-group", "/resources", limitValues("client", "up", "3")); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode, r.Body)
	}
	if got := e.access("").ClientBandwidth; got != (store.Bandwidth{Up: 3000}) {
		t.Errorf("%+v", got)
	}

	// The history that counts cannot be turned off now.
	form := settingsForm(t, admin)
	form.Set("history_days", "0")
	if r := admin.saveSettings("/settings", form); r.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(r.Body, "history") {
		t.Error("turned off", r.StatusCode)
	}
	if set, err := e.svc.Settings(context.Background()); err != nil || set.HistoryDays == 0 {
		t.Error("turned off", err)
	}
}

// An operator can make clients for someone, which count for that user's
// limit: who used it up is written down, and shown.
func TestDataUsedBy(t *testing.T) {
	e := newEnv(t)
	staff, board := e.group("staff"), e.group("board")
	bob := e.user("bob", rbac.RoleUser, "staff", "board")
	e.user("op", rbac.RoleOperator, "staff")
	laptop := e.client("bobs-laptop", board.ID, bob.ID)
	admin, op, owner := e.login("admin"), e.login("op"), e.login("bob")
	if r := admin.saveUser(bob.ID, merged(userValues(bob, "groups", staff.ID), url.Values{"groups": {staff.ID, board.ID}, "bandwidth_own": {"on"}}, limitValues("bandwidth", "data", "1"))); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	if r := op.post("/clients", url.Values{"name": {"spare"}, "enabled": {"on"}, "group_id": {staff.ID}, "owner_id": {bob.ID}}); r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode)
	}
	spare := e.clientsByName(t)["spare"]
	e.moved(laptop, 1, 10<<20)
	e.moved(spare, 2, 2<<30)
	page := admin.get("/users/" + bob.ID).Body
	first, second := strings.Index(page, `<a href="/clients/`+spare.ID+`">spare</a> (2.0 GiB)`), strings.Index(page, `<a href="/clients/`+laptop.ID+`">bobs-laptop</a> (10.0 MiB)`)
	if first < 0 || second < first {
		t.Errorf("the user's page does not say which clients moved it: %d %d", first, second)
	}
	if body := owner.get("/profile").Body; !strings.Contains(body, "spare (2.0 GiB)") || !strings.Contains(body, "bobs-laptop (10.0 MiB)") {
		t.Error("nor does the profile")
	}
	if strings.Contains(op.get("/clients/"+spare.ID).Body, "bobs-laptop") {
		t.Error("the operator sees a client of another group")
	}
	run, stop := context.WithTimeout(context.Background(), 14*time.Second)
	defer stop()
	go e.svc.RunBackground(run)
	for run.Err() == nil && lastAudit(t, e, "user.data_used") == nil {
		time.Sleep(100 * time.Millisecond)
	}
	if a := lastAudit(t, e, "user.data_used"); a == nil || !strings.Contains(a.Details, `; bytes by client: "spare" 2147483648, "bobs-laptop" 10485760`) {
		t.Errorf("%+v", a)
	}

	// What was moved for someone else is not shown to who has the client now.
	carol := e.user("carol", rbac.RoleUser)
	cur := e.reload(spare)
	version := store.ClientVersion(cur, nil)
	cur.OwnerID = carol.ID
	if err := e.svc.Store.UpdateClient(context.Background(), cur, version); err != nil {
		t.Fatal(err)
	}
	if body := owner.get("/profile").Body; strings.Contains(body, "spare") || !strings.Contains(body, "bobs-laptop (10.0 MiB)") {
		t.Error("the profile names a client of someone else")
	}
	if body := e.login("carol").get("/profile").Body; strings.Contains(body, "2.0 GiB") {
		t.Error("the new owner sees what it moved before")
	}
}

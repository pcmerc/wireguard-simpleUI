package web

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// signInEvery makes the clients of the group id ("" for those without one)
// need a sign-in every hours.
func (e *env) signInEvery(id string, hours int64) {
	e.t.Helper()
	ctx := context.Background()
	cur, err := e.svc.Store.GroupAccess(ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	want := cur
	want.SignInHours = hours
	if _, _, err := e.svc.Store.UpdateGroupAccess(ctx, id, cur, want); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) locked(c *store.Client) bool {
	e.t.Helper()
	a, err := e.svc.Store.ReadAccess(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	return a.Locked(e.reload(c), time.Now())
}

func unlockForm(c *store.Client) url.Values {
	return url.Values{"client": {c.ID}, "action": {"unlock"}}
}

func TestUnlockOwnClient(t *testing.T) {
	e := newEnv(t)
	staff := e.group("staff")
	bob := e.user("bob", rbac.RoleUser)
	e.signInEvery(staff.ID, 12)
	laptop, phone := e.client("laptop", staff.ID, bob.ID), e.client("phone", staff.ID, bob.ID)
	free := e.client("free", "", bob.ID)
	b := e.login("bob")

	for _, path := range []string{"/", "/unlock"} {
		body := b.get(path).Body
		if !strings.Contains(body, laptop.ID) || !strings.Contains(body, phone.ID) || strings.Contains(body, free.ID) {
			t.Errorf("%s does not list the clients that need a sign-in", path)
		}
	}
	if body := b.get("/clients/" + laptop.ID).Body; !strings.Contains(body, `action="/unlock"`) || !strings.Contains(body, "Locked") {
		t.Error("the client's page does not offer to unlock it")
	}
	if body := b.get("/clients?status=locked").Body; !strings.Contains(body, "laptop") || strings.Contains(body, "/clients/"+free.ID) {
		t.Error("the list does not find locked clients")
	}
	r := b.post("/unlock", unlockForm(laptop))
	if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/unlock?flash=flash.client_unlocked" {
		t.Fatal(r.StatusCode, r.Header.Get("Location"))
	}
	if e.locked(laptop) || !e.locked(phone) {
		t.Fatal("not just the laptop is unlocked")
	}
	if n := e.auditCount("client.unlocked", "laptop"); n != 1 {
		t.Errorf("%d audit entries", n)
	}
	if body := b.get("/clients/" + laptop.ID).Body; !strings.Contains(body, `value="lock"`) || !strings.Contains(body, "Unlocked") {
		t.Error("the client's page does not show it as unlocked")
	}
	v := url.Values{"client": {laptop.ID}, "action": {"lock"}, "from": {"client"}}
	if r := b.post("/unlock", v); r.Header.Get("Location") != "/clients/"+laptop.ID+"?flash=flash.client_locked" || !e.locked(laptop) {
		t.Error(r.StatusCode, r.Header.Get("Location"))
	}
	if n := e.auditCount("client.locked", "laptop"); n != 1 {
		t.Errorf("%d audit entries", n)
	}
	// One that needs no sign-in, or is disabled.
	if r := b.post("/unlock", unlockForm(free)); r.Header.Get("Location") != "/unlock?flash=flash.unlock_not_needed" {
		t.Error(r.Header.Get("Location"))
	}
	if err := e.svc.Store.SetClientEnabled(context.Background(), phone, false); err != nil {
		t.Fatal(err)
	}
	if r := b.post("/unlock", unlockForm(phone)); r.Header.Get("Location") != "/unlock?flash=flash.err_unlock_off" || !e.locked(phone) {
		t.Error(r.Header.Get("Location"))
	}
}

// Nobody unlocks or locks a client but its owner, and nobody learns that a
// client they cannot see exists.
func TestUnlockOnlyByOwner(t *testing.T) {
	e := newEnv(t)
	e.svc.Cfg.BaseURL = testBaseURL
	staff := e.group("staff")
	bob := e.user("bob", rbac.RoleUser)
	e.user("eve", rbac.RoleUser)
	e.user("op", rbac.RoleOperator, "staff")
	e.user("viewer", rbac.RoleViewer, "staff")
	e.signInEvery(staff.ID, 12)
	c, unowned := e.client("laptop", staff.ID, bob.ID), e.client("unowned", staff.ID, "")
	for _, name := range []string{"admin", "op", "viewer", "eve"} {
		b := e.login(name)
		for _, id := range []string{c.ID, unowned.ID, "missing", ""} {
			for _, action := range []string{"unlock", "lock"} {
				if r := b.post("/unlock", url.Values{"client": {id}, "action": {action}}); r.StatusCode != http.StatusNotFound {
					t.Errorf("%s: %s %q: %d", name, action, id, r.StatusCode)
				}
			}
		}
		if strings.Contains(b.get("/unlock").Body, c.ID) {
			t.Errorf("%s sees someone else's client", name)
		}
	}
	if r := e.anon().post("/unlock", unlockForm(c)); r.StatusCode == http.StatusOK || strings.Contains(r.Header.Get("Location"), "flash") {
		t.Error(r.StatusCode, r.Header.Get("Location"))
	}
	if r := e.anon().get("/unlock"); r.Header.Get("Location") != "/login?next=%2Funlock" {
		t.Error(r.Header.Get("Location"))
	}
	if !e.locked(c) || !e.locked(unowned) {
		t.Fatal("unlocked")
	}
	// The administrator is told who can, and that nobody can.
	a := e.login("admin")
	if body := a.get("/clients/" + c.ID).Body; !strings.Contains(body, testBaseURL+"/unlock") || strings.Contains(body, `action="/unlock"`) {
		t.Error("the page of someone else's client")
	}
	if body := a.get("/clients/" + unowned.ID).Body; !strings.Contains(body, "nobody can unlock it") {
		t.Error("the page of a client without an owner")
	}
	if body := a.get("/groups/" + staff.ID).Body; !strings.Contains(body, "nobody could unlock them: unowned.") {
		t.Error("the group's page does not name the client without an owner")
	}
}

// A session that is merely open unlocks nothing, one without the second
// step or before a forced password change neither.
func TestUnlockNeedsProof(t *testing.T) {
	e := newEnv(t)
	staff := e.group("staff")
	bob := e.user("bob", rbac.RoleUser)
	e.signInEvery(staff.ID, 12)
	c := e.client("laptop", staff.ID, bob.ID)
	b := e.sessionWithoutProof("bob")
	if r := b.post("/unlock", unlockForm(c)); r.Header.Get("Location") != "/reauth?next=%2Funlock" || !e.locked(c) {
		t.Fatal(r.Header.Get("Location"))
	}
	// Locking needs none.
	if r := b.post("/unlock", url.Values{"client": {c.ID}, "action": {"lock"}}); r.Header.Get("Location") != "/unlock?flash=flash.client_locked" {
		t.Error(r.Header.Get("Location"))
	}
	if r := b.post("/reauth", url.Values{"password": {testPassword}, "next": {"/unlock"}}); !strings.HasPrefix(r.Header.Get("Location"), "/unlock?") {
		t.Fatal(r.Header.Get("Location"))
	}
	if b.post("/unlock", unlockForm(c)); e.locked(c) {
		t.Fatal("still locked")
	}
	// The administrator requires a new password: it locks the client, and
	// it stays locked until the user has chosen one.
	if err := e.svc.Store.SetPassword(context.Background(), bob.ID, e.fresh("bob").PasswordHash, true, "", ""); err != nil {
		t.Fatal(err)
	}
	b = e.login("bob")
	if r := b.post("/unlock", unlockForm(c)); r.Header.Get("Location") != "/profile/password" || !e.locked(c) {
		t.Error(r.Header.Get("Location"))
	}
}

// Only administrators exempt a client, and others keep what is set.
func TestExemptFromSignIn(t *testing.T) {
	e := newEnv(t)
	staff := e.group("staff")
	e.user("op", rbac.RoleOperator, "staff")
	bob := e.user("bob", rbac.RoleUser)
	e.signInEvery(staff.ID, 12)
	e.signInEvery("", 12)
	c, own := e.client("server", staff.ID, ""), e.client("own", "", bob.ID)
	form := func(name string) url.Values {
		return url.Values{"name": {name}, "enabled": {"on"}, "group_id": {staff.ID}, "sign_in_exempt": {"on"}}
	}
	op, user, admin := e.login("op"), e.login("bob"), e.login("admin")
	if strings.Contains(op.get("/clients/"+c.ID+"/edit").Body, "sign_in_exempt") {
		t.Error("offered to an operator")
	}
	op.saveClient(c.ID, form("server"))
	user.saveClient(own.ID, form("own"))
	op.post("/clients", form("new"))
	user.post("/clients", form("new-own"))
	byName := e.clientsByName(t)
	for _, name := range []string{"server", "own", "new", "new-own"} {
		if x := byName[name]; x == nil || x.SignInExempt || !e.locked(x) {
			t.Errorf("%s: %+v", name, x)
		}
	}
	admin.saveClient(c.ID, form("server"))
	if x := e.reload(c); !x.SignInExempt || e.locked(c) {
		t.Fatal("not exempt")
	}
	if x := lastAudit(t, e, "client.updated"); !strings.Contains(x.Details, "SignInExempt: false -> true") {
		t.Errorf("audit %q", x.Details)
	}
	admin.post("/clients", form("new-server"))
	if x := lastAudit(t, e, "client.created"); !strings.Contains(x.Details, "works without a sign-in") {
		t.Errorf("audit %q", x.Details)
	}
	if !strings.Contains(admin.get("/clients/"+c.ID).Body, "exempt") {
		t.Error("the page does not say so")
	}
	without := func() url.Values {
		v := form("renamed")
		v.Del("sign_in_exempt")
		return v
	}
	op.saveClient(c.ID, without())
	if x := e.reload(c); x.Name != "renamed" || !x.SignInExempt {
		t.Error("an operator's save changed the exemption", x.Name, x.SignInExempt)
	}
	admin.saveClient(c.ID, without())
	if e.reload(c).SignInExempt {
		t.Error("still exempt")
	}
}

// The exemption is for the client's owner and group: whoever may not exempt a
// client ends it when they hand it on.
func TestExemptionEndsWithHandover(t *testing.T) {
	e := newEnv(t)
	staff, sales := e.group("staff"), e.group("sales")
	e.signInEvery(staff.ID, 12)
	e.signInEvery(sales.ID, 12)
	e.user("op", rbac.RoleOperator, "staff", "sales")
	bob := e.user("bob", rbac.RoleUser, "sales")
	op, admin := e.login("op"), e.login("admin")
	form := func(group, owner string) url.Values {
		return url.Values{"name": {"server"}, "enabled": {"on"}, "group_id": {group}, "owner_id": {owner}, "sign_in_exempt": {"on"}}
	}
	for name, to := range map[string]url.Values{"owner": form(staff.ID, bob.ID), "group": form(sales.ID, "")} {
		c := e.client(name, staff.ID, "")
		admin.saveClient(c.ID, form(staff.ID, ""))
		op.saveClient(c.ID, form(staff.ID, ""))
		if !e.reload(c).SignInExempt {
			t.Fatalf("%s: not exempt", name)
		}
		if r := op.saveClient(c.ID, to); r.StatusCode != http.StatusSeeOther {
			t.Fatalf("%s: %d", name, r.StatusCode)
		}
		if e.reload(c).SignInExempt || !e.locked(c) {
			t.Errorf("another %s: still exempt", name)
		}
		if x := lastAudit(t, e, "client.updated"); !strings.Contains(x.Details, "SignInExempt: true -> false") {
			t.Errorf("another %s: audit %q", name, x.Details)
		}
		// Administrators see the box, and decide.
		admin.saveClient(c.ID, form(staff.ID, ""))
		if admin.saveClient(c.ID, to); !e.reload(c).SignInExempt {
			t.Errorf("another %s: an administrator's tick is ignored", name)
		}
	}
}

func TestSignInHoursForms(t *testing.T) {
	e := newEnv(t)
	staff := e.group("staff")
	a := e.login("admin")
	for _, x := range []struct {
		on, hours string
		want      int64
		status    int
	}{
		{"on", "8", 8, http.StatusSeeOther},
		{"on", "", 8, http.StatusUnprocessableEntity},
		{"on", "0", 8, http.StatusUnprocessableEntity},
		{"on", "-1", 8, http.StatusUnprocessableEntity},
		{"on", "2161", 8, http.StatusUnprocessableEntity},
		{"on", "2160", 2160, http.StatusSeeOther},
		{"", "8", 0, http.StatusSeeOther},
	} {
		for id, path := range map[string]string{staff.ID: "/groups/" + staff.ID, "": "/resources/no-group"} {
			from := path
			if id == "" {
				from = "/resources"
			}
			v := url.Values{"name": {"staff"}, "shown": {a.shown(from)}, "sign_in": {x.on}, "sign_in_hours": {x.hours}}
			r := a.post(path, v)
			if got := e.access(id).SignInHours; r.StatusCode != x.status || got != x.want {
				t.Errorf("%s: %q %q: %d, %d hours", path, x.on, x.hours, r.StatusCode, got)
			}
		}
	}
	// Two administrators set different hours.
	for id, path := range map[string]string{staff.ID: "/groups/" + staff.ID, "": "/resources/no-group"} {
		from := path
		if id == "" {
			from = "/resources"
		}
		v := url.Values{"name": {"staff"}, "shown": {a.shown(from)}, "sign_in": {"on"}, "sign_in_hours": {"8"}}
		e.signInEvery(id, 4)
		if r := a.post(path, v); r.StatusCode != http.StatusUnprocessableEntity || e.access(id).SignInHours != 4 {
			t.Errorf("%s: %d, %d hours", path, r.StatusCode, e.access(id).SignInHours)
		}
	}
	entries, _, err := e.svc.Store.ListAudit(context.Background(), store.AuditFilter{}, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(entries, func(x *store.AuditEntry) bool {
		return x.Action == "group.updated" && strings.Contains(x.Details, "sign-in not needed -> sign-in every 8 h")
	}) {
		t.Error("the audit log does not say what changed")
	}
}

// The one-time link page says how to unlock the device.
func TestLinkPageSaysHowToUnlock(t *testing.T) {
	e := newEnv(t)
	e.svc.Cfg.BaseURL = testBaseURL
	staff := e.group("staff")
	c := e.client("laptop", staff.ID, "")
	link, err := e.svc.CreateOneTimeLink(context.Background(), c, false, e.users["admin"], "")
	if err != nil {
		t.Fatal(err)
	}
	token := link.Token
	hint := testBaseURL + "/unlock"
	if strings.Contains(e.anon().get("/l/"+token).Body, hint) {
		t.Error("said without a need")
	}
	e.signInEvery(staff.ID, 12)
	if !strings.Contains(e.anon().get("/l/"+token).Body, hint) {
		t.Error("not said")
	}
}

// Ending a user's sessions disconnects their clients, soon after the
// request that did it.
func TestLockDisconnects(t *testing.T) {
	e := newEnv(t)
	staff := e.group("staff")
	bob := e.user("bob", rbac.RoleUser)
	e.signInEvery(staff.ID, 12)
	c := e.client("laptop", staff.ID, bob.ID)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.svc.RunBackground(ctx)
	connected := func(want bool) bool {
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			peers, err := e.svc.Device.Peers(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if slices.ContainsFunc(peers, func(p wg.PeerStat) bool { return p.PublicKey == c.PublicKey }) == want {
				return true
			} else if time.Now().After(end) {
				return false
			}
		}
	}
	a := e.login("admin")
	for _, x := range []struct {
		what string
		end  func(b *browser)
	}{
		{"locked by the owner", func(b *browser) { b.post("/unlock", url.Values{"client": {c.ID}, "action": {"lock"}}) }},
		{"signed out everywhere else", func(b *browser) { b.post("/profile/sessions", url.Values{"all": {"1"}}) }},
		{"signed out by an administrator", func(*browser) {
			a.post("/users/"+bob.ID+"/action", url.Values{"action": {"revoke_sessions"}})
		}},
	} {
		b := e.login("bob")
		if b.post("/unlock", unlockForm(c)); !connected(true) {
			t.Fatalf("%s: not connected", x.what)
		}
		if x.end(b); !connected(false) {
			t.Errorf("%s: still connected", x.what)
		}
	}
}

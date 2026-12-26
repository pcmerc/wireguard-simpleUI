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

// A request that writes many times stops when its session or account is no
// longer what it was authorized with.
func TestSenderStops(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, b := e.group("a"), e.group("b")
	n := 0
	fresh := func(role string, groups ...string) (*store.User, *store.Session, *reqCtx) {
		n++
		u := e.user(role+string(rune('a'+n)), role, groups...)
		sess := &store.Session{IDHash: "s-" + u.Username, UserID: u.ID, CreatedAt: 1, LastSeen: 1, ExpiresAt: time.Now().Unix() + 3600}
		if err := e.svc.Store.CreateSession(ctx, sess, store.SessionFor{}); err != nil {
			t.Fatal(err)
		}
		rc := &reqCtx{ip: "198.51.100.9", session: sess, user: u}
		ids, err := e.svc.Store.UserGroupIDs(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		rc.subject, rc.away = e.srv.subjectOf(ctx, u, ids, rc)
		return u, sess, rc
	}
	same := func(rc *reqCtx) bool {
		t.Helper()
		ok, err := e.srv.sameSender(ctx, rc)
		if err != nil {
			t.Error(err)
		}
		return ok
	}
	set := func(q string) {
		t.Helper()
		storetest.Exec(t, e.svc.Store, q)
	}
	var u *store.User
	for _, role := range []string{rbac.RoleOperator, rbac.RoleViewer} {
		u, _, rc := fresh(role, "a", "b")
		if err := e.svc.Store.SetUserGroups(ctx, u.ID, []string{b.ID, a.ID}); err != nil || !same(rc) {
			t.Errorf("%s: stopped with the same groups: %v", role, err)
		}
		if err := e.svc.Store.SetUserGroups(ctx, u.ID, []string{a.ID}); err != nil || same(rc) {
			t.Errorf("%s: goes on without a group: %v", role, err)
		}
	}
	_, sess, rc := fresh(rbac.RoleOperator, "a")
	set("UPDATE sessions SET mfa_pending = TRUE WHERE id_hash = '" + sess.IDHash + "'")
	if same(rc) {
		t.Error("goes on before its second step")
	}
	_, sess, rc = fresh(rbac.RoleOperator, "a")
	set("UPDATE sessions SET expires_at = 5 WHERE id_hash = '" + sess.IDHash + "'")
	if same(rc) {
		t.Error("goes on with an expired session")
	}
	u, _, rc = fresh(rbac.RoleOperator, "a")
	set("UPDATE app_users SET disabled = TRUE WHERE id = '" + u.ID + "'")
	if same(rc) {
		t.Error("goes on with a disabled account")
	}
	u, _, rc = fresh(rbac.RoleOperator, "a")
	set("UPDATE app_users SET role = 'viewer' WHERE id = '" + u.ID + "'")
	if same(rc) {
		t.Error("goes on with another role")
	}
	_, sess, rc = fresh(rbac.RoleOperator, "a")
	if err := e.svc.Store.DeleteSession(ctx, sess.IDHash); err != nil || same(rc) {
		t.Error("goes on signed out")
	}
	if same(&reqCtx{user: u}) || same(&reqCtx{session: sess}) {
		t.Error("goes on without a session")
	}
}

// A client that moved to another group since an operator's request loaded it
// is left as it is.
func TestMovedClientLeft(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, b := e.group("a"), e.group("b")
	op := e.user("op", rbac.RoleOperator, "a")
	rc := &reqCtx{user: op, subject: rbac.Subject{UserID: op.ID, Role: op.Role, GroupIDs: []string{a.ID}}}
	r := httptestRequest()
	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, rc))
	c := e.client("c", a.ID, "")
	moved := e.reload(c)
	moved.GroupID = b.ID
	if err := e.save(moved); err != nil {
		t.Fatal(err)
	}
	changed, err := e.svc.SetClientsEnabled(ctx, []*store.Client{c}, false, mayOn(r, rbac.ClientsState))
	if len(changed) != 0 || err == nil || !e.reload(c).Enabled {
		t.Errorf("disabled: %v %v", changed, err)
	}
	gone, err := e.svc.DeleteClients(ctx, []*store.Client{c}, mayOn(r, rbac.ClientsDelete))
	if len(gone) != 0 || err == nil {
		t.Errorf("deleted: %v %v", gone, err)
	}
	e.reload(c)
}

// Links to a client whose owner's account is disabled are only made for one
// that is kept without its owner.
func TestLinkOfDisabledOwner(t *testing.T) {
	e := newEnv(t)
	bob := e.user("bob", rbac.RoleUser)
	c := e.client("c", "", bob.ID)
	b := e.login("admin")
	e.setDisabled("bob", true)
	link := func() bool {
		r := b.post("/clients/"+c.ID+"/otl", nil)
		return r.StatusCode == http.StatusOK && strings.Contains(r.Body, "/l/")
	}
	if link() {
		t.Error("made for one that is cut off")
	}
	k := e.reload(c)
	k.KeepWithoutOwner = true
	if err := e.save(k); err != nil {
		t.Fatal(err)
	}
	if !link() {
		t.Error("not made for one that is kept")
	}
}

// Who may write to the address of a client.
func TestWhoEmailsClient(t *testing.T) {
	e := newEnv(t)
	a := e.group("a")
	op, bob := e.user("op", rbac.RoleOperator, "a"), e.user("bob", rbac.RoleUser)
	as := func(u *store.User, groups ...string) *reqCtx {
		return &reqCtx{user: u, subject: rbac.Subject{UserID: u.ID, Role: u.Role, GroupIDs: groups}}
	}
	c := &store.Client{Email: "Bob@example.com", OwnerID: bob.ID}
	bob.Email = "bob@example.com"
	if e.srv.canEmailClient(as(bob), c) {
		t.Error("an address that is not confirmed")
	}
	bob.EmailVerified = true
	if !e.srv.canEmailClient(as(bob), c) {
		t.Error("not to the own address")
	}
	c.Email = "eve@example.com"
	if e.srv.canEmailClient(as(bob), c) {
		t.Error("somebody else's address")
	}
	if e.srv.canEmailClient(as(op, a.ID), c) {
		t.Error("an operator for a client outside of their groups")
	}
	c.GroupID = a.ID
	if !e.srv.canEmailClient(as(op, a.ID), c) || e.srv.canEmailClient(as(op, a.ID), &store.Client{GroupID: a.ID}) {
		t.Error("an operator")
	}
}

// Somebody unlocks only what is theirs, needs to be unlocked and can be.
func TestUnlockOnlyWhatCanBe(t *testing.T) {
	e := newEnv(t)
	g := e.group("g")
	bob, eve := e.user("bob", rbac.RoleUser), e.user("eve", rbac.RoleUser)
	mine, theirs, open, off := e.client("mine", g.ID, bob.ID), e.client("theirs", g.ID, eve.ID), e.client("open", "", bob.ID), e.client("off", g.ID, bob.ID)
	nobodys := e.client("nobodys", g.ID, "")
	e.signInEvery(g.ID, 1)
	off.Enabled = false
	if err := e.save(off); err != nil {
		t.Fatal(err)
	}
	b := e.login("bob")
	unlock := func(id string) string {
		r := b.post("/unlock", url.Values{"client": {id}})
		if r.StatusCode == http.StatusNotFound {
			return "404"
		}
		_, f, _ := strings.Cut(r.Header.Get("Location"), "flash=")
		return f
	}
	for what, c := range map[string]struct{ id, want string }{
		"mine": {mine.ID, "flash.client_unlocked"}, "theirs": {theirs.ID, "404"}, "nobody's": {nobodys.ID, "404"}, "none": {"x", "404"},
		"open": {open.ID, "flash.unlock_not_needed"}, "off": {off.ID, "flash.err_unlock_off"},
	} {
		if got := unlock(c.id); got != c.want {
			t.Errorf("%s: %q", what, got)
		}
	}
	if e.locked(mine) || !e.locked(theirs) || !e.locked(nobodys) {
		t.Error("the wrong ones")
	}
}

// Nobody ends a session of somebody else by its reference, nor the current one.
func TestEndSessionOwn(t *testing.T) {
	e := newEnv(t)
	bob := e.user("bob", rbac.RoleUser)
	e.user("eve", rbac.RoleUser)
	b, other, v := e.login("bob"), e.login("bob"), e.login("eve")
	_ = other
	for _, s := range e.sessions("bob") {
		if r := v.post("/profile/sessions", url.Values{"session": {sessionRef(s.IDHash)}}); r.StatusCode == http.StatusOK {
			t.Errorf("eve: %d", r.StatusCode)
		}
		b.post("/profile/sessions", url.Values{"session": {sessionRef(s.IDHash)}})
	}
	if n := len(e.sessions("bob")); n != 1 || b.get("/profile").StatusCode != http.StatusOK || v.get("/profile").StatusCode != http.StatusOK {
		t.Errorf("%d left", n)
	}
	_ = bob
}

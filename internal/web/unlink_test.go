package web

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
)

// Unlinking an account's SSO identities ends its sessions, but the
// administrator's own on their own account, and an unlink that fails says
// so.
func TestUnlinkSSOEndsSessions(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	jo := e.user("jo", rbac.RoleUser)
	link := func(u *store.User) {
		if err := e.svc.Store.LinkSSOIdentity(ctx, &store.SSOIdentity{Provider: "corp", Subject: "s-" + u.ID, UserID: u.ID}); err != nil {
			t.Fatal(err)
		}
	}
	unlink := func(b *browser, u *store.User) result {
		return b.post("/users/"+u.ID+"/action", url.Values{"action": {"unlink_sso"}})
	}
	admin := e.login("admin")

	link(jo)
	session := e.login("jo")
	undo := storetest.RefuseDeletes(t, e.svc.Store, "sso_identities")
	if r := unlink(admin, jo); r.StatusCode != http.StatusInternalServerError {
		t.Fatalf("an unlink that failed: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	undo()
	if ids, _ := e.svc.Store.ListSSOIdentities(ctx, jo.ID); len(ids) != 1 {
		t.Fatalf("%d identities after a failed unlink", len(ids))
	}
	if r := unlink(admin, jo); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("unlink: %d", r.StatusCode)
	}
	if ids, _ := e.svc.Store.ListSSOIdentities(ctx, jo.ID); len(ids) != 0 {
		t.Fatalf("%d identities after the unlink", len(ids))
	}
	if !signedOut(session) {
		t.Error("the account's session outlived the unlink")
	}

	other := e.login("admin")
	link(e.users["admin"])
	if r := unlink(admin, e.users["admin"]); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("own unlink: %d", r.StatusCode)
	}
	if signedOut(admin) {
		t.Error("the own unlink ended the session used")
	}
	if !signedOut(other) {
		t.Error("the own unlink left another session")
	}
}

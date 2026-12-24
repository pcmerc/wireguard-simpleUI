package rbac

import (
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

func TestMatrix(t *testing.T) {
	admin := Subject{UserID: "a", Role: RoleAdmin}
	op := Subject{UserID: "o", Role: RoleOperator, GroupIDs: []string{"g1"}}
	viewer := Subject{UserID: "v", Role: RoleViewer, GroupIDs: []string{"g1"}}
	user := Subject{UserID: "u", Role: RoleUser}
	unknown := Subject{UserID: "x", Role: "root"}

	for _, p := range []Permission{ClientsImport, UsersManage, GroupsManage, SettingsManage, AuditView, BackupDownload, LocationsManage, ResourcesManage} {
		if !admin.Can(p) || op.Can(p) || viewer.Can(p) || user.Can(p) || unknown.Can(p) {
			t.Errorf("only admins may %s", p)
		}
	}
	if !op.Can(ClientsNetwork) || !op.Can(ClientsState) || user.Can(ClientsNetwork) || user.Can(ClientsState) {
		t.Error("network/state permissions")
	}
	if viewer.Can(ClientsCreate) || viewer.Can(ClientsSecrets) || !viewer.Can(ClientsView) {
		t.Error("viewer permissions")
	}
	if unknown.Can(ClientsView) {
		t.Error("unknown role must have no permissions")
	}
}

func TestClientVisibility(t *testing.T) {
	inG1 := &store.Client{ID: "1", GroupID: "g1"}
	inG2 := &store.Client{ID: "2", GroupID: "g2"}
	ownedByU := &store.Client{ID: "3", OwnerID: "u", GroupID: "g2"}
	noOwner := &store.Client{ID: "4"}

	op := Subject{UserID: "o", Role: RoleOperator, GroupIDs: []string{"g1"}}
	viewer := Subject{UserID: "v", Role: RoleViewer, GroupIDs: []string{"g1"}}
	user := Subject{UserID: "u", Role: RoleUser, GroupIDs: []string{"g1"}}
	admin := Subject{UserID: "a", Role: RoleAdmin}

	check := func(s Subject, c *store.Client, want bool) {
		t.Helper()
		if got := s.CanSeeClient(c); got != want {
			t.Errorf("%s sees client %s = %v, want %v", s.Role, c.ID, got, want)
		}
	}
	check(admin, inG2, true)
	check(op, inG1, true)
	check(op, inG2, false)
	check(op, noOwner, false)
	check(viewer, inG1, true)
	check(viewer, ownedByU, false)
	// users only see their own clients, even inside their groups
	check(user, inG1, false)
	check(user, ownedByU, true)
	check(user, noOwner, false)

	if viewer.CanOnClient(ClientsEdit, inG1) {
		t.Error("viewer must not edit")
	}
	if !user.CanOnClient(ClientsSecrets, ownedByU) || user.CanOnClient(ClientsState, ownedByU) {
		t.Error("user own-client permissions")
	}
	// An operator who owns a client elsewhere has the rights of a user there.
	op.UserID = "u"
	for _, p := range []Permission{ClientsView, ClientsEdit, ClientsSecrets, ClientsNetwork, ClientsState} {
		if got, want := op.CanOnClient(p, ownedByU), user.CanOnClient(p, ownedByU); got != want {
			t.Errorf("operator, own client in another group, permission %v: %t, want %t", p, got, want)
		}
		if !op.CanOnClient(p, inG1) || op.CanOnClient(p, inG2) || !admin.CanOnClient(p, ownedByU) {
			t.Errorf("permission %v", p)
		}
	}
	if (Subject{}).CanSeeClient(inG1) {
		t.Error("anonymous subject")
	}
	if user.Scope().All || user.Scope().OwnerID != "u" || len(user.Scope().GroupIDs) != 0 {
		t.Error("user scope must be owner-only")
	}
	if (Subject{UserID: "x", Role: "bogus"}).Scope().OwnerID != "" {
		t.Error("unknown role scope must be empty")
	}
}

func TestAssignment(t *testing.T) {
	op := Subject{UserID: "o", Role: RoleOperator, GroupIDs: []string{"g1"}}
	if !op.CanAssignGroup("g1") || op.CanAssignGroup("g2") || op.CanAssignGroup("") {
		t.Error("operator group assignment")
	}
	if !op.CanAssignOwner("", nil) || !op.CanAssignOwner("o", nil) || !op.CanAssignOwner("x", []string{"g1"}) || op.CanAssignOwner("x", []string{"g2"}) {
		t.Error("operator owner assignment")
	}
	user := Subject{UserID: "u", Role: RoleUser}
	if user.CanAssignGroup("") || user.CanAssignOwner("u", nil) {
		t.Error("users must not assign")
	}
}

func TestEffectiveQuota(t *testing.T) {
	if EffectiveQuota(5, []int64{10}, 3) != 5 {
		t.Error("user quota wins")
	}
	if EffectiveQuota(-1, []int64{2, 7, -1}, 3) != 7 {
		t.Error("largest group quota")
	}
	if EffectiveQuota(-1, []int64{-1}, 3) != 3 {
		t.Error("global default")
	}
	if EffectiveQuota(0, nil, 3) != 0 {
		t.Error("zero user quota blocks creation")
	}
}

func TestRank(t *testing.T) {
	if !(Rank(RoleAdmin) > Rank(RoleOperator) && Rank(RoleOperator) > Rank(RoleViewer) && Rank(RoleViewer) > Rank(RoleUser)) {
		t.Error("rank order")
	}
	if ValidRole("root") || !ValidRole(RoleViewer) {
		t.Error("ValidRole")
	}
}

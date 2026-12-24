// Package rbac implements role based access control with group scoping.
//
// Roles are fixed (they cannot be edited, so they cannot be misconfigured):
//
//	admin    – everything, including users, groups, settings and the audit log.
//	operator – manages clients that belong to the operator's groups, and
//	           clients they own elsewhere as a user does.
//	viewer   – read-only access to clients in the viewer's groups (no secrets).
//	user     – self-service: manages only clients they own, within a quota,
//	           and cannot change network, firewall, expiry or enabled state.
//
// Every authorization decision in the application goes through this package.
package rbac

import (
	"slices"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// Role names.
const (
	RoleAdmin    = "admin"
	RoleOperator = "operator"
	RoleViewer   = "viewer"
	RoleUser     = "user"
)

// Roles lists roles from most to least privileged.
var Roles = []string{RoleAdmin, RoleOperator, RoleViewer, RoleUser}

// ValidRole reports whether r is a known role.
func ValidRole(r string) bool { return slices.Contains(Roles, r) }

// Rank returns a comparable privilege level (higher is more privileged).
func Rank(r string) int {
	switch r {
	case RoleAdmin:
		return 4
	case RoleOperator:
		return 3
	case RoleViewer:
		return 2
	case RoleUser:
		return 1
	}
	return 0
}

// Permission is an action that can be authorized.
type Permission string

const (
	ClientsView    Permission = "clients:view"    // list and view clients and their statistics
	ClientsCreate  Permission = "clients:create"  // create clients
	ClientsEdit    Permission = "clients:edit"    // rename, change email/notes
	ClientsDelete  Permission = "clients:delete"  // delete clients
	ClientsSecrets Permission = "clients:secrets" // download configs, QR codes, one-time links, rotate keys
	ClientsState   Permission = "clients:state"   // enable/disable, expiry, group and owner assignment
	ClientsNetwork Permission = "clients:network" // addresses, AllowedIPs, routed networks, DNS, MTU, firewall filters
	ClientsImport  Permission = "clients:import"  // create clients in bulk from a CSV file
	UsersManage    Permission = "users:manage"
	GroupsManage   Permission = "groups:manage"
	SettingsManage Permission = "settings:manage"
	AuditView      Permission = "audit:view"
	// BackupDownload covers backups, which hold every secret of the server.
	BackupDownload Permission = "backup:download"
	// LocationsManage covers worker locations and their join tokens: a
	// worker receives the keys of the clients it serves.
	LocationsManage Permission = "locations:manage"
	// ResourcesManage covers what the clients of a group can reach.
	ResourcesManage Permission = "resources:manage"
)

var matrix = map[string][]Permission{
	RoleAdmin: {ClientsView, ClientsCreate, ClientsEdit, ClientsDelete, ClientsSecrets, ClientsState,
		ClientsNetwork, ClientsImport, UsersManage, GroupsManage, SettingsManage, AuditView, BackupDownload, LocationsManage, ResourcesManage},
	RoleOperator: {ClientsView, ClientsCreate, ClientsEdit, ClientsDelete, ClientsSecrets, ClientsState, ClientsNetwork},
	RoleViewer:   {ClientsView},
	RoleUser:     {ClientsView, ClientsCreate, ClientsEdit, ClientsDelete, ClientsSecrets},
}

// Subject is an authenticated principal.
type Subject struct {
	UserID   string
	Role     string
	GroupIDs []string
}

// Elsewhere returns what the subject may do outside the networks its role may
// be used from: it sees its own clients, and nothing more. It must not make a
// client there, nor get the configuration of one: whoever has only the
// account could connect with it, and use the role from inside the VPN.
func (s Subject) Elsewhere() Subject { return Subject{UserID: s.UserID, Role: RoleViewer} }

// Can reports whether the subject's role grants p (without object scoping).
func (s Subject) Can(p Permission) bool {
	return slices.Contains(matrix[s.Role], p)
}

// IsAdmin reports whether the subject is an administrator.
func (s Subject) IsAdmin() bool { return s.Role == RoleAdmin }

// InGroup reports whether the subject belongs to group id.
func (s Subject) InGroup(id string) bool { return id != "" && slices.Contains(s.GroupIDs, id) }

// Scope returns the database scope of clients visible to the subject.
func (s Subject) Scope() store.ClientScope {
	switch s.Role {
	case RoleAdmin:
		return store.ClientScope{All: true}
	case RoleOperator, RoleViewer:
		return store.ClientScope{GroupIDs: s.GroupIDs, OwnerID: s.UserID}
	case RoleUser:
		return store.ClientScope{OwnerID: s.UserID}
	}
	return store.ClientScope{} // matches nothing
}

// CanSeeClient reports whether the client is within the subject's scope.
func (s Subject) CanSeeClient(c *store.Client) bool {
	if c == nil || !s.Can(ClientsView) {
		return false
	}
	switch s.Role {
	case RoleAdmin:
		return true
	case RoleOperator, RoleViewer:
		return s.InGroup(c.GroupID) || (c.OwnerID != "" && c.OwnerID == s.UserID)
	case RoleUser:
		return c.OwnerID != "" && c.OwnerID == s.UserID
	}
	return false
}

// CanOnClient reports whether the subject may perform p on client c.
func (s Subject) CanOnClient(p Permission, c *store.Client) bool {
	if !s.Can(p) || !s.CanSeeClient(c) {
		return false
	}
	// Owning a client that is not in one of their groups gives an operator
	// what it gives a user: not what others decided for it, such as its
	// group, its filters or that it is disabled.
	if s.Role == RoleOperator && !slices.Contains(matrix[RoleUser], p) {
		return s.InGroup(c.GroupID)
	}
	return true
}

// CanAssignGroup reports whether the subject may place a client in group id
// ("" meaning no group).
func (s Subject) CanAssignGroup(id string) bool {
	switch s.Role {
	case RoleAdmin:
		return true
	case RoleOperator:
		// Operators must keep clients inside their own groups so they do not
		// lose sight of them or leak them to other groups.
		return s.InGroup(id)
	}
	return false
}

// CanAssignOwner reports whether the subject may make user (with the given
// group memberships) the owner of a client. ownerID "" means no owner.
func (s Subject) CanAssignOwner(ownerID string, ownerGroups []string) bool {
	switch s.Role {
	case RoleAdmin:
		return true
	case RoleOperator:
		if ownerID == "" || ownerID == s.UserID {
			return true
		}
		for _, g := range ownerGroups {
			if s.InGroup(g) {
				return true
			}
		}
	}
	return false
}

// CanManageUser reports whether the subject may edit target. Only admins
// manage users.
func (s Subject) CanManageUser() bool { return s.Can(UsersManage) }

// EffectiveQuota computes the client quota for a self-service user. A user's
// own quota (>= 0) wins; otherwise the largest quota of their groups;
// otherwise the global default. A negative result means unlimited.
func EffectiveQuota(userQuota int64, groupQuotas []int64, globalDefault int64) int64 {
	if userQuota >= 0 {
		return userQuota
	}
	best := int64(-2)
	for _, q := range groupQuotas {
		if q >= 0 && q > best {
			best = q
		}
	}
	if best >= 0 {
		return best
	}
	return globalDefault
}

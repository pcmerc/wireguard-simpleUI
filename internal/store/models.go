package store

import "time"

// User is an account that can sign in to the web UI.
type User struct {
	ID       string
	Username string
	Email    string
	// EmailVerified is set when an administrator or a verified SSO identity
	// supplied the address. Addresses users enter themselves are unverified
	// and are never used to link SSO identities.
	EmailVerified      bool
	DisplayName        string
	PasswordHash       string // empty for SSO-only accounts
	Role               string
	Disabled           bool
	MustChangePassword bool
	TOTPSecret         string // sealed
	TOTPEnabled        bool
	TOTPLastStep       int64
	Language           string
	ClientQuota        int64 // -1 = inherit from groups/global default
	// Bandwidth limits what all clients of the user together move.
	Bandwidth    OwnBandwidth
	FailedLogins int64
	LockedUntil  int64
	LastLoginAt  int64
	CreatedAt    int64
	UpdatedAt    int64
	// Passkeys is how many passkeys the account has, UsablePasskeys how many
	// of them can be used on this server: a passkey works only under the
	// host name it was made for (see SetPasskeySite). They are read with the
	// account and never written through it (see AddPasskey).
	Passkeys       int
	UsablePasskeys int
}

// MaxLockout is the longest time an account is locked for.
const MaxLockout = time.Hour

// Locked reports whether the account is locked at the time at because of
// failed sign-ins, not in one that the clock had been ahead for.
func (u *User) Locked(at time.Time) bool {
	return u.LockedUntil > at.Unix() && u.LockedUntil <= notAhead(at.Add(MaxLockout).Unix())
}

// Has2FA reports whether the account has a second factor: an authenticator
// app or a passkey, also one that cannot be used here. A password alone
// never signs such an account in.
func (u *User) Has2FA() bool { return u.TOTPEnabled || u.Passkeys > 0 }

// Usable2FA reports whether the account has a second factor it can use on
// this server: what a role that must have one needs.
func (u *User) Usable2FA() bool { return u.TOTPEnabled || u.UsablePasskeys > 0 }

// Name returns the best human readable name.
func (u *User) Name() string {
	if u.DisplayName != "" {
		return u.DisplayName
	}
	return u.Username
}

// Group scopes clients and users.
type Group struct {
	ID          string
	Name        string
	Description string
	ClientQuota int64 // -1 = no group specific quota
	CreatedAt   int64
	MemberCount int // populated by ListGroups
}

// SSOIdentity links an external identity to a user.
type SSOIdentity struct {
	Provider  string
	Subject   string
	UserID    string
	Email     string
	CreatedAt int64
}

// Session is a server-side login session. The raw session token is only ever
// known to the browser; the database stores its SHA-256 hash.
type Session struct {
	IDHash     string
	UserID     string
	MFAPending bool
	CreatedAt  int64
	LastSeen   int64
	ExpiresAt  int64
	IP         string
	UserAgent  string
}

// clockSkew is how far in the future something may have been done: more
// means that the clock was wrong, and was set back since.
const clockSkew = 5 * time.Minute

// notAhead is how far from the time at (unix seconds) something may have been
// done that is still valid at it: what was made while the clock was ahead
// would otherwise be valid until then.
func notAhead(at int64) int64 { return at + int64(clockSkew/time.Second) }

// Ahead reports whether the session was made or used after the time at: the
// clock was ahead then.
func (s *Session) Ahead(at time.Time) bool {
	return max(s.CreatedAt, s.LastSeen) > notAhead(at.Unix())
}

// Client is a WireGuard peer.
type Client struct {
	ID            string
	Name          string
	Email         string
	Notes         string
	Enabled       bool
	PublicKey     string
	PrivateKey    string // sealed; empty when the device holds its own key
	PresharedKey  string // sealed; empty when no PSK
	KeyPending    bool   // the device has not made its key yet; nobody has the private half of PublicKey
	Addresses     []string
	AllowedIPs    []string // routes pushed to the client config
	RoutedIPs     []string // additional networks routed to the client (server side AllowedIPs)
	DNS           []string // empty = server default
	MTU           int64    // 0 = server default
	Keepalive     int64    // -1 = server default, 0 = off
	FilterEnabled bool
	FilterRules   []string
	GroupID       string
	OwnerID       string
	ExpiresAt     int64 // 0 = never
	SignInExempt  bool  // served without its owner's sign-in, whatever its group says
	// KeepWithoutOwner serves the client also while its owner's account is
	// disabled, and leaves it enabled when that is deleted.
	KeepWithoutOwner bool
	KeepUnused       bool // never disabled for not being used
	// IdleFrom is since when it counts how long the client was not used:
	// when it was last enabled, got a key or an owner (0: from the start).
	IdleFrom int64
	// IdleNoted is since when it is known that the client will be disabled
	// soon for not being used; 0: it will not.
	IdleNoted int64
	// Bandwidth limits what the client moves; its owner's counts as well.
	Bandwidth OwnBandwidth
	// HandedAt is when the client, with the key it has, was given to its
	// owner, or got a key that had been in use before; 0: the key was theirs
	// from the start. What is known of the key from before is not for them
	// (see ClientScope.OnlyAsOwner).
	HandedAt int64
	// OwnedFrom is when the client was last given to someone else (0: never,
	// or not known), whatever key it has: what is counted for the client, not
	// for its key, is not only its owner's from before then.
	OwnedFrom int64
	CreatedBy string
	CreatedAt int64
	UpdatedAt int64
}

// Managed reports whether wireguard-simpleUI holds the private key.
func (c *Client) Managed() bool { return c.PrivateKey != "" }

// HasPSK reports whether a preshared key is configured.
func (c *Client) HasPSK() bool { return c.PresharedKey != "" }

// Expired reports whether the client has passed its expiry time.
func (c *Client) Expired(at time.Time) bool {
	return c.ExpiresAt > 0 && at.Unix() >= c.ExpiresAt
}

// OneTimeLink grants a single download of a client configuration.
type OneTimeLink struct {
	TokenHash string
	ClientID  string
	Kind      string // LinkConfig or LinkSetup
	CreatedBy string
	CreatedAt int64
	ExpiresAt int64
	UsedAt    int64
}

// Kinds of one-time links.
const (
	LinkConfig = ""      // hands out the client's configuration
	LinkSetup  = "setup" // registers a key that the device made for itself
)

// Account token purposes.
const (
	TokenInvite = "invite" // set the first password of a new account
	TokenReset  = "reset"  // reset a forgotten password
)

// AccountToken is a single-use link that lets a user set their password.
// Only the SHA-256 hash of the token is stored.
type AccountToken struct {
	TokenHash string
	UserID    string
	Purpose   string
	CreatedBy string // empty for self-service requests
	CreatedAt int64
	ExpiresAt int64
	UsedAt    int64
}

// AuditEntry records a security relevant action.
type AuditEntry struct {
	ID      string
	At      int64 // unix nanoseconds
	ActorID string
	Actor   string
	Action  string
	Target  string
	Details string
	IP      string
}

// Time returns At as a time.Time.
func (a *AuditEntry) Time() time.Time { return time.Unix(0, a.At) }

// MainLocation is the ID of the location served by the main server itself.
const MainLocation = "main"

// Location is a worker server of a distributed setup. The main server's own
// location is not stored here; its ID is MainLocation.
type Location struct {
	ID      string
	Name    string
	Enabled bool
	// Settings is the location's network settings as JSON (owned by core).
	Settings string
	// PublicKey is the worker's WireGuard public key, set when it joins.
	PublicKey string
	// TLSPin is the hex SHA-256 of the worker's TLS public key: the worker
	// is recognised by it. Empty until the worker joins.
	TLSPin string
	// JoinHash is the hex SHA-256 of the secret of the pending join token,
	// valid until JoinExpires. Empty when there is none.
	JoinHash       string
	JoinExpires    int64
	Implementation string // wireguard or amneziawg, as the worker reports
	AppVersion     string // the worker's version, as it reports
	JoinedAt       int64
	LastSeen       int64
	CreatedAt      int64
	UpdatedAt      int64
}

// Joined reports whether a worker has joined the location.
func (l *Location) Joined() bool { return l.TLSPin != "" }

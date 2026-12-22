package auth

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// PasskeyTimeout is how long a passkey ceremony (registration, sign-in or
// confirmation) may take, from its options to the browser's answer.
const PasskeyTimeout = 5 * time.Minute

// maxCeremonies bounds the ceremonies waiting for an answer.
const maxCeremonies = 10000

// ErrPasskey is returned when a browser's answer to a passkey ceremony is
// refused: no such ceremony, one that expired, a malformed answer, or one
// that does not verify. The details are for the log only.
var ErrPasskey = errors.New("auth: the passkey was not accepted")

// Ceremony names what a passkey ceremony is for; a ceremony is answered
// only for what it was started for.
type Ceremony string

const (
	CeremonyRegister Ceremony = "register" // add a passkey to the signed-in account
	CeremonySignIn   Ceremony = "signin"   // sign in with a passkey alone
	CeremonySecond   Ceremony = "second"   // the second sign-in step
	CeremonyConfirm  Ceremony = "confirm"  // confirm the signed-in user's identity
)

// Passkeys runs the WebAuthn ceremonies of the site at base_url: the
// relying party is its host name, and only its origin is accepted. Every
// passkey is discoverable and every ceremony requires user verification
// (the device's PIN or biometric), so a passkey alone proves two factors.
//
// A ceremony's challenge is kept here, in memory, until its answer, for at
// most PasskeyTimeout, and is used once: an answer seen in transit cannot
// be sent again.
type Passkeys struct {
	wa     *webauthn.WebAuthn
	rpID   string
	origin string

	mu      sync.Mutex
	pending map[string]*ceremony
	now     func() time.Time
}

type ceremony struct {
	session webauthn.SessionData
	expires time.Time
}

// NewPasskeys returns the passkey ceremonies of the site at baseURL. It
// returns an error, saying why, when browsers would not allow passkeys
// there: they need an https:// address (or http://localhost) with a host
// name, not an IP address.
func NewPasskeys(baseURL, siteName string) (*Passkeys, error) {
	if baseURL == "" {
		return nil, errors.New("base_url is not set")
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return nil, errors.New("base_url is not an absolute URL")
	}
	host := strings.ToLower(u.Hostname())
	switch {
	case net.ParseIP(host) != nil:
		return nil, errors.New("base_url names an IP address; passkeys need a host name")
	case u.Scheme != "https" && !(u.Scheme == "http" && host == "localhost"):
		return nil, errors.New("base_url is not an https:// address")
	}
	origin := u.Scheme + "://" + strings.ToLower(u.Host)
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          host,
		RPDisplayName: siteName,
		// Only this origin, and no cross-origin (iframe) ceremonies
		// (RPAllowCrossOrigin is false).
		RPOrigins:             []string{origin},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: PasskeyTimeout, TimeoutUVD: PasskeyTimeout},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: PasskeyTimeout, TimeoutUVD: PasskeyTimeout},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("passkeys: %w", err)
	}
	return &Passkeys{wa: wa, rpID: host, origin: origin, pending: map[string]*ceremony{}, now: time.Now}, nil
}

// RPID returns the relying party ID: the host name passkeys are bound to.
func (p *Passkeys) RPID() string { return p.rpID }

// PasskeyUser is an account as the ceremonies see it. Its ID's bytes are
// the WebAuthn user handle: a random identifier, never personal data.
type PasskeyUser struct {
	ID, Name, DisplayName string
	Passkeys              []*store.Passkey
}

type waUser struct{ u *PasskeyUser }

func (w waUser) WebAuthnID() []byte          { return []byte(w.u.ID) }
func (w waUser) WebAuthnName() string        { return w.u.Name }
func (w waUser) WebAuthnDisplayName() string { return w.u.DisplayName }
func (w waUser) WebAuthnCredentials() []webauthn.Credential {
	out := make([]webauthn.Credential, 0, len(w.u.Passkeys))
	for _, k := range w.u.Passkeys {
		out = append(out, credential(k))
	}
	return out
}

func credential(k *store.Passkey) webauthn.Credential {
	aaguid, _ := hex.DecodeString(k.AAGUID)
	c := webauthn.Credential{
		ID:                k.CredentialID,
		PublicKey:         k.PublicKey,
		AttestationFormat: k.AttestationFormat,
		Flags: webauthn.CredentialFlags{
			UserPresent: true, UserVerified: true,
			BackupEligible: k.BackupEligible, BackupState: k.BackupState,
		},
		Authenticator: webauthn.Authenticator{AAGUID: aaguid, SignCount: uint32(min(max(k.SignCount, 0), 1<<32-1))}, //nolint:gosec // clamped
	}
	for _, t := range k.Transports {
		c.Transport = append(c.Transport, protocol.AuthenticatorTransport(t))
	}
	return c
}

func descriptors(keys []*store.Passkey) []protocol.CredentialDescriptor {
	out := make([]protocol.CredentialDescriptor, 0, len(keys))
	for _, k := range keys {
		c := credential(k)
		out = append(out, c.Descriptor())
	}
	return out
}

// key is the map key of the ceremony of kind bound to binding: the token
// hash of the session it runs in, or, for a sign-in, a hash of the
// browser's CSRF token.
func key(kind Ceremony, binding string) string { return string(kind) + ":" + binding }

// SignInBinding returns the binding of a sign-in ceremony for a browser
// with the CSRF token csrf: only that browser can answer it.
func SignInBinding(csrf string) string { return secure.HashToken("passkey-signin:" + csrf) }

// put stores a ceremony, replacing the one bound the same way. Expired
// ceremonies are dropped first; when the map is still full, the oldest.
func (p *Passkeys) put(k string, c *ceremony) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if len(p.pending) >= maxCeremonies {
		for id, v := range p.pending {
			if now.After(v.expires) {
				delete(p.pending, id)
			}
		}
	}
	for len(p.pending) >= maxCeremonies {
		oldest := ""
		for id, v := range p.pending {
			if oldest == "" || v.expires.Before(p.pending[oldest].expires) {
				oldest = id
			}
		}
		delete(p.pending, oldest)
	}
	p.pending[k] = c
}

// take removes and returns the ceremony k, if it has not expired.
func (p *Passkeys) take(k string) (*ceremony, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c, ok := p.pending[k]
	delete(p.pending, k)
	if !ok || p.now().After(c.expires) {
		return nil, false
	}
	return c, true
}

// Cancel forgets the ceremony of kind bound to binding.
func (p *Passkeys) Cancel(kind Ceremony, binding string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.pending, key(kind, binding))
}

// BeginRegistration starts adding a passkey to the account u, in the
// session binding, and returns the options for the browser. The account's
// passkeys are excluded: an authenticator holds one per account.
func (p *Passkeys) BeginRegistration(binding string, u *PasskeyUser) (json.RawMessage, error) {
	creation, session, err := p.wa.BeginRegistration(waUser{u},
		webauthn.WithExclusions(descriptors(u.Passkeys)),
		webauthn.WithExtensions(webauthn.WithExtensionCredProps()))
	if err != nil {
		return nil, fmt.Errorf("passkeys: begin registration: %w", err)
	}
	return p.begin(CeremonyRegister, binding, session, creation)
}

func (p *Passkeys) begin(kind Ceremony, binding string, session *webauthn.SessionData, options any) (json.RawMessage, error) {
	b, err := json.Marshal(options)
	if err != nil {
		return nil, err
	}
	p.put(key(kind, binding), &ceremony{session: *session, expires: p.now().Add(PasskeyTimeout)})
	return b, nil
}

// FinishRegistration verifies the browser's answer body to the
// registration ceremony of the session binding, for the account u, and
// returns the new passkey, named name (not stored yet: see
// store.AddPasskey). The ceremony ends whatever the outcome.
func (p *Passkeys) FinishRegistration(binding string, u *PasskeyUser, body []byte, name string) (*store.Passkey, error) {
	c, ok := p.take(key(CeremonyRegister, binding))
	if !ok {
		return nil, fmt.Errorf("%w: no registration under way", ErrPasskey)
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrPasskey, detail(err))
	}
	cred, err := p.wa.CreateCredential(waUser{u}, c.session, parsed)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrPasskey, detail(err))
	}
	if !cred.Flags.UserVerified {
		return nil, fmt.Errorf("%w: the user was not verified", ErrPasskey)
	}
	k := &store.Passkey{
		ID: secure.RandomID(), UserID: u.ID, CredentialID: cred.ID, PublicKey: cred.PublicKey, Name: name,
		SignCount: int64(cred.Authenticator.SignCount), AttestationFormat: cred.AttestationFormat,
		BackupEligible: cred.Flags.BackupEligible, BackupState: cred.Flags.BackupState,
	}
	if len(cred.Authenticator.AAGUID) == 16 {
		k.AAGUID = hex.EncodeToString(cred.Authenticator.AAGUID)
	}
	for _, t := range cred.Transport {
		if s := string(t); s != "" && len(s) <= 32 && !strings.Contains(s, ",") {
			k.Transports = append(k.Transports, s)
		}
	}
	return k, nil
}

// BeginLogin starts a sign-in or confirmation with a passkey, of kind
// CeremonySecond or CeremonyConfirm for the account u (its passkeys are
// the ones allowed), or CeremonySignIn with u nil (any passkey of this
// site: the browser lets the user pick one). It returns the options for
// the browser.
func (p *Passkeys) BeginLogin(kind Ceremony, binding string, u *PasskeyUser) (json.RawMessage, error) {
	var (
		assertion *protocol.CredentialAssertion
		session   *webauthn.SessionData
		err       error
	)
	if kind == CeremonySignIn {
		if u != nil {
			return nil, errors.New("passkeys: a sign-in names no account")
		}
		assertion, session, err = p.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	} else {
		if u == nil || len(u.Passkeys) == 0 {
			return nil, errors.New("passkeys: the account has no passkey")
		}
		assertion, session, err = p.wa.BeginLogin(waUser{u}, webauthn.WithUserVerification(protocol.VerificationRequired))
	}
	if err != nil {
		return nil, fmt.Errorf("passkeys: begin login: %w", err)
	}
	return p.begin(kind, binding, session, assertion)
}

// Lookup finds the account of a passkey in a sign-in: the one whose
// passkey has the raw credential ID credID, which must be the account the
// user handle names.
type Lookup func(credID, userHandle []byte) (*PasskeyUser, error)

// FinishLogin verifies the browser's answer body to the ceremony of kind
// bound to binding: for CeremonySignIn, with the account lookup finds; for
// the others, of the account u. It returns the account and the use of its
// passkey, for the store to record (store.PasskeyUse). The ceremony ends
// whatever the outcome.
func (p *Passkeys) FinishLogin(kind Ceremony, binding string, u *PasskeyUser, lookup Lookup, body []byte) (*PasskeyUser, store.PasskeyUse, error) {
	c, ok := p.take(key(kind, binding))
	if !ok {
		return nil, store.PasskeyUse{}, fmt.Errorf("%w: no sign-in under way", ErrPasskey)
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return nil, store.PasskeyUse{}, fmt.Errorf("%w: %s", ErrPasskey, detail(err))
	}
	var cred *webauthn.Credential
	if kind == CeremonySignIn {
		var found webauthn.User
		found, cred, err = p.wa.ValidatePasskeyLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
			got, err := lookup(rawID, userHandle)
			if err != nil {
				return nil, err
			}
			return waUser{got}, nil
		}, c.session, parsed)
		if err == nil {
			u = found.(waUser).u
		}
	} else {
		if u == nil {
			return nil, store.PasskeyUse{}, errors.New("passkeys: no account")
		}
		cred, err = p.wa.ValidateLogin(waUser{u}, c.session, parsed)
	}
	if err != nil {
		return nil, store.PasskeyUse{}, fmt.Errorf("%w: %s", ErrPasskey, detail(err))
	}
	if cred.Authenticator.CloneWarning {
		return nil, store.PasskeyUse{}, fmt.Errorf("%w: the signature counter did not advance", ErrPasskey)
	}
	if !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		return nil, store.PasskeyUse{}, fmt.Errorf("%w: the user was not verified", ErrPasskey)
	}
	hash := store.CredentialHash(cred.ID)
	for _, k := range u.Passkeys {
		if k.CredentialHash == hash {
			return u, store.PasskeyUse{ID: k.ID, UserID: u.ID, SignCount: int64(cred.Authenticator.SignCount), BackupState: cred.Flags.BackupState}, nil
		}
	}
	return nil, store.PasskeyUse{}, fmt.Errorf("%w: unknown passkey", ErrPasskey)
}

// detail returns what the log may say about a refused answer.
func detail(err error) string {
	var pe *protocol.Error
	if errors.As(err, &pe) {
		s := pe.Type + ": " + pe.Details
		if pe.DevInfo != "" {
			s += " (" + pe.DevInfo + ")"
		}
		return truncate(s, 300)
	}
	return truncate(err.Error(), 300)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

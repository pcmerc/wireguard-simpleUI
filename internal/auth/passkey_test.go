package auth

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth/webauthntest"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

func TestNewPasskeysNeedsASecureHostName(t *testing.T) {
	for url, rpID := range map[string]string{
		"":                          "",
		"vpn.example.com":           "",
		"http://vpn.example.com":    "",
		"https://192.0.2.1":         "",
		"https://[2001:db8::1]:443": "",
		"http://127.0.0.1:8080":     "",
		"https://vpn.example.com":   "vpn.example.com",
		"https://VPN.Example.com/x": "vpn.example.com",
		"http://localhost:8080":     "localhost",
	} {
		p, err := NewPasskeys(url, "test")
		switch {
		case rpID == "" && err == nil:
			t.Errorf("%q: passkeys on", url)
		case rpID != "" && err != nil:
			t.Errorf("%q: %v", url, err)
		case rpID != "" && p.RPID() != rpID:
			t.Errorf("%q: rp id %q", url, p.RPID())
		}
	}
}

const testOrigin = "https://vpn.example.com"

func newTestPasskeys(t *testing.T) *Passkeys {
	t.Helper()
	p, err := NewPasskeys(testOrigin, "test")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// register adds a passkey of a new authenticator to u.
func register(t *testing.T, p *Passkeys, a *webauthntest.Authenticator, u *PasskeyUser) *store.Passkey {
	t.Helper()
	opts, err := p.BeginRegistration("session", u)
	if err != nil {
		t.Fatal(err)
	}
	body, _, err := a.Create(opts)
	if err != nil {
		t.Fatal(err)
	}
	k, err := p.FinishRegistration("session", u, body, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	k.CredentialHash = store.CredentialHash(k.CredentialID)
	u.Passkeys = append(u.Passkeys, k)
	return k
}

func TestPasskeyRegistration(t *testing.T) {
	p := newTestPasskeys(t)
	u := &PasskeyUser{ID: "user-1", Name: "dave", DisplayName: "Dave"}
	a := webauthntest.New(testOrigin)
	a.Synced = true
	k := register(t, p, a, u)
	if k.UserID != "user-1" || k.Name != "laptop" || k.ID == "" || len(k.PublicKey) == 0 ||
		!k.BackupEligible || !k.BackupState || k.AttestationFormat != "none" {
		t.Fatalf("passkey: %+v", k)
	}
	if strings.Join(k.Transports, ",") != "hybrid,internal" && strings.Join(k.Transports, ",") != "internal,hybrid" {
		t.Fatalf("transports: %v", k.Transports)
	}

	// The options ask for a discoverable passkey with user verification,
	// without attestation, and exclude the account's passkeys.
	opts, err := p.BeginRegistration("session", u)
	if err != nil {
		t.Fatal(err)
	}
	var o struct {
		PublicKey struct {
			RP                     struct{ ID string }
			Attestation            string
			AuthenticatorSelection struct {
				ResidentKey      string
				UserVerification string
			}
			ExcludeCredentials []struct{ ID string }
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(opts, &o); err != nil {
		t.Fatal(err)
	}
	if o.PublicKey.RP.ID != "vpn.example.com" || o.PublicKey.Attestation != "none" ||
		o.PublicKey.AuthenticatorSelection.ResidentKey != "required" ||
		o.PublicKey.AuthenticatorSelection.UserVerification != "required" || len(o.PublicKey.ExcludeCredentials) != 1 {
		t.Fatalf("options: %s", opts)
	}
	if _, _, err := a.Create(opts); err == nil {
		t.Fatal("the same authenticator registered twice")
	}
}

func TestPasskeyRegistrationRefusals(t *testing.T) {
	u := &PasskeyUser{ID: "user-1", Name: "dave", DisplayName: "Dave"}
	try := func(name string, setup func(a *webauthntest.Authenticator, p *Passkeys) (binding string)) {
		t.Helper()
		p := newTestPasskeys(t)
		a := webauthntest.New(testOrigin)
		opts, err := p.BeginRegistration("session", u)
		if err != nil {
			t.Fatal(err)
		}
		binding := setup(a, p)
		body, _, err := a.Create(opts)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.FinishRegistration(binding, u, body, ""); !errors.Is(err, ErrPasskey) {
			t.Errorf("%s: %v", name, err)
		}
	}
	try("another origin", func(a *webauthntest.Authenticator, _ *Passkeys) string {
		a.Origin = "https://vpn.example.com.evil.test"
		return "session"
	})
	try("another site", func(a *webauthntest.Authenticator, _ *Passkeys) string {
		a.RPID = "example.com"
		return "session"
	})
	try("no user verification", func(a *webauthntest.Authenticator, _ *Passkeys) string {
		a.NoUV = true
		return "session"
	})
	try("a sign-in answer", func(a *webauthntest.Authenticator, _ *Passkeys) string {
		a.Type = "webauthn.get"
		return "session"
	})
	try("another session", func(*webauthntest.Authenticator, *Passkeys) string { return "other" })
	try("expired", func(_ *webauthntest.Authenticator, p *Passkeys) string {
		p.now = func() time.Time { return time.Now().Add(PasskeyTimeout + time.Second) }
		return "session"
	})

	// An answer is used once.
	p := newTestPasskeys(t)
	a := webauthntest.New(testOrigin)
	opts, _ := p.BeginRegistration("session", u)
	body, _, _ := a.Create(opts)
	if _, err := p.FinishRegistration("session", u, body, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := p.FinishRegistration("session", u, body, ""); !errors.Is(err, ErrPasskey) {
		t.Fatalf("replay: %v", err)
	}
	// And never for another account.
	opts, _ = p.BeginRegistration("session", u)
	body, _, _ = webauthntest.New(testOrigin).Create(opts)
	if _, err := p.FinishRegistration("session", &PasskeyUser{ID: "user-2", Name: "eve"}, body, ""); !errors.Is(err, ErrPasskey) {
		t.Fatalf("other account: %v", err)
	}
}

func TestPasskeyLogin(t *testing.T) {
	p := newTestPasskeys(t)
	u := &PasskeyUser{ID: "user-1", Name: "dave", DisplayName: "Dave"}
	a := webauthntest.New(testOrigin)
	a.Counting = true
	k := register(t, p, a, u)

	for _, kind := range []Ceremony{CeremonySecond, CeremonyConfirm} {
		opts, err := p.BeginLogin(kind, "session", u)
		if err != nil {
			t.Fatal(err)
		}
		body, err := a.Get(opts, nil)
		if err != nil {
			t.Fatal(err)
		}
		got, use, err := p.FinishLogin(kind, "session", u, nil, body)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		if got != u || use.ID != k.ID || use.UserID != u.ID || use.SignCount < 2 {
			t.Fatalf("%s: %+v", kind, use)
		}
		k.SignCount = use.SignCount
		if _, _, err := p.FinishLogin(kind, "session", u, nil, body); !errors.Is(err, ErrPasskey) {
			t.Fatalf("%s replay: %v", kind, err)
		}
	}

	// A ceremony is answered only for what it was started for.
	opts, _ := p.BeginLogin(CeremonySecond, "session", u)
	body, _ := a.Get(opts, nil)
	if _, _, err := p.FinishLogin(CeremonyConfirm, "session", u, nil, body); !errors.Is(err, ErrPasskey) {
		t.Fatalf("kind: %v", err)
	}

	// The passkey alone: the account is the one the lookup finds.
	opts, err := p.BeginLogin(CeremonySignIn, "browser", nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(opts), "allowCredentials") {
		t.Fatalf("sign-in names passkeys: %s", opts)
	}
	body, _ = a.Get(opts, nil)
	lookup := func(credID, userHandle []byte) (*PasskeyUser, error) {
		if store.CredentialHash(credID) != k.CredentialHash || string(userHandle) != u.ID {
			return nil, errors.New("not found")
		}
		return u, nil
	}
	got, use, err := p.FinishLogin(CeremonySignIn, "browser", nil, lookup, body)
	if err != nil || got != u || use.ID != k.ID {
		t.Fatalf("sign-in: %v %+v", err, use)
	}
	k.SignCount = use.SignCount

	// Without user verification it is one factor only.
	a.NoUV = true
	opts, _ = p.BeginLogin(CeremonySecond, "session", u)
	body, _ = a.Get(opts, nil)
	if _, _, err := p.FinishLogin(CeremonySecond, "session", u, nil, body); !errors.Is(err, ErrPasskey) {
		t.Fatalf("no UV: %v", err)
	}
	a.NoUV = false

	// A counter that does not advance means a copied passkey.
	c := a.Credentials[0]
	c.Counter = uint32(k.SignCount) //nolint:gosec // small
	opts, _ = p.BeginLogin(CeremonySecond, "session", u)
	body, err = a.Assert(c, webauthntest.Challenge(opts), "vpn.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.FinishLogin(CeremonySecond, "session", u, nil, body); !errors.Is(err, ErrPasskey) {
		t.Fatalf("counter: %v", err)
	}

	// A signature of another site, or from another page.
	for name, set := range map[string]func() string{
		"site":   func() string { return "example.com" },
		"origin": func() string { a.Origin = "http://vpn.example.com"; return "vpn.example.com" },
		"type":   func() string { a.Type = "webauthn.create"; return "vpn.example.com" },
	} {
		rpID := set()
		opts, _ = p.BeginLogin(CeremonySecond, "session", u)
		c.Counter += 10
		body, err = a.Assert(c, webauthntest.Challenge(opts), rpID)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := p.FinishLogin(CeremonySecond, "session", u, nil, body); !errors.Is(err, ErrPasskey) {
			t.Errorf("%s: %v", name, err)
		}
		a.Origin, a.Type = testOrigin, ""
	}

	// Another account's passkey is not one of u's.
	other := &PasskeyUser{ID: "user-2", Name: "eve"}
	b := webauthntest.New(testOrigin)
	register(t, p, b, other)
	opts, _ = p.BeginLogin(CeremonySecond, "session", u)
	body, err = b.Assert(b.Credentials[0], webauthntest.Challenge(opts), "vpn.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.FinishLogin(CeremonySecond, "session", u, nil, body); !errors.Is(err, ErrPasskey) {
		t.Fatalf("other account's passkey: %v", err)
	}

	// A user handle that names another account than the passkey's.
	opts, _ = p.BeginLogin(CeremonySignIn, "browser", nil)
	b.Credentials[0].UserHandle = []byte(u.ID)
	body, _ = b.Get(opts, nil)
	lookupAny := func(credID, userHandle []byte) (*PasskeyUser, error) {
		if string(userHandle) != u.ID {
			return nil, errors.New("not found")
		}
		return u, nil // what a lookup by the user handle alone would find
	}
	if _, _, err := p.FinishLogin(CeremonySignIn, "browser", nil, lookupAny, body); !errors.Is(err, ErrPasskey) {
		t.Fatalf("user handle: %v", err)
	}

	if _, err := p.BeginLogin(CeremonySecond, "session", &PasskeyUser{ID: "x"}); err == nil {
		t.Fatal("began a sign-in for an account without passkeys")
	}
	if _, err := p.BeginLogin(CeremonySignIn, "browser", u); err == nil {
		t.Fatal("began a sign-in naming an account")
	}
}

func TestPasskeyCeremoniesBounded(t *testing.T) {
	p := newTestPasskeys(t)
	for i := range maxCeremonies + 50 {
		if _, err := p.BeginLogin(CeremonySignIn, SignInBinding(strconv.Itoa(i)), nil); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(p.pending); n > maxCeremonies {
		t.Fatalf("%d ceremonies kept", n)
	}
}

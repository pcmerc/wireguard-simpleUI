package auth

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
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

// The key of a new passkey is one of the kinds asked for, of a usual size: a
// key's size is what every later attempt with the passkey costs.
func TestPasskeyKeys(t *testing.T) {
	p := newTestPasskeys(t)
	opts, err := p.BeginRegistration("session", &PasskeyUser{ID: "user-1", Name: "dave"})
	if err != nil {
		t.Fatal(err)
	}
	var o struct {
		PublicKey struct {
			PubKeyCredParams []struct{ Alg int }
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(opts, &o); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(o.PublicKey.PubKeyCredParams); got != "[{-7} {-8} {-257}]" {
		t.Fatalf("algorithms: %s", got)
	}

	rsaKey := func(bits int) func() (crypto.Signer, error) {
		return func() (crypto.Signer, error) { return rsa.GenerateKey(rand.Reader, bits) }
	}
	for name, newKey := range map[string]func() (crypto.Signer, error){
		"ES256": nil,
		"EdDSA": func() (crypto.Signer, error) {
			_, k, err := ed25519.GenerateKey(rand.Reader)
			return k, err
		},
		"RS256": rsaKey(2048),
	} {
		u := &PasskeyUser{ID: "user-1", Name: "dave", DisplayName: "Dave"}
		a := webauthntest.New(testOrigin)
		a.NewKey = newKey
		register(t, p, a, u)
		opts, err := p.BeginLogin(CeremonySecond, "session", u)
		if err != nil {
			t.Fatal(err)
		}
		body, err := a.Get(opts, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := p.FinishLogin(CeremonySecond, "session", u, nil, body); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	modulus := func(bits int) []byte {
		n := bytes.Repeat([]byte{0xff}, bits/8)
		return n
	}
	f4 := []byte{1, 0, 1}
	p384 := func() []byte {
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := k.PublicKey.ECDH()
		raw := b.Bytes()
		out := []byte{0xa5, 1, 2, 3, 0x38, 34, 0x20, 2, 0x21, 0x58, 48} // ES384, P-384
		out = append(append(out, raw[1:49]...), 0x22, 0x58, 48)
		return append(out, raw[49:97]...)
	}()
	for name, c := range map[string]struct {
		key     []byte
		offered bool // the algorithm is one asked for
		use     bool // the key may be used once stored
	}{
		"RSA of 4096 bits":           {webauthntest.RSAKey(modulus(4096), f4), true, true},
		"RSA of 1024 bits":           {webauthntest.RSAKey(modulus(1024), f4), true, false},
		"RSA of 4104 bits":           {webauthntest.RSAKey(modulus(4104), f4), true, false},
		"RSA of 262144 bits":         {webauthntest.RSAKey(modulus(262144), []byte{0x7f, 0xff, 0xff, 0xff}), true, false},
		"RSA with exponent 3":        {webauthntest.RSAKey(modulus(2048), []byte{3}), true, false},
		"RSA with a padded exponent": {webauthntest.RSAKey(modulus(2048), append(make([]byte, 500), f4...)), true, false},
		"ES384":                      {p384, false, true},
		"not a key":                  {[]byte{0xa0}, false, false},
	} {
		u := &PasskeyUser{ID: "user-1", Name: "dave", DisplayName: "Dave"}
		a := webauthntest.New(testOrigin)
		a.PublicKey = c.key
		opts, err := p.BeginRegistration("session", u)
		if err != nil {
			t.Fatal(err)
		}
		body, cred, err := a.Create(opts)
		if err != nil {
			t.Fatal(err)
		}
		_, err = p.FinishRegistration("session", u, body, "")
		if ok := err == nil; ok != (c.offered && c.use) || (!ok && !errors.Is(err, ErrPasskey)) {
			t.Errorf("%s registered: %v", name, err)
		}
		// One stored by an earlier version is refused before its signature
		// is looked at.
		u.Passkeys = []*store.Passkey{{ID: "k1", UserID: u.ID, RPID: p.RPID(), PublicKey: c.key,
			CredentialID: cred.ID, CredentialHash: store.CredentialHash(cred.ID)}}
		opts, err = p.BeginLogin(CeremonySecond, "session", u)
		if err != nil {
			t.Fatal(err)
		}
		if body, err = a.Get(opts, nil); err != nil {
			t.Fatal(err)
		}
		_, _, err = p.FinishLogin(CeremonySecond, "session", u, nil, body)
		if !errors.Is(err, ErrPasskey) {
			t.Errorf("%s used: %v", name, err)
		}
		if err := checkPublicKey(c.key); (err == nil) != c.use {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Stored passkeys are checked before a signature is verified with them, in
// every kind of sign-in.
func TestPasskeyCheckedBeforeUse(t *testing.T) {
	p := newTestPasskeys(t)
	// A key that registration refuses, and that signs all the same: only
	// the check before the use refuses it.
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weakCOSE, err := webauthntest.COSEKey(weak.Public())
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(k *store.Passkey, c *webauthntest.Credential){
		"for another site": func(k *store.Passkey, _ *webauthntest.Credential) { k.RPID = "old.example.com" },
		"for no site":      func(k *store.Passkey, _ *webauthntest.Credential) { k.RPID = "" },
		"with a weak key":  func(k *store.Passkey, c *webauthntest.Credential) { k.PublicKey, c.Key = weakCOSE, weak },
		"with a long key": func(k *store.Passkey, _ *webauthntest.Credential) {
			k.PublicKey = append(k.PublicKey, make([]byte, maxPublicKey)...)
		},
	} {
		for _, kind := range []Ceremony{CeremonySignIn, CeremonySecond, CeremonyConfirm} {
			u := &PasskeyUser{ID: "user-1", Name: "dave", DisplayName: "Dave"}
			a := webauthntest.New(testOrigin)
			k := register(t, p, a, u)
			change(k, a.Credentials[0])
			named, lookup := u, Lookup(nil)
			if kind == CeremonySignIn {
				named, lookup = nil, func([]byte, []byte) (*PasskeyUser, error) { return u, nil }
			}
			opts, err := p.BeginLogin(kind, "session", named)
			if err != nil {
				t.Fatal(err)
			}
			body, err := a.Get(opts, a.Credentials[0])
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := p.FinishLogin(kind, "session", named, lookup, body); !errors.Is(err, ErrPasskey) {
				t.Errorf("%s, %s: %v", name, kind, err)
			}
		}
	}
}

// No attestation is asked for: one sent all the same is not verified, which
// would cost what its certificates ask for, and not refused either.
func TestPasskeyAttestationIgnored(t *testing.T) {
	p := newTestPasskeys(t)
	u := &PasskeyUser{ID: "user-1", Name: "dave", DisplayName: "Dave"}
	a := webauthntest.New(testOrigin)
	a.Format, a.Statement = "packed", webauthntest.Certificates([]byte("no signature"), []byte("no certificate"))
	if k := register(t, p, a, u); k.AttestationFormat != "none" {
		t.Fatalf("stored as %q", k.AttestationFormat)
	}
}

func TestPasskeyCeremoniesBounded(t *testing.T) {
	p := newTestPasskeys(t)
	u := &PasskeyUser{ID: "user-1", Name: "dave", DisplayName: "Dave"}
	a := webauthntest.New(testOrigin)
	register(t, p, a, u)
	second, err := p.BeginLogin(CeremonySecond, "session", u)
	if err != nil {
		t.Fatal(err)
	}
	signIn := func(i int) string {
		opts, err := p.BeginLogin(CeremonySignIn, SignInBinding(strconv.Itoa(i)), nil)
		if err != nil {
			t.Fatal(err)
		}
		return string(opts)
	}
	// Sign-ins, which anyone can start, drop the oldest of them only.
	const extra = 50
	for i := range maxSignIns + extra {
		signIn(i)
	}
	if n, m := len(p.signIns.byKey), p.signIns.order.Len(); n != maxSignIns || m != n {
		t.Fatalf("%d sign-ins kept, %d in order", n, m)
	}
	for i, want := range map[int]bool{0: false, extra - 1: false, extra: true, maxSignIns + extra - 1: true} {
		if _, ok := p.take(CeremonySignIn, SignInBinding(strconv.Itoa(i))); ok != want {
			t.Errorf("sign-in %d kept: %t", i, ok)
		}
	}
	body, err := a.Get(second, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.FinishLogin(CeremonySecond, "session", u, nil, body); err != nil {
		t.Fatalf("the second step after a flood of sign-ins: %v", err)
	}
	// Those of sessions are bounded as well.
	for i := range maxCeremonies + extra {
		if _, err := p.BeginLogin(CeremonyConfirm, strconv.Itoa(i), u); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(p.sessions.byKey); n != maxCeremonies {
		t.Fatalf("%d ceremonies of sessions kept", n)
	}

	// Expired ones are dropped, also below the limit; starting one again
	// replaces it, and it can be cancelled.
	at := time.Now().Add(PasskeyTimeout + time.Second)
	p.now = func() time.Time { return at }
	signIn(-1)
	signIn(-1)
	if n, m := len(p.signIns.byKey), p.signIns.order.Len(); n != 1 || m != 1 {
		t.Fatalf("%d sign-ins kept, %d in order", n, m)
	}
	p.Cancel(CeremonySignIn, SignInBinding("-1"))
	if n, m := len(p.signIns.byKey), p.signIns.order.Len(); n != 0 || m != 0 {
		t.Fatalf("%d sign-ins kept after a cancel, %d in order", n, m)
	}
}

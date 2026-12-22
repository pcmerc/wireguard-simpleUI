package store_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"

	. "github.com/pcmerc/wireguard-simpleui/internal/store"
)

func newPasskey(userID, id string) *Passkey {
	return &Passkey{
		ID: id, UserID: userID, CredentialID: []byte("credential-" + id), PublicKey: []byte{0xa5, 0x01, 0x02, 0x03},
		Name: "key " + id, AAGUID: "00000000000000000000000000000000", Transports: []string{"internal", "hybrid"},
		AttestationFormat: "none", BackupEligible: true, BackupState: true,
	}
}

func codes(prefix string) []string {
	out := make([]string, 10)
	for i := range out {
		out[i] = fmt.Sprintf("%s-%d", prefix, i)
	}
	return out
}

func recoveryLeft(t *testing.T, s *Store, userID string) int {
	t.Helper()
	n, err := s.CountRecoveryCodes(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func passkeyCount(t *testing.T, s *Store, userID string) int {
	t.Helper()
	u, err := s.GetUser(context.Background(), userID)
	if err != nil {
		t.Fatal(err)
	}
	return u.Passkeys
}

func TestAddPasskey(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "bob", Role: "user", PasswordHash: "pw"})
	for _, id := range []string{"s1", "s2"} {
		if err := s.CreateSession(ctx, newSession(id, u.ID), SessionFor{}); err != nil {
			t.Fatal(err)
		}
	}
	first, err := s.AddPasskey(ctx, newPasskey(u.ID, "k1"), codes("a"), "s1")
	if err != nil || !first {
		t.Fatalf("first: %t %v", first, err)
	}
	if recoveryLeft(t, s, u.ID) != 10 || passkeyCount(t, s, u.ID) != 1 {
		t.Fatal("first passkey: no codes or not counted")
	}
	if !sessionLeft(s, "s1") || sessionLeft(s, "s2") {
		t.Fatal("sessions: the enrolling one ended, or another one is left")
	}
	// A second passkey keeps the codes.
	if ok, err := s.UseRecoveryCode(ctx, u.ID, "a-0"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if first, err := s.AddPasskey(ctx, newPasskey(u.ID, "k2"), codes("b"), "s1"); err != nil || first {
		t.Fatalf("second: %t %v", first, err)
	}
	if recoveryLeft(t, s, u.ID) != 9 {
		t.Fatal("codes replaced by a second passkey")
	}

	// The passkey reads back as stored, by its credential.
	k, err := s.GetPasskeyByCredential(ctx, []byte("credential-k1"))
	if err != nil {
		t.Fatal(err)
	}
	if k.UserID != u.ID || !bytes.Equal(k.PublicKey, []byte{0xa5, 0x01, 0x02, 0x03}) || k.CredentialHash != CredentialHash([]byte("credential-k1")) ||
		len(k.Transports) != 2 || !k.BackupEligible || k.CreatedAt == 0 || k.LastUsedAt != 0 {
		t.Fatalf("read back: %+v", k)
	}
	if _, err := s.GetPasskeyByCredential(ctx, []byte("credential-none")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown credential: %v", err)
	}
	if keys, _ := s.ListPasskeys(ctx, u.ID); len(keys) != 2 || keys[0].ID != "k1" || keys[1].ID != "k2" {
		t.Fatalf("list: %v", keys)
	}

	// A credential belongs to one account only.
	other := newUser(t, s, &User{Username: "eve", Role: "user"})
	if err := s.CreateSession(ctx, newSession("e1", other.ID), SessionFor{}); err != nil {
		t.Fatal(err)
	}
	dup := newPasskey(other.ID, "k3")
	dup.CredentialID = []byte("credential-k1")
	if _, err := s.AddPasskey(ctx, dup, codes("c"), "e1"); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate credential: %v", err)
	}
	if passkeyCount(t, s, other.ID) != 0 || recoveryLeft(t, s, other.ID) != 0 {
		t.Fatal("refused passkey left something")
	}

	// Only from an existing, complete session of the account, while the
	// account is enabled.
	pending := newSession("p1", u.ID)
	pending.MFAPending = true
	if err := s.CreateSession(ctx, pending, SessionFor{}); err != nil {
		t.Fatal(err)
	}
	for what, session := range map[string]string{"ended": "s2", "pending": "p1", "another account's": "e1"} {
		if _, err := s.AddPasskey(ctx, newPasskey(u.ID, "x-"+what), nil, session); !errors.Is(err, ErrUserChanged) {
			t.Errorf("%s session: %v", what, err)
		}
	}
	off := newUser(t, s, &User{Username: "off", Role: "user"})
	if err := s.CreateSession(ctx, newSession("o1", off.ID), SessionFor{}); err != nil {
		t.Fatal(err)
	}
	off.Disabled = true
	if err := s.UpdateUser(ctx, off); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddPasskey(ctx, newPasskey(off.ID, "k4"), nil, "o1"); !errors.Is(err, ErrUserChanged) && !errors.Is(err, ErrNotFound) {
		t.Fatalf("disabled account: %v", err)
	}
	if _, err := s.AddPasskey(ctx, newPasskey("missing", "k5"), nil, "s1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted account: %v", err)
	}

	// At most MaxPasskeys.
	for i := passkeyCount(t, s, u.ID); i < MaxPasskeys; i++ {
		if _, err := s.AddPasskey(ctx, newPasskey(u.ID, fmt.Sprintf("m%d", i)), nil, "s1"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.AddPasskey(ctx, newPasskey(u.ID, "over"), nil, "s1"); !errors.Is(err, ErrTooManyPasskeys) {
		t.Fatalf("over the limit: %v", err)
	}
}

func TestPasskeyRenameAndDelete(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "bob", Role: "user"})
	eve := newUser(t, s, &User{Username: "eve", Role: "user"})
	if err := s.CreateSession(ctx, newSession("s1", u.ID), SessionFor{}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"k1", "k2"} {
		if _, err := s.AddPasskey(ctx, newPasskey(u.ID, id), codes("a"), "s1"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.CreateSession(ctx, newSession("s2", u.ID), SessionFor{Passkey: &PasskeyUse{ID: "k1", UserID: u.ID}}); err != nil {
		t.Fatal(err)
	}

	// Only the account's own.
	if err := s.RenamePasskey(ctx, eve.ID, "k1", "mine"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rename another's: %v", err)
	}
	if err := s.DeletePasskey(ctx, eve.ID, "k1", FactorRule{}, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete another's: %v", err)
	}
	if err := s.RenamePasskey(ctx, u.ID, "k1", "Laptop"); err != nil {
		t.Fatal(err)
	}
	if keys, _ := s.ListPasskeys(ctx, u.ID); keys[0].Name != "Laptop" {
		t.Fatalf("renamed: %q", keys[0].Name)
	}

	if err := s.DeletePasskey(ctx, u.ID, "k1", FactorRule{Keep2FA: true, KeepPasskey: true}, "s1"); err != nil {
		t.Fatalf("not the last: %v", err)
	}
	if sessionLeft(s, "s2") || !sessionLeft(s, "s1") {
		t.Fatal("sessions after removal")
	}
	// The last one, while the rules need it.
	for _, rule := range []FactorRule{{Keep2FA: true}, {KeepPasskey: true}} {
		if err := s.DeletePasskey(ctx, u.ID, "k2", rule, ""); !errors.Is(err, ErrLastFactor) {
			t.Fatalf("%+v: %v", rule, err)
		}
	}
	// With the app on, 2FA stays without passkeys, and so do the codes.
	if err := s.SetTOTP(ctx, u.ID, "sealed", true); err != nil {
		t.Fatal(err)
	}
	if err := s.DeletePasskey(ctx, u.ID, "k2", FactorRule{KeepPasskey: true}, ""); !errors.Is(err, ErrLastFactor) {
		t.Fatalf("last passkey with the app: %v", err)
	}
	if err := s.DeletePasskey(ctx, u.ID, "k2", FactorRule{Keep2FA: true}, ""); err != nil {
		t.Fatalf("last passkey with the app, 2FA required: %v", err)
	}
	if passkeyCount(t, s, u.ID) != 0 || recoveryLeft(t, s, u.ID) != 10 {
		t.Fatal("codes went with the passkey while the app stays")
	}

	// Without the app, the codes go with the last passkey.
	v := newUser(t, s, &User{Username: "vic", Role: "user"})
	if err := s.CreateSession(ctx, newSession("v1", v.ID), SessionFor{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddPasskey(ctx, newPasskey(v.ID, "k3"), codes("v"), "v1"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeletePasskey(ctx, v.ID, "k3", FactorRule{}, ""); err != nil {
		t.Fatal(err)
	}
	if recoveryLeft(t, s, v.ID) != 0 {
		t.Fatal("codes left without a second factor")
	}
	if err := s.DeletePasskey(ctx, v.ID, "k3", FactorRule{}, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted twice: %v", err)
	}
}

// A passkey's signature counter only advances (or stays 0 on both sides,
// for synced passkeys); a use is recorded only for the account's own.
func TestUsePasskeyCounter(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "bob", Role: "user"})
	if err := s.CreateSession(ctx, newSession("s1", u.ID), SessionFor{}); err != nil {
		t.Fatal(err)
	}
	synced := newPasskey(u.ID, "k1")
	counting := newPasskey(u.ID, "k2")
	counting.SignCount = 5
	for _, k := range []*Passkey{synced, counting} {
		if _, err := s.AddPasskey(ctx, k, nil, "s1"); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		use PasskeyUse
		err error
	}{
		{PasskeyUse{ID: "k1", UserID: u.ID}, nil},
		{PasskeyUse{ID: "k1", UserID: u.ID}, nil},
		{PasskeyUse{ID: "k2", UserID: u.ID, SignCount: 5}, ErrPasskeyCounter},
		{PasskeyUse{ID: "k2", UserID: u.ID, SignCount: 0}, ErrPasskeyCounter},
		{PasskeyUse{ID: "k2", UserID: u.ID, SignCount: 6}, nil},
		{PasskeyUse{ID: "k2", UserID: u.ID, SignCount: 6}, ErrPasskeyCounter},
		{PasskeyUse{ID: "k2", UserID: "someone", SignCount: 9}, ErrUserChanged},
		{PasskeyUse{ID: "gone", UserID: u.ID, SignCount: 9}, ErrUserChanged},
		{PasskeyUse{ID: "k1", UserID: u.ID, SignCount: 1, BackupState: false}, nil},
		{PasskeyUse{ID: "k1", UserID: u.ID, SignCount: 0}, ErrPasskeyCounter},
	} {
		if err := s.UsePasskey(ctx, c.use); !errors.Is(err, c.err) {
			t.Errorf("%+v: %v, want %v", c.use, err, c.err)
		}
	}
	keys, _ := s.ListPasskeys(ctx, u.ID)
	if keys[0].SignCount != 1 || keys[0].BackupState || keys[0].LastUsedAt == 0 || keys[1].SignCount != 6 {
		t.Fatalf("stored: %+v %+v", keys[0], keys[1])
	}
}

// A full session without a second step needs a passkey of the account
// (whose use it records) once the account has a second factor.
func TestCreateSessionWithPasskey(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "bob", Role: "user", PasswordHash: "pw"})
	eve := newUser(t, s, &User{Username: "eve", Role: "user"})
	if err := s.CreateSession(ctx, newSession("s0", u.ID), SessionFor{}); err != nil {
		t.Fatal(err)
	}
	k := newPasskey(u.ID, "k1")
	k.SignCount = 3
	if _, err := s.AddPasskey(ctx, k, codes("a"), "s0"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what string
		want SessionFor
		err  error
	}{
		{"password only", SessionFor{PasswordHash: "pw"}, ErrUserChanged},
		{"single sign-on only", SessionFor{}, ErrUserChanged},
		{"the passkey", SessionFor{Passkey: &PasskeyUse{ID: "k1", UserID: u.ID, SignCount: 4}}, nil},
		{"the passkey again (counter)", SessionFor{Passkey: &PasskeyUse{ID: "k1", UserID: u.ID, SignCount: 4}}, ErrPasskeyCounter},
		{"another account's passkey", SessionFor{Passkey: &PasskeyUse{ID: "k1", UserID: eve.ID, SignCount: 9}}, ErrUserChanged},
		{"a deleted passkey", SessionFor{Passkey: &PasskeyUse{ID: "gone", UserID: u.ID, SignCount: 9}}, ErrUserChanged},
	} {
		id := "s-" + c.what
		if err := s.CreateSession(ctx, newSession(id, u.ID), c.want); !errors.Is(err, c.err) {
			t.Errorf("%s: %v, want %v", c.what, err, c.err)
		}
		if left := sessionLeft(s, id); left != (c.err == nil) {
			t.Errorf("%s: session stored %t", c.what, left)
		}
	}
	// A pending session (password checked, second step to come) is fine.
	pending := newSession("p1", u.ID)
	pending.MFAPending = true
	if err := s.CreateSession(ctx, pending, SessionFor{PasswordHash: "pw"}); err != nil {
		t.Fatal(err)
	}
}

func TestTwoFactorWritesWithPasskeys(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	u := newUser(t, s, &User{Username: "bob", Role: "user"})
	if err := s.CreateSession(ctx, newSession("s1", u.ID), SessionFor{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddPasskey(ctx, newPasskey(u.ID, "k1"), codes("a"), "s1"); err != nil {
		t.Fatal(err)
	}

	// The app as a second second factor keeps the codes of the passkey.
	if err := s.SetPendingTOTP(ctx, u.ID, "sealed"); err != nil {
		t.Fatal(err)
	}
	if fresh, err := s.EnableTOTP(ctx, u.ID, "sealed", 1, codes("b"), "s1"); err != nil || fresh {
		t.Fatalf("enable: %t %v", fresh, err)
	}
	if left, _ := s.CountRecoveryCodes(ctx, u.ID); left != 10 {
		t.Fatal("codes")
	}
	// Recovery codes are replaced only for the app as it is.
	if err := s.ReplaceRecoveryCodes(ctx, u.ID, "", codes("c"), ""); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("without the app's secret: %v", err)
	}
	if err := s.ReplaceRecoveryCodes(ctx, u.ID, "sealed", codes("c"), ""); err != nil {
		t.Fatal(err)
	}
	// Turning the app off leaves the passkey and the codes; not the last
	// factor while 2FA is required.
	if err := s.DisableTOTP(ctx, u.ID, FactorRule{Keep2FA: true}, ""); err != nil {
		t.Fatal(err)
	}
	if fresh, _ := s.GetUser(ctx, u.ID); fresh.TOTPEnabled || fresh.Passkeys != 1 || !fresh.Has2FA() {
		t.Fatal("after disabling the app")
	}
	if left, _ := s.CountRecoveryCodes(ctx, u.ID); left != 10 {
		t.Fatal("codes went with the app")
	}
	// Passkeys only: codes are replaced with no app secret.
	if err := s.ReplaceRecoveryCodes(ctx, u.ID, "", codes("d"), ""); err != nil {
		t.Fatal(err)
	}

	// The app as the last factor.
	v := newUser(t, s, &User{Username: "vic", Role: "user"})
	if err := s.SetTOTP(ctx, v.ID, "sealed", true); err != nil {
		t.Fatal(err)
	}
	if err := s.DisableTOTP(ctx, v.ID, FactorRule{Keep2FA: true}, ""); !errors.Is(err, ErrLastFactor) {
		t.Fatalf("last factor: %v", err)
	}
	if err := s.DisableTOTP(ctx, v.ID, FactorRule{}, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceRecoveryCodes(ctx, v.ID, "", codes("e"), ""); !errors.Is(err, ErrUserChanged) {
		t.Fatalf("codes without a second factor: %v", err)
	}

	// An administrator's reset takes everything, and the account's deletion
	// its passkeys.
	if err := s.Reset2FA(ctx, u.ID, ""); err != nil {
		t.Fatal(err)
	}
	if fresh, _ := s.GetUser(ctx, u.ID); fresh.Has2FA() || fresh.Passkeys != 0 {
		t.Fatal("after reset")
	}
	if left, _ := s.CountRecoveryCodes(ctx, u.ID); left != 0 || sessionLeft(s, "s1") {
		t.Fatal("codes or sessions left after reset")
	}
	if err := s.CreateSession(ctx, newSession("s2", u.ID), SessionFor{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddPasskey(ctx, newPasskey(u.ID, "k2"), codes("f"), "s2"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetPasskeyByCredential(ctx, []byte("credential-k2")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("passkey of a deleted account: %v", err)
	}
}

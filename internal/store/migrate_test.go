package store

import (
	"context"
	"testing"
)

// Upgrading from schema 2 marks only addresses of accounts nobody has signed
// in to yet as verified: any other address may have been entered by the
// user and must not link SSO identities.
func TestMigrateEmailVerified(t *testing.T) {
	ctx := context.Background()
	all := migrations
	migrations = all[:2]
	s, err := Open(ctx, "sqlite", "", t.TempDir())
	migrations = all
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, u := range []struct {
		id, email string
		lastLogin int64
	}{{"a1", "new@example.test", 0}, {"a2", "used@example.test", 1700000000}, {"a3", "", 0}} {
		_, err := s.db.ExecContext(ctx, `INSERT INTO app_users (id, username, email, display_name, password_hash, role,
			disabled, must_change_password, totp_secret, totp_enabled, totp_last_step, language, client_quota,
			failed_logins, locked_until, last_login_at, created_at, updated_at)
			VALUES (?, ?, ?, '', '', 'user', FALSE, FALSE, '', FALSE, 0, '', -1, 0, 0, ?, 0, 0)`, u.id, u.id, u.email, u.lastLogin)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := s.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]bool{"a1": true, "a2": false, "a3": false} {
		u, err := s.GetUser(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if u.EmailVerified != want {
			t.Errorf("%s: email_verified = %t, want %t", id, u.EmailVerified, want)
		}
	}
}

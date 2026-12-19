package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

const userColumns = `id, username, email, display_name, password_hash, role, disabled, must_change_password,
	totp_secret, totp_enabled, totp_last_step, language, client_quota, failed_logins, locked_until,
	last_login_at, created_at, updated_at, email_verified`

type scanner interface{ Scan(dest ...any) error }

func scanUser(r scanner) (*User, error) {
	u := &User{}
	err := r.Scan(&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.PasswordHash, &u.Role, &u.Disabled,
		&u.MustChangePassword, &u.TOTPSecret, &u.TOTPEnabled, &u.TOTPLastStep, &u.Language, &u.ClientQuota,
		&u.FailedLogins, &u.LockedUntil, &u.LastLoginAt, &u.CreatedAt, &u.UpdatedAt, &u.EmailVerified)
	if err != nil {
		return nil, wrapErr(err)
	}
	return u, nil
}

// CountUsers returns the number of users.
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.queryRow(ctx, s.db, `SELECT COUNT(*) FROM app_users`).Scan(&n)
	return n, err
}

// CountActiveAdmins returns the number of enabled admins.
func (s *Store) CountActiveAdmins(ctx context.Context) (int, error) {
	var n int
	err := s.queryRow(ctx, s.db, `SELECT COUNT(*) FROM app_users WHERE role = ? AND disabled = ?`, "admin", false).Scan(&n)
	return n, err
}

// CreateUser inserts u, assigning an ID when empty. It returns ErrConflict
// for a username that exists, and ErrEmailInUse for another account's email
// address.
func (s *Store) CreateUser(ctx context.Context, u *User) error {
	return s.createUser(ctx, u, nil)
}

// CreateSSOUser creates u, as CreateUser does, and links the identity i to
// it in the same transaction, so no other sign-in can link to the new
// account first.
func (s *Store) CreateSSOUser(ctx context.Context, u *User, i *SSOIdentity) error {
	return s.createUser(ctx, u, i)
}

// createUser inserts u, and links the identity link to it if one is given.
// An email address must not be another account's (ErrEmailInUse): the
// check and the insert run alone (lockedTx), so two concurrent creations
// cannot both take one address.
func (s *Store) createUser(ctx context.Context, u *User, link *SSOIdentity) error {
	if u.ID == "" {
		u.ID = secure.RandomID()
	}
	t := now()
	u.CreatedAt, u.UpdatedAt = t, t
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		if err := s.emailFree(ctx, tx, u.Email, u.ID); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `INSERT INTO app_users (`+userColumns+`) VALUES (`+placeholders(19)+`)`,
			u.ID, u.Username, u.Email, u.DisplayName, u.PasswordHash, u.Role, u.Disabled, u.MustChangePassword,
			u.TOTPSecret, u.TOTPEnabled, u.TOTPLastStep, u.Language, u.ClientQuota, u.FailedLogins, u.LockedUntil,
			u.LastLoginAt, u.CreatedAt, u.UpdatedAt, u.EmailVerified); err != nil {
			return wrapErr(err)
		}
		if link == nil {
			return nil
		}
		link.UserID = u.ID
		return s.linkSSO(ctx, tx, link)
	})
}

// emailFree returns ErrEmailInUse if an account other than exceptID has the
// address email.
func (s *Store) emailFree(ctx context.Context, q querier, email, exceptID string) error {
	if email == "" {
		return nil
	}
	var n int
	if err := s.queryRow(ctx, q, `SELECT COUNT(*) FROM app_users WHERE email = ? AND id <> ?`, email, exceptID).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrEmailInUse
	}
	return nil
}

// UpdateUser writes the profile, role and credential fields of u. Security
// counters (login failures, lockout, TOTP replay step, last login) are only
// changed through their dedicated methods so a stale read cannot roll them
// back.
//
// A new email address must not be another account's (ErrEmailInUse); the
// check and the update run alone, as in CreateUser. An unchanged address is
// not checked, so an account that shares one from before this check still
// saves.
func (s *Store) UpdateUser(ctx context.Context, u *User) error {
	u.UpdatedAt = now()
	if u.Email == "" {
		u.EmailVerified = false
	}
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		var cur string
		switch err := s.queryRow(ctx, tx, `SELECT email FROM app_users WHERE id = ?`, u.ID).Scan(&cur); {
		case errors.Is(err, sql.ErrNoRows):
			return nil // deleted meanwhile: nothing to update
		case err != nil:
			return err
		}
		if u.Email != cur {
			if err := s.emailFree(ctx, tx, u.Email, u.ID); err != nil {
				return err
			}
		}
		_, err := s.exec(ctx, tx, `UPDATE app_users SET username = ?, email = ?, email_verified = ?, display_name = ?,
			password_hash = ?, role = ?, disabled = ?, must_change_password = ?, language = ?, client_quota = ?,
			updated_at = ? WHERE id = ?`,
			u.Username, u.Email, u.EmailVerified, u.DisplayName, u.PasswordHash, u.Role, u.Disabled,
			u.MustChangePassword, u.Language, u.ClientQuota, u.UpdatedAt, u.ID)
		return wrapErr(err)
	})
}

// SetTOTP stores (or clears, with enabled=false and secret="") the sealed
// TOTP secret and resets the replay counter.
func (s *Store) SetTOTP(ctx context.Context, userID, sealedSecret string, enabled bool) error {
	_, err := s.exec(ctx, s.db, `UPDATE app_users SET totp_secret = ?, totp_enabled = ?, totp_last_step = 0, updated_at = ? WHERE id = ?`,
		sealedSecret, enabled, now(), userID)
	return err
}

// UnlockUser clears login failures and lockout.
func (s *Store) UnlockUser(ctx context.Context, userID string) error {
	_, err := s.exec(ctx, s.db, `UPDATE app_users SET failed_logins = 0, locked_until = 0 WHERE id = ?`, userID)
	return err
}

// AdvanceTOTPStep atomically records that the TOTP time step was consumed.
// It returns false if the step (or a later one) was already used, which
// prevents replay of a code within its validity window.
func (s *Store) AdvanceTOTPStep(ctx context.Context, userID string, step int64) (bool, error) {
	res, err := s.exec(ctx, s.db, `UPDATE app_users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?`, step, userID, step)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// GetUser returns the user with the given ID.
func (s *Store) GetUser(ctx context.Context, id string) (*User, error) {
	return scanUser(s.queryRow(ctx, s.db, `SELECT `+userColumns+` FROM app_users WHERE id = ?`, id))
}

// GetUserByUsername returns the user with the given (normalized) username.
func (s *Store) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	return scanUser(s.queryRow(ctx, s.db, `SELECT `+userColumns+` FROM app_users WHERE username = ?`, username))
}

// FindUsersByEmail returns users whose email matches exactly (normalized).
func (s *Store) FindUsersByEmail(ctx context.Context, email string) ([]*User, error) {
	rows, err := s.query(ctx, s.db, `SELECT `+userColumns+` FROM app_users WHERE email = ?`, email)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// EmailInUse reports whether another account (any ID but exceptID) already
// uses the normalized email address.
func (s *Store) EmailInUse(ctx context.Context, email, exceptID string) (bool, error) {
	if email == "" {
		return false, nil
	}
	var n int
	err := s.queryRow(ctx, s.db, `SELECT COUNT(*) FROM app_users WHERE email = ? AND id <> ?`, email, exceptID).Scan(&n)
	return n > 0, err
}

// ListUsers returns all users ordered by username.
func (s *Store) ListUsers(ctx context.Context) ([]*User, error) {
	rows, err := s.query(ctx, s.db, `SELECT `+userColumns+` FROM app_users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// DeleteUser removes a user and everything that belongs to their account.
// Clients they own are kept but become unowned.
func (s *Store) DeleteUser(ctx context.Context, id string) error {
	return s.retryTx(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{
			`DELETE FROM group_members WHERE user_id = ?`,
			`DELETE FROM sso_identities WHERE user_id = ?`,
			`DELETE FROM recovery_codes WHERE user_id = ?`,
			`DELETE FROM sessions WHERE user_id = ?`,
			`DELETE FROM account_tokens WHERE user_id = ?`,
			`UPDATE clients SET owner_id = '' WHERE owner_id = ?`,
		} {
			if _, err := s.exec(ctx, tx, q, id); err != nil {
				return err
			}
		}
		res, err := s.exec(ctx, tx, `DELETE FROM app_users WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// UserGroupIDs returns the IDs of groups the user belongs to.
func (s *Store) UserGroupIDs(ctx context.Context, userID string) ([]string, error) {
	rows, err := s.query(ctx, s.db, `SELECT group_id FROM group_members WHERE user_id = ? ORDER BY group_id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// SetUserGroups replaces the user's group memberships.
func (s *Store) SetUserGroups(ctx context.Context, userID string, groupIDs []string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := s.exec(ctx, tx, `DELETE FROM group_members WHERE user_id = ?`, userID); err != nil {
			return err
		}
		seen := map[string]bool{}
		for _, g := range groupIDs {
			if g == "" || seen[g] {
				continue
			}
			seen[g] = true
			if _, err := s.exec(ctx, tx, `INSERT INTO group_members (user_id, group_id) VALUES (?, ?)`, userID, g); err != nil {
				return wrapErr(err)
			}
		}
		return nil
	})
}

// RecordLoginFailure increments the failure counter and sets a lockout.
func (s *Store) RecordLoginFailure(ctx context.Context, userID string, lockedUntil int64) error {
	_, err := s.exec(ctx, s.db, `UPDATE app_users SET failed_logins = failed_logins + 1, locked_until = ? WHERE id = ?`, lockedUntil, userID)
	return err
}

// RecordLoginSuccess resets failure counters and stamps the login time.
func (s *Store) RecordLoginSuccess(ctx context.Context, userID string) error {
	_, err := s.exec(ctx, s.db, `UPDATE app_users SET failed_logins = 0, locked_until = 0, last_login_at = ? WHERE id = ?`, now(), userID)
	return err
}

// ReplaceRecoveryCodes stores new recovery code hashes, removing old ones.
func (s *Store) ReplaceRecoveryCodes(ctx context.Context, userID string, hashes []string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := s.exec(ctx, tx, `DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
			return err
		}
		for _, h := range hashes {
			if _, err := s.exec(ctx, tx, `INSERT INTO recovery_codes (user_id, code_hash, used_at) VALUES (?, ?, 0)`, userID, h); err != nil {
				return err
			}
		}
		return nil
	})
}

// UseRecoveryCode marks a recovery code as used; it returns false if the code
// does not exist or was already used.
func (s *Store) UseRecoveryCode(ctx context.Context, userID, hash string) (bool, error) {
	res, err := s.exec(ctx, s.db, `UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at = 0`, now(), userID, hash)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// CountRecoveryCodes returns the number of unused recovery codes.
func (s *Store) CountRecoveryCodes(ctx context.Context, userID string) (int, error) {
	var n int
	err := s.queryRow(ctx, s.db, `SELECT COUNT(*) FROM recovery_codes WHERE user_id = ? AND used_at = 0`, userID).Scan(&n)
	return n, err
}

// GetSSOIdentity looks up a linked external identity.
func (s *Store) GetSSOIdentity(ctx context.Context, provider, subject string) (*SSOIdentity, error) {
	i := &SSOIdentity{}
	err := s.queryRow(ctx, s.db, `SELECT provider, subject, user_id, email, created_at FROM sso_identities WHERE provider = ? AND subject = ?`,
		provider, subject).Scan(&i.Provider, &i.Subject, &i.UserID, &i.Email, &i.CreatedAt)
	if err != nil {
		return nil, wrapErr(err)
	}
	return i, nil
}

// LinkSSOIdentity links an external identity to a user, unless the user
// already has an identity from the same provider (ErrProviderLinked): when a
// provider gives an account's address to another person (a reused mailbox),
// that person's new identity must not get the account. The check and the
// insert run alone, so two sign-ins cannot both link.
func (s *Store) LinkSSOIdentity(ctx context.Context, i *SSOIdentity) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error { return s.linkSSO(ctx, tx, i) })
}

func (s *Store) linkSSO(ctx context.Context, q querier, i *SSOIdentity) error {
	var n int
	if err := s.queryRow(ctx, q, `SELECT COUNT(*) FROM sso_identities WHERE user_id = ? AND provider = ?`, i.UserID, i.Provider).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrProviderLinked
	}
	i.CreatedAt = now()
	_, err := s.exec(ctx, q, `INSERT INTO sso_identities (provider, subject, user_id, email, created_at) VALUES (?, ?, ?, ?, ?)`,
		i.Provider, i.Subject, i.UserID, i.Email, i.CreatedAt)
	return wrapErr(err)
}

// ListSSOIdentities returns identities linked to a user.
func (s *Store) ListSSOIdentities(ctx context.Context, userID string) ([]*SSOIdentity, error) {
	rows, err := s.query(ctx, s.db, `SELECT provider, subject, user_id, email, created_at FROM sso_identities WHERE user_id = ? ORDER BY provider`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*SSOIdentity
	for rows.Next() {
		i := &SSOIdentity{}
		if err := rows.Scan(&i.Provider, &i.Subject, &i.UserID, &i.Email, &i.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// UnlinkSSOIdentities removes all external identities from a user.
func (s *Store) UnlinkSSOIdentities(ctx context.Context, userID string) error {
	_, err := s.exec(ctx, s.db, `DELETE FROM sso_identities WHERE user_id = ?`, userID)
	return err
}

package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

// ErrUserChanged is returned when an account changed after it was loaded,
// so that a write based on the loaded copy would undo that change.
var ErrUserChanged = errors.New("store: the account was changed meanwhile")

const userColumns = `id, username, email, display_name, password_hash, role, disabled, must_change_password,
	totp_secret, totp_enabled, totp_last_step, language, client_quota, failed_logins, locked_until,
	last_login_at, created_at, updated_at, email_verified, bandwidth`

// userSelect is userColumns and how many passkeys the account has, in all
// and for the site given as the first argument, for reading accounts
// (selectUser, selectUsers).
const userSelect = userColumns + `, (SELECT COUNT(*) FROM passkeys WHERE passkeys.user_id = app_users.id),
	(SELECT COUNT(*) FROM passkeys WHERE passkeys.user_id = app_users.id AND passkeys.rp_id <> '' AND passkeys.rp_id = ?)`

// selectUser reads the account rest (a WHERE clause) selects with args.
func (s *Store) selectUser(ctx context.Context, q querier, rest string, args ...any) (*User, error) {
	return scanUser(s.queryRow(ctx, q, `SELECT `+userSelect+` FROM app_users `+rest, append([]any{s.passkeySite()}, args...)...))
}

// selectUsers reads the accounts rest (a WHERE or ORDER BY clause) selects
// with args.
func (s *Store) selectUsers(ctx context.Context, q querier, rest string, args ...any) ([]*User, error) {
	rows, err := s.query(ctx, q, `SELECT `+userSelect+` FROM app_users `+rest, append([]any{s.passkeySite()}, args...)...)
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

type scanner interface{ Scan(dest ...any) error }

func scanUser(r scanner) (*User, error) {
	u := &User{}
	err := r.Scan(&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.PasswordHash, &u.Role, &u.Disabled,
		&u.MustChangePassword, &u.TOTPSecret, &u.TOTPEnabled, &u.TOTPLastStep, &u.Language, &u.ClientQuota,
		&u.FailedLogins, &u.LockedUntil, &u.LastLoginAt, &u.CreatedAt, &u.UpdatedAt, &u.EmailVerified, &u.Bandwidth, &u.Passkeys, &u.UsablePasskeys)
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
	_, err := s.createUser(ctx, u, nil, nil)
	return err
}

// CreateMember creates u, as CreateUser does, as a member of the groups
// groupIDs, and returns those: one deleted meanwhile is left out.
func (s *Store) CreateMember(ctx context.Context, u *User, groupIDs []string) (joined []string, err error) {
	return s.createUser(ctx, u, nil, groupIDs)
}

// CreateSSOUser creates u, as CreateMember does, and links the identity i to
// it in the same transaction, so no other sign-in can link to the new
// account first.
func (s *Store) CreateSSOUser(ctx context.Context, u *User, i *SSOIdentity, groupIDs []string) (joined []string, err error) {
	return s.createUser(ctx, u, i, groupIDs)
}

// createUser inserts u, and links the identity link to it if one is given.
// An email address must not be another account's (ErrEmailInUse): the
// check and the insert run alone (lockedTx), so two concurrent creations
// cannot both take one address.
func (s *Store) createUser(ctx context.Context, u *User, link *SSOIdentity, groupIDs []string) (joined []string, err error) {
	if u.ID == "" {
		u.ID = secure.RandomID()
	}
	t := now()
	u.CreatedAt, u.UpdatedAt = t, t
	err = s.lockedTx(ctx, func(tx *sql.Tx) error {
		if err := s.emailFree(ctx, tx, u.Email, u.ID); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `INSERT INTO app_users (`+userColumns+`) VALUES (`+placeholders(20)+`)`,
			u.ID, u.Username, u.Email, u.DisplayName, u.PasswordHash, u.Role, u.Disabled, u.MustChangePassword,
			u.TOTPSecret, u.TOTPEnabled, u.TOTPLastStep, u.Language, u.ClientQuota, u.FailedLogins, u.LockedUntil,
			u.LastLoginAt, u.CreatedAt, u.UpdatedAt, u.EmailVerified, u.Bandwidth.encode()); err != nil {
			return wrapErr(err)
		}
		var err error
		if joined, err = s.setUserGroups(ctx, tx, u.ID, groupIDs); err != nil || link == nil {
			return err
		}
		link.UserID = u.ID
		return s.linkSSO(ctx, tx, link, nil)
	})
	return joined, err
}

// emailFree returns ErrEmailInUse if an account other than exceptID has the
// address email, in any of its spellings.
func (s *Store) emailFree(ctx context.Context, q querier, email, exceptID string) error {
	if email == "" {
		return nil
	}
	n, err := s.countEmail(ctx, q, email, exceptID)
	if err != nil {
		return err
	}
	if n > 0 {
		return ErrEmailInUse
	}
	return nil
}

// emailMatch returns the condition and arguments that match the address
// email in any of its spellings (mail.Spellings): an internationalized
// domain can be stored in U-labels or A-labels and names one mailbox
// either way.
func emailMatch(email string) (string, []any) {
	sp := mail.Spellings(email)
	args := make([]any, len(sp))
	for i, e := range sp {
		args[i] = e
	}
	return `email IN (` + placeholders(len(sp)) + `)`, args
}

// countEmail counts the accounts other than exceptID with the address email.
func (s *Store) countEmail(ctx context.Context, q querier, email, exceptID string) (int, error) {
	cond, args := emailMatch(email)
	var n int
	err := s.queryRow(ctx, q, `SELECT COUNT(*) FROM app_users WHERE `+cond+` AND id <> ?`, append(args, exceptID)...).Scan(&n)
	return n, err
}

// UpdateUser writes every profile, role and credential field of u from u.
// Security counters (login failures, lockout, TOTP replay step, last login)
// are only changed through their dedicated methods.
//
// It overwrites what changed since u was loaded, and does not keep an
// enabled administrator, so request handlers do not use it: the user form
// uses UpdateUserForm, which writes only the fields the administrator
// changed, and other changes write only their own fields (UpdateProfile,
// ChangePassword, SetPassword, SetUserRole), so a request that started
// before an administrator disabled or demoted the account cannot undo that.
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

// ProfileChange is what users change of their own account on the profile
// page.
type ProfileChange struct {
	DisplayName string
	Language    string
	// KeepName and KeepLanguage: the user did not change it, and it stays as
	// it is now.
	KeepName, KeepLanguage bool
	// SetEmail changes the address from OldEmail, the one the user saw
	// (and re-authenticated for), to Email, which is unconfirmed.
	SetEmail bool
	OldEmail string
	Email    string
	// Session, when set, is the token hash of the session making the
	// change, which must still exist (see ownSession).
	Session string
}

// UpdateProfile writes the profile fields of the account id that the user
// changed: display name, language and, with SetEmail, its address. Nothing
// else is written, so a save that started before an administrator disabled,
// demoted or changed the account does not undo that. It returns the account
// before and after, or ErrUserChanged when the address is no longer
// OldEmail, ErrEmailInUse for another account's address and ErrNotFound for
// a deleted account.
func (s *Store) UpdateProfile(ctx context.Context, id string, p ProfileChange) (before, after *User, err error) {
	err = s.lockedTx(ctx, func(tx *sql.Tx) error {
		cur, err := s.selectUser(ctx, tx, `WHERE id = ?`+s.forUpdate(), id)
		if err != nil {
			return err
		}
		if err := s.ownSession(ctx, tx, id, p.Session); err != nil {
			return err
		}
		u := *cur
		if !p.KeepName {
			u.DisplayName = p.DisplayName
		}
		if !p.KeepLanguage {
			u.Language = p.Language
		}
		if p.SetEmail {
			if cur.Email != p.OldEmail {
				return ErrUserChanged
			}
			if p.Email != cur.Email {
				if err := s.emailFree(ctx, tx, p.Email, id); err != nil {
					return err
				}
			}
			u.Email, u.EmailVerified = p.Email, false
		}
		u.UpdatedAt = now()
		if _, err := s.exec(ctx, tx, `UPDATE app_users SET display_name = ?, language = ?, email = ?, email_verified = ?, updated_at = ? WHERE id = ?`,
			u.DisplayName, u.Language, u.Email, u.EmailVerified, u.UpdatedAt, id); err != nil {
			return wrapErr(err)
		}
		before, after = cur, &u
		if u.Email == cur.Email {
			return nil
		}
		// A link sent to the old address must not keep working.
		_, err = s.exec(ctx, tx, `DELETE FROM account_tokens WHERE user_id = ?`, id)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return before, after, nil
}

// ChangePassword replaces the password hash oldHash of the account id with
// newHash (and clears must_change_password), unless the password changed
// since the caller checked it (ErrUserChanged): an administrator's reset
// is not undone by a change that was checked against the old password.
// oldHash is "" for an account without a password. Like every new
// password, it revokes the account's pending links and ends its sessions
// but keep (the token hash of the session making the change, which must
// still exist: see ownSession) in the same transaction.
func (s *Store) ChangePassword(ctx context.Context, id, oldHash, newHash, keep, renewed string) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		var cur string
		if err := s.queryRow(ctx, tx, `SELECT password_hash FROM app_users WHERE id = ?`+s.forUpdate(), id).Scan(&cur); err != nil {
			return wrapErr(err)
		}
		if cur != oldHash {
			return ErrUserChanged
		}
		if err := s.ownSession(ctx, tx, id, keep); err != nil {
			return err
		}
		return s.setPassword(ctx, tx, id, newHash, false, keep, renewed)
	})
}

// SetPassword sets the password hash of the account id and whether it must
// be changed at the next sign-in, and nothing else of the account but that the
// failed sign-ins with the old one are forgotten, and a lock with them. It
// revokes the account's pending links in the same transaction, so a link in
// use cannot set its password over this one (SetPasswordWithToken), and
// ends the account's sessions but keep (a session token hash, or ""): the
// session of an administrator resetting their own password. That one goes on
// with another token, whose hash is renewed: a copy of the one before is
// worthless. It returns ErrNotFound for a deleted account.
func (s *Store) SetPassword(ctx context.Context, id, hash string, mustChange bool, keep, renewed string) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error { return s.setPassword(ctx, tx, id, hash, mustChange, keep, renewed) })
}

func (s *Store) setPassword(ctx context.Context, tx *sql.Tx, id, hash string, mustChange bool, keep, renewed string) error {
	var n int
	if err := s.queryRow(ctx, tx, `SELECT COUNT(*) FROM app_users WHERE id = ?`, id).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	if _, err := s.exec(ctx, tx, `UPDATE app_users SET password_hash = ?, must_change_password = ?, failed_logins = 0, locked_until = 0, updated_at = ? WHERE id = ?`,
		hash, mustChange, now(), id); err != nil {
		return err
	}
	if _, err := s.exec(ctx, tx, `DELETE FROM account_tokens WHERE user_id = ?`, id); err != nil {
		return err
	}
	if err := s.endSessions(ctx, tx, id, keep); err != nil || keep == "" {
		return err
	}
	_, err := s.exec(ctx, tx, `UPDATE sessions SET id_hash = ? WHERE id_hash = ? AND user_id = ?`, renewed, keep, id)
	return err
}

// SetPasswordWithToken sets the password of the account a link was sent to,
// as SetPassword does (must_change_password off, every session ended), if
// the link's token
// tokenHash is still unused and unexpired at at and the account is enabled:
// it marks the token used and writes the password in one transaction. It
// returns false, writing nothing, for a token that was used, replaced or
// revoked meanwhile (by an administrator's reset, an address change, a
// disable or a newer link) and for a disabled or deleted account, so a link
// in use cannot set its password over a reset made at the same moment.
func (s *Store) SetPasswordWithToken(ctx context.Context, tokenHash, userID, hash string, at int64) (bool, error) {
	set := false
	err := s.lockedTx(ctx, func(tx *sql.Tx) error {
		set = false
		var disabled bool
		switch err := s.queryRow(ctx, tx, `SELECT disabled FROM app_users WHERE id = ?`+s.forUpdate(), userID).Scan(&disabled); {
		case errors.Is(err, sql.ErrNoRows):
			return nil
		case err != nil:
			return err
		case disabled:
			return nil
		}
		res, err := s.exec(ctx, tx, `UPDATE account_tokens SET used_at = ? WHERE token_hash = ? AND user_id = ? AND used_at = 0 AND expires_at > ? AND created_at <= ?`,
			at, tokenHash, userID, at, notAhead(at))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return err
		}
		if err := s.setPassword(ctx, tx, userID, hash, false, "", ""); err != nil {
			return err
		}
		set = true
		return nil
	})
	return set && err == nil, err
}

// SetUserRole changes the role of the account id from from to to, and
// nothing else. It returns ErrUserChanged when the account's role is no
// longer from or the account is disabled, so a role sync that started
// before an administrator changed or disabled the account does not undo
// that, and ErrNotFound for a deleted account. As in UpdateUserForm, the
// account's sessions end: they were made with the other role.
//
// It returns ErrLastAdmin, writing nothing, when the change would leave no
// enabled administrator; the count runs in the same locked transaction as
// the change, like every other change of a role or a disable.
func (s *Store) SetUserRole(ctx context.Context, id, from, to string) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		cur, err := s.selectUser(ctx, tx, `WHERE id = ?`+s.forUpdate(), id)
		if err != nil {
			return err
		}
		if cur.Role != from || cur.Disabled {
			return ErrUserChanged
		}
		if err := s.keepAnAdmin(ctx, tx, cur, to, false); err != nil {
			return err
		}
		if _, err = s.exec(ctx, tx, `UPDATE app_users SET role = ?, updated_at = ? WHERE id = ?`, to, now(), id); err != nil || to == from {
			return err
		}
		return s.endSessions(ctx, tx, id, "")
	})
}

// SetPendingTOTP stores the sealed TOTP secret of an enrolment that has
// not been confirmed yet, unless 2FA was enabled meanwhile (ErrUserChanged):
// opening the enrolment page again does not undo an enrolment confirmed in
// the meantime. It returns ErrNotFound for a deleted account.
func (s *Store) SetPendingTOTP(ctx context.Context, userID, sealedSecret string) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		cur, err := s.selectUser(ctx, tx, `WHERE id = ?`+s.forUpdate(), userID)
		if err != nil {
			return err
		}
		if cur.TOTPEnabled {
			return ErrUserChanged
		}
		_, err = s.exec(ctx, tx, `UPDATE app_users SET totp_secret = ?, totp_last_step = 0, updated_at = ? WHERE id = ?`,
			sealedSecret, now(), userID)
		return err
	})
}

// EnableTOTP confirms the enrolment of the sealed secret sealedSecret: it
// enables the authenticator app, records step as the last time step used
// and ends the account's sessions but keep (the token hash of the session
// enrolling), in one transaction, but only while the account's pending
// secret is still sealedSecret and the app is off. Otherwise
// (ErrUserChanged) nothing is written: an administrator's 2FA reset, or
// another enrolment, made while the code was checked is not undone, and a
// sign-out of the session keep ends its enrolment (ownSession). When
// the account had no second factor yet (no passkey either), its recovery
// codes are replaced with codeHashes and codes is true. It returns
// ErrNotFound for a deleted account.
func (s *Store) EnableTOTP(ctx context.Context, userID, sealedSecret string, step int64, codeHashes []string, keep string) (codes bool, err error) {
	err = s.lockedTx(ctx, func(tx *sql.Tx) error {
		codes = false
		cur, err := s.selectUser(ctx, tx, `WHERE id = ?`+s.forUpdate(), userID)
		if err != nil {
			return err
		}
		if cur.TOTPEnabled || sealedSecret == "" || cur.TOTPSecret != sealedSecret {
			return ErrUserChanged
		}
		if err := s.ownSession(ctx, tx, userID, keep); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `UPDATE app_users SET totp_enabled = ?, totp_last_step = ?, updated_at = ? WHERE id = ?`,
			true, step, now(), userID); err != nil {
			return err
		}
		if cur.Passkeys == 0 {
			if err := s.replaceRecoveryCodes(ctx, tx, userID, codeHashes); err != nil {
				return err
			}
			codes = true
		}
		return s.endSessions(ctx, tx, userID, keep)
	})
	return codes, err
}

// Reset2FA removes every second factor of the account: it clears the
// authenticator app's secret, deletes the passkeys and the recovery codes
// and ends the account's sessions but keep (a session token hash, or ""),
// in one transaction.
func (s *Store) Reset2FA(ctx context.Context, userID, keep string) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		if _, err := s.exec(ctx, tx, `UPDATE app_users SET totp_secret = ?, totp_enabled = ?, totp_last_step = 0, updated_at = ? WHERE id = ?`,
			"", false, now(), userID); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `DELETE FROM passkeys WHERE user_id = ?`, userID); err != nil {
			return err
		}
		if err := s.replaceRecoveryCodes(ctx, tx, userID, nil); err != nil {
			return err
		}
		return s.endSessions(ctx, tx, userID, keep)
	})
}

// DisableTOTP turns the authenticator app off: it clears the secret and
// ends the account's sessions but keep (the token hash of the session
// making the change, which must still exist, or ""), in one transaction,
// unless it is the last second factor the account can use and rule keeps
// that (ErrLastFactor), counted in the same transaction. The recovery codes
// go with the last second factor. It returns ErrUserChanged for an account
// whose role is no longer the one rule is for, and ErrNotFound for a
// deleted account.
func (s *Store) DisableTOTP(ctx context.Context, userID string, rule FactorRule, keep string) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		cur, err := s.selectUser(ctx, tx, `WHERE id = ?`+s.forUpdate(), userID)
		if err != nil {
			return err
		}
		if !rule.isFor(cur.Role) || !cur.TOTPEnabled {
			return ErrUserChanged
		}
		if err := s.ownSession(ctx, tx, userID, keep); err != nil {
			return err
		}
		if cur.UsablePasskeys == 0 && rule.Keep2FA {
			return ErrLastFactor
		}
		if _, err := s.exec(ctx, tx, `UPDATE app_users SET totp_secret = ?, totp_enabled = ?, totp_last_step = 0, updated_at = ? WHERE id = ?`,
			"", false, now(), userID); err != nil {
			return err
		}
		if cur.Passkeys == 0 {
			if err := s.replaceRecoveryCodes(ctx, tx, userID, nil); err != nil {
				return err
			}
		}
		return s.endSessions(ctx, tx, userID, keep)
	})
}

// SetTOTP stores (or clears, with enabled=false and secret="") the sealed
// TOTP secret and resets the replay counter. Request handlers use
// SetPendingTOTP, EnableTOTP, DisableTOTP and Reset2FA, which do not undo
// a change made meanwhile.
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

// maxStepAhead is how many time steps (30 seconds each) the last code used can
// be ahead of the present one. Codes are accepted one step early or late.
const maxStepAhead = 10

// AdvanceTOTPStep atomically records that the TOTP time step was consumed.
// It returns false if the step (or a later one) was already used, which
// prevents replay of a code within its validity window. A step far ahead was
// recorded with a clock that was: it would refuse every code until then.
func (s *Store) AdvanceTOTPStep(ctx context.Context, userID string, step int64) (bool, error) {
	res, err := s.exec(ctx, s.db, `UPDATE app_users SET totp_last_step = ? WHERE id = ? AND (totp_last_step < ? OR totp_last_step > ?)`, step, userID, step, step+maxStepAhead)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// GetUser returns the user with the given ID.
func (s *Store) GetUser(ctx context.Context, id string) (*User, error) {
	return s.selectUser(ctx, s.db, `WHERE id = ?`, id)
}

// GetUserByUsername returns the user with the given (normalized) username.
func (s *Store) GetUserByUsername(ctx context.Context, username string) (*User, error) {
	return s.selectUser(ctx, s.db, `WHERE username = ?`, username)
}

// FindUsersByEmail returns users whose email matches exactly (normalized),
// in any of its spellings (mail.Spellings).
func (s *Store) FindUsersByEmail(ctx context.Context, email string) ([]*User, error) {
	cond, args := emailMatch(email)
	return s.selectUsers(ctx, s.db, `WHERE `+cond, args...)
}

// EmailInUse reports whether another account (any ID but exceptID) already
// uses the normalized email address, in any of its spellings.
func (s *Store) EmailInUse(ctx context.Context, email, exceptID string) (bool, error) {
	if email == "" {
		return false, nil
	}
	n, err := s.countEmail(ctx, s.db, email, exceptID)
	return n > 0, err
}

// ListUsers returns all users ordered by username.
func (s *Store) ListUsers(ctx context.Context) ([]*User, error) {
	return s.selectUsers(ctx, s.db, `ORDER BY username`)
}

// DeleteUser removes a user and everything that belongs to their account.
// Clients they own are kept but become unowned, and are disabled unless they
// are to go on without their owner; it returns the names of those it
// disabled.
//
// It runs alone (lockedTx), like LinkSSOIdentity, so no identity is linked
// to the account after it is gone. It returns ErrLastAdmin, deleting
// nothing, for the last enabled administrator, and ErrNotFound for an
// account that does not exist.
func (s *Store) DeleteUser(ctx context.Context, id string) (disabled []string, err error) {
	err = s.lockedTx(ctx, func(tx *sql.Tx) error {
		cur, err := s.selectUser(ctx, tx, `WHERE id = ?`+s.forUpdate(), id)
		if err != nil {
			return err
		}
		if err := s.keepAnAdmin(ctx, tx, cur, "", true); err != nil {
			return err
		}
		if err := s.revokeLinksOf(ctx, tx, `owner_id = ?`, id); err != nil {
			return err
		}
		rows, err := s.query(ctx, tx, `SELECT name FROM clients WHERE owner_id = ? AND enabled = ? AND keep_without_owner = ? ORDER BY name, id`, id, true, false)
		if err != nil {
			return err
		}
		if disabled, err = scanStrings(rows); err != nil {
			return err
		}
		if _, err := s.exec(ctx, tx, `UPDATE clients SET enabled = ?, updated_at = ? WHERE owner_id = ? AND keep_without_owner = ?`, false, now(), id, false); err != nil {
			return err
		}
		// Nobody is left who may answer for an address that a self-service
		// user chose: emails about the client would go there.
		if selfService(cur.Role) {
			if _, err := s.exec(ctx, tx, `UPDATE clients SET email = '' WHERE owner_id = ?`, id); err != nil {
				return err
			}
		}
		for _, q := range []string{
			`DELETE FROM group_members WHERE user_id = ?`,
			`DELETE FROM sso_identities WHERE user_id = ?`,
			`DELETE FROM recovery_codes WHERE user_id = ?`,
			`DELETE FROM passkeys WHERE user_id = ?`,
			`DELETE FROM sessions WHERE user_id = ?`,
			`DELETE FROM client_unlocks WHERE user_id = ?`,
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
		if err := s.forgetBandwidth(ctx, tx, UserSubject(id)); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return disabled, nil
}

// UserGroupIDs returns the IDs of groups the user belongs to.
func (s *Store) UserGroupIDs(ctx context.Context, userID string) ([]string, error) {
	return s.groupIDs(ctx, s.db, userID)
}

func (s *Store) groupIDs(ctx context.Context, q querier, userID string) ([]string, error) {
	rows, err := s.query(ctx, q, `SELECT group_id FROM group_members WHERE user_id = ? ORDER BY group_id`, userID)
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
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		_, err := s.setUserGroups(ctx, tx, userID, groupIDs)
		return err
	})
}

// SyncUserGroups sets the groups of the account userID like SetUserGroups,
// but only while the account is enabled: it returns ErrUserChanged for an
// account disabled meanwhile and ErrNotFound for a deleted one. Single
// sign-on uses it, so that a sign-in an administrator disabled the account
// during changes nothing. before are the groups that it had, after those that
// it has now.
func (s *Store) SyncUserGroups(ctx context.Context, userID string, groupIDs []string) (before, after []string, err error) {
	err = s.lockedTx(ctx, func(tx *sql.Tx) error {
		var disabled bool
		if err := s.queryRow(ctx, tx, `SELECT disabled FROM app_users WHERE id = ?`+s.forUpdate(), userID).Scan(&disabled); err != nil {
			return wrapErr(err)
		}
		if disabled {
			return ErrUserChanged
		}
		rows, err := s.query(ctx, tx, `SELECT group_id FROM group_members WHERE user_id = ? ORDER BY group_id`, userID)
		if err != nil {
			return err
		}
		if before, err = scanStrings(rows); err != nil {
			return err
		}
		after, err = s.setUserGroups(ctx, tx, userID, groupIDs)
		return err
	})
	return before, after, err
}

// setUserGroups makes the account userID a member of the groups groupIDs that
// exist, and of no other, and returns those (call in a lockedTx, as a group
// is deleted in one).
func (s *Store) setUserGroups(ctx context.Context, tx *sql.Tx, userID string, groupIDs []string) ([]string, error) {
	if _, err := s.exec(ctx, tx, `DELETE FROM group_members WHERE user_id = ?`, userID); err != nil {
		return nil, err
	}
	if len(groupIDs) == 0 {
		return nil, nil
	}
	exists, err := s.allGroups(ctx, tx)
	if err != nil {
		return nil, err
	}
	var joined []string
	for _, g := range groupIDs {
		if !exists[g] {
			continue
		}
		delete(exists, g) // named twice
		if _, err := s.exec(ctx, tx, `INSERT INTO group_members (user_id, group_id) VALUES (?, ?)`, userID, g); err != nil {
			return nil, wrapErr(err)
		}
		joined = append(joined, g)
	}
	return joined, nil
}

// allGroups returns the IDs of the groups that exist.
func (s *Store) allGroups(ctx context.Context, tx *sql.Tx) (map[string]bool, error) {
	rows, err := s.query(ctx, tx, `SELECT id FROM app_groups`)
	if err != nil {
		return nil, err
	}
	all, err := scanStrings(rows)
	if err != nil {
		return nil, err
	}
	return lookup(all), nil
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

// ReplaceRecoveryCodes stores new recovery code hashes, removing old ones,
// while the account's second factors are as the caller saw them: with
// totpSecret, the sealed secret of its authenticator app, that app still
// on with that secret; with totpSecret "", the app still off and a passkey
// left. Otherwise it returns ErrUserChanged (ErrNotFound for a deleted
// account) and writes nothing. It runs in a lockedTx, like the 2FA
// enrolments and reset, so codes made just before an administrator's 2FA
// reset are deleted by it, and none are written after it. Like the other
// 2FA changes it ends the account's sessions but keep (the token hash of
// the session making the change, which must still exist, or ""), in the same
// transaction: one signed in with an old code does not outlive it.
func (s *Store) ReplaceRecoveryCodes(ctx context.Context, userID, totpSecret string, hashes []string, keep string) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		cur, err := s.selectUser(ctx, tx, `WHERE id = ?`+s.forUpdate(), userID)
		if err != nil {
			return err
		}
		if totpSecret != "" && (!cur.TOTPEnabled || cur.TOTPSecret != totpSecret) ||
			totpSecret == "" && (cur.TOTPEnabled || cur.Passkeys == 0) {
			return ErrUserChanged
		}
		if err := s.ownSession(ctx, tx, userID, keep); err != nil {
			return err
		}
		if err := s.replaceRecoveryCodes(ctx, tx, userID, hashes); err != nil {
			return err
		}
		return s.endSessions(ctx, tx, userID, keep)
	})
}

func (s *Store) replaceRecoveryCodes(ctx context.Context, tx *sql.Tx, userID string, hashes []string) error {
	if _, err := s.exec(ctx, tx, `DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
		return err
	}
	for _, h := range hashes {
		if _, err := s.exec(ctx, tx, `INSERT INTO recovery_codes (user_id, code_hash, used_at) VALUES (?, ?, 0)`, userID, h); err != nil {
			return err
		}
	}
	return nil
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
// insert run alone, so two sign-ins cannot both link. It returns
// ErrNotFound when the account does not exist (it may have been deleted
// meanwhile).
func (s *Store) LinkSSOIdentity(ctx context.Context, i *SSOIdentity) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error { return s.linkSSO(ctx, tx, i, nil) })
}

// LinkSSOIdentityByEmail is LinkSSOIdentity for an identity matched to the
// account by its address email: it links only if the account is still
// enabled, its address still email and confirmed (ErrUserChanged), checked
// in the same transaction, so an administrator who disables the account or
// withdraws the confirmation while the sign-in runs is not overtaken.
func (s *Store) LinkSSOIdentityByEmail(ctx context.Context, i *SSOIdentity, email string) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error { return s.linkSSO(ctx, tx, i, &email) })
}

// linkSSO links i to its account (see LinkSSOIdentity), and with byEmail
// only to an enabled account whose confirmed address is still *byEmail.
func (s *Store) linkSSO(ctx context.Context, q querier, i *SSOIdentity, byEmail *string) error {
	var email string
	var verified, disabled bool
	if err := s.queryRow(ctx, q, `SELECT email, email_verified, disabled FROM app_users WHERE id = ?`+s.forUpdate(), i.UserID).Scan(&email, &verified, &disabled); err != nil {
		return wrapErr(err)
	}
	if byEmail != nil && (disabled || !verified || email != *byEmail) {
		return ErrUserChanged
	}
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

// UnlinkSSOIdentities removes all external identities from a user and, if
// there were any, ends the account's sessions but keep (a session token
// hash, or ""), in the same lockedTx: sessions do not record how they
// began, and one signed in through an identity that was taken over must
// not outlive the unlink.
func (s *Store) UnlinkSSOIdentities(ctx context.Context, userID, keep string) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		// As in every write that ends sessions: it locks the account, so
		// that no client is unlocked at the same time (see UnlockClient).
		if _, err := s.selectUser(ctx, tx, `WHERE id = ?`+s.forUpdate(), userID); err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		res, err := s.exec(ctx, tx, `DELETE FROM sso_identities WHERE user_id = ?`, userID)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		return s.endSessions(ctx, tx, userID, keep)
	})
}

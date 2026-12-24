package store

import (
	"context"
	"database/sql"
	"errors"
)

// ErrCooldown is returned by CreateAccountToken when the account's newest
// link is younger than the cooldown asked for.
var ErrCooldown = errors.New("store: a link was created for the account a moment ago")

// LinkFor is what CreateAccountToken requires of the account, checked in
// the transaction that stores the link: a link must reach only the mailbox
// it was meant for, of an enabled account in the state it was read in.
type LinkFor struct {
	// Email is the address the link is mailed to: still the account's.
	Email string
	// Cooldown, in seconds, refuses the link (ErrCooldown) when the
	// account's newest link is younger: self-service resets.
	Cooldown int64
}

// CreateAccountToken stores a token and invalidates every other unused token
// of the same user, so only the most recent link works.
//
// It runs in a lockedTx, with the account's address and password changes,
// and stores the token only for an enabled account whose address is still
// want.Email and whose password state still fits the purpose (a reset needs
// a password, an invitation an account without one); otherwise it returns
// ErrUserChanged, or ErrNotFound for a deleted account. A token stored a
// moment before such a change is deleted by it, and one that would be
// stored a moment after is refused, so a link never outlives the address,
// the password or the enabled account it was sent for.
func (s *Store) CreateAccountToken(ctx context.Context, t *AccountToken, want LinkFor) error {
	if t.CreatedAt == 0 {
		t.CreatedAt = now()
	}
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		var email, hash string
		var disabled bool
		if err := s.queryRow(ctx, tx, `SELECT email, password_hash, disabled FROM app_users WHERE id = ?`+s.forUpdate(), t.UserID).
			Scan(&email, &hash, &disabled); err != nil {
			return wrapErr(err)
		}
		fits := (t.Purpose == TokenReset && hash != "") || (t.Purpose == TokenInvite && hash == "")
		if disabled || email != want.Email || !fits {
			return ErrUserChanged
		}
		if want.Cooldown > 0 {
			var last int64
			if err := s.queryRow(ctx, tx, `SELECT COALESCE(MAX(created_at), 0) FROM account_tokens WHERE user_id = ? AND created_at <= ?`, t.UserID, notAhead(t.CreatedAt)).Scan(&last); err != nil {
				return err
			}
			if t.CreatedAt-last < want.Cooldown {
				return ErrCooldown
			}
		}
		if _, err := s.exec(ctx, tx, `DELETE FROM account_tokens WHERE user_id = ? AND used_at = 0`, t.UserID); err != nil {
			return err
		}
		_, err := s.exec(ctx, tx, `INSERT INTO account_tokens (token_hash, user_id, purpose, created_by, created_at, expires_at, used_at)
			VALUES (?, ?, ?, ?, ?, ?, 0)`, t.TokenHash, t.UserID, t.Purpose, t.CreatedBy, t.CreatedAt, t.ExpiresAt)
		return wrapErr(err)
	})
}

// GetAccountToken returns an unused, unexpired token.
func (s *Store) GetAccountToken(ctx context.Context, tokenHash string, at int64) (*AccountToken, error) {
	t := &AccountToken{}
	err := s.queryRow(ctx, s.db, `SELECT token_hash, user_id, purpose, created_by, created_at, expires_at, used_at FROM account_tokens
		WHERE token_hash = ? AND used_at = 0 AND expires_at > ? AND created_at <= ?`, tokenHash, at, notAhead(at)).
		Scan(&t.TokenHash, &t.UserID, &t.Purpose, &t.CreatedBy, &t.CreatedAt, &t.ExpiresAt, &t.UsedAt)
	if err != nil {
		return nil, wrapErr(err)
	}
	return t, nil
}

// ConsumeAccountToken atomically marks a token as used. It returns false
// when the token was already used, replaced or has expired.
func (s *Store) ConsumeAccountToken(ctx context.Context, tokenHash string, at int64) (bool, error) {
	res, err := s.exec(ctx, s.db, `UPDATE account_tokens SET used_at = ? WHERE token_hash = ? AND used_at = 0 AND expires_at > ? AND created_at <= ?`, at, tokenHash, at, notAhead(at))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// LatestAccountToken returns when the newest token for a user was created
// (0 when there is none).
func (s *Store) LatestAccountToken(ctx context.Context, userID string) (int64, error) {
	var at int64
	err := s.queryRow(ctx, s.db, `SELECT COALESCE(MAX(created_at), 0) FROM account_tokens WHERE user_id = ? AND created_at <= ?`, userID, notAhead(now())).Scan(&at)
	return at, err
}

// DeleteAccountTokens removes every token of a user.
func (s *Store) DeleteAccountTokens(ctx context.Context, userID string) error {
	_, err := s.exec(ctx, s.db, `DELETE FROM account_tokens WHERE user_id = ?`, userID)
	return err
}

// PurgeAccountTokens deletes tokens that expired or were used before before,
// and those made while the clock was ahead, which would be valid again later.
func (s *Store) PurgeAccountTokens(ctx context.Context, before int64) error {
	_, err := s.exec(ctx, s.db, `DELETE FROM account_tokens WHERE expires_at < ? OR (used_at > 0 AND used_at < ?) OR created_at > ?`, before, before, notAhead(now()))
	return err
}

// MarkNotified records that the notification (kind, ref) was sent. It
// returns false when it had already been recorded, which makes sending each
// notification at most once safe across concurrent workers.
func (s *Store) MarkNotified(ctx context.Context, kind, ref string) (bool, error) {
	_, err := s.exec(ctx, s.db, `INSERT INTO notifications_sent (kind, ref, sent_at) VALUES (?, ?, ?)`, kind, truncate(ref, 160), now())
	if err = wrapErr(err); errors.Is(err, ErrConflict) {
		return false, nil
	}
	return err == nil, err
}

// ForgetNotified lets the notification (kind, ref) be sent again: it was
// recorded, but could not be sent.
func (s *Store) ForgetNotified(ctx context.Context, kind, ref string) error {
	_, err := s.exec(ctx, s.db, `DELETE FROM notifications_sent WHERE kind = ? AND ref = ?`, kind, truncate(ref, 160))
	return err
}

// PurgeNotifications forgets notifications sent before before.
func (s *Store) PurgeNotifications(ctx context.Context, before int64) error {
	_, err := s.exec(ctx, s.db, `DELETE FROM notifications_sent WHERE sent_at < ?`, before)
	return err
}

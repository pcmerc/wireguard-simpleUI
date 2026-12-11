package store

import (
	"context"
	"database/sql"
	"errors"
)

// CreateAccountToken stores a token and invalidates every other unused token
// of the same user, so only the most recent link works.
func (s *Store) CreateAccountToken(ctx context.Context, t *AccountToken) error {
	if t.CreatedAt == 0 {
		t.CreatedAt = now()
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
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
		WHERE token_hash = ? AND used_at = 0 AND expires_at > ?`, tokenHash, at).
		Scan(&t.TokenHash, &t.UserID, &t.Purpose, &t.CreatedBy, &t.CreatedAt, &t.ExpiresAt, &t.UsedAt)
	if err != nil {
		return nil, wrapErr(err)
	}
	return t, nil
}

// ConsumeAccountToken atomically marks a token as used. It returns false
// when the token was already used, replaced or has expired.
func (s *Store) ConsumeAccountToken(ctx context.Context, tokenHash string, at int64) (bool, error) {
	res, err := s.exec(ctx, s.db, `UPDATE account_tokens SET used_at = ? WHERE token_hash = ? AND used_at = 0 AND expires_at > ?`, at, tokenHash, at)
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
	err := s.queryRow(ctx, s.db, `SELECT COALESCE(MAX(created_at), 0) FROM account_tokens WHERE user_id = ?`, userID).Scan(&at)
	return at, err
}

// DeleteAccountTokens removes every token of a user.
func (s *Store) DeleteAccountTokens(ctx context.Context, userID string) error {
	_, err := s.exec(ctx, s.db, `DELETE FROM account_tokens WHERE user_id = ?`, userID)
	return err
}

// PurgeAccountTokens deletes tokens that expired or were used before before.
func (s *Store) PurgeAccountTokens(ctx context.Context, before int64) error {
	_, err := s.exec(ctx, s.db, `DELETE FROM account_tokens WHERE expires_at < ? OR (used_at > 0 AND used_at < ?)`, before, before)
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

// PurgeNotifications forgets notifications sent before before.
func (s *Store) PurgeNotifications(ctx context.Context, before int64) error {
	_, err := s.exec(ctx, s.db, `DELETE FROM notifications_sent WHERE sent_at < ?`, before)
	return err
}

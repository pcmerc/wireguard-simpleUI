package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Clients of a group with sign-in hours are served only while they are
// unlocked: their owner signed in and unlocked them within that time. An
// unlock belongs to the owner and the key it was made for. It ends early
// with whatever ends the owner's other sessions (endSessions), and with a
// new key or owner. Unlocks are not part of a backup: after a restore every
// such client is locked.

// MaxSignInHours is the longest time a sign-in can unlock clients for.
const MaxSignInHours = 90 * 24

// unlockSkew is how far in the future an unlock may have been made: more
// means that the clock was wrong then, or is now.
const unlockSkew = 5 * time.Minute

var (
	// ErrNoSignIn is returned for unlocking a client that needs no sign-in.
	ErrNoSignIn = errors.New("store: the client needs no sign-in")
	// ErrClientOff is returned for unlocking a disabled or expired client.
	ErrClientOff = errors.New("store: the client is disabled or expired")
)

// Unlock is an unlocked client.
type Unlock struct {
	ClientID string
	UserID   string // who unlocked it: the owner at the time
	At       int64
	Until    int64
}

// SignInHours returns for how many hours a sign-in of its owner unlocks the
// client c; 0: it needs none.
func (a *Access) SignInHours(c *Client) int64 {
	if c.SignInExempt {
		return 0
	}
	return a.SignIn[a.PolicyGroup(c.GroupID)]
}

// UnlockedUntil returns until when the client c is unlocked, at time at: 0
// for a locked one. Fewer hours count for the clients that are unlocked
// already; more hours from the next time on.
func (a *Access) UnlockedUntil(c *Client, at time.Time) int64 {
	u, ok := a.Unlocks[c.ID]
	if !ok || c.OwnerID == "" || u.UserID != c.OwnerID || u.At > at.Add(unlockSkew).Unix() {
		return 0
	}
	until := min(u.Until, u.At+a.SignInHours(c)*3600)
	if until <= at.Unix() {
		return 0
	}
	return until
}

// Locked reports whether the client c is not served at time at because its
// owner has to sign in.
func (a *Access) Locked(c *Client, at time.Time) bool {
	return a.SignInHours(c) > 0 && a.UnlockedUntil(c, at) == 0
}

// unlocksQuery leaves out the unlocks of disabled accounts, although
// disabling an account removes them.
const unlocksQuery = `SELECT u.client_id, u.user_id, u.unlocked_at, u.unlocked_until FROM client_unlocks u
	JOIN app_users a ON a.id = u.user_id WHERE a.disabled = ?`

// Unlocks returns the unlocks by client ID, those that ended included.
func (s *Store) Unlocks(ctx context.Context) (map[string]Unlock, error) {
	return s.unlocks(ctx, s.db)
}

func (s *Store) unlocks(ctx context.Context, q querier) (map[string]Unlock, error) {
	rows, err := s.query(ctx, q, unlocksQuery, false)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]Unlock{}
	for rows.Next() {
		var u Unlock
		if err := rows.Scan(&u.ClientID, &u.UserID, &u.At, &u.Until); err != nil {
			return nil, err
		}
		out[u.ClientID] = u
	}
	return out, rows.Err()
}

// signInHours returns the sign-in hours of the group id, as
// Access.PolicyGroup finds it.
func (s *Store) signInHours(ctx context.Context, tx *sql.Tx, id string) (int64, error) {
	var h int64
	err := s.queryRow(ctx, tx, `SELECT sign_in_hours FROM group_policies WHERE group_id = ?`, id).Scan(&h)
	if errors.Is(err, sql.ErrNoRows) {
		if id == "" {
			return 0, nil
		}
		if err := s.checkGroup(ctx, tx, id); errors.Is(err, ErrNoGroup) {
			return s.signInHours(ctx, tx, "")
		} else if err != nil {
			return 0, err
		}
		return 0, nil
	}
	return h, err
}

// UnlockClient unlocks the client c for its owner userID, who just proved
// their identity in session (a token hash), and returns until when. It
// returns ErrUserChanged when the session has ended or the account is
// disabled, ErrChanged when c's owner, group or key are no longer those of
// c, ErrNotFound for a client that is gone or not the user's, ErrClientOff
// and ErrNoSignIn.
//
// The account's row stays locked until the commit, as in the writes that
// end sessions: an unlock is either removed by them or refused after them.
func (s *Store) UnlockClient(ctx context.Context, c *Client, userID, session string, at time.Time) (until int64, err error) {
	err = s.retryTx(ctx, func(tx *sql.Tx) error {
		u, err := s.selectUser(ctx, tx, `WHERE id = ?`+s.forUpdate(), userID)
		if errors.Is(err, ErrNotFound) || (err == nil && u.Disabled) || session == "" {
			return ErrUserChanged
		}
		if err != nil {
			return err
		}
		if err := s.ownSession(ctx, tx, userID, session); err != nil {
			return err
		}
		cur, err := scanClient(s.queryRow(ctx, tx, `SELECT `+clientColumns+` FROM clients WHERE id = ?`+s.forUpdate(), c.ID))
		if err != nil {
			return err
		}
		switch {
		case userID == "" || c.OwnerID != userID:
			return ErrNotFound
		case cur.OwnerID != c.OwnerID || cur.GroupID != c.GroupID || cur.PublicKey != c.PublicKey:
			return ErrChanged
		case !cur.Enabled || cur.Expired(at):
			return ErrClientOff
		}
		hours, err := s.signInHours(ctx, tx, cur.GroupID)
		if err != nil {
			return err
		}
		if cur.SignInExempt || hours <= 0 {
			return ErrNoSignIn
		}
		until = at.Unix() + hours*3600
		if err := s.lockClient(ctx, tx, c.ID); err != nil {
			return err
		}
		_, err = s.exec(ctx, tx, `INSERT INTO client_unlocks (client_id, user_id, unlocked_at, unlocked_until) VALUES (?, ?, ?, ?)`,
			c.ID, userID, at.Unix(), until)
		return wrapErr(err)
	})
	if err != nil {
		return 0, err
	}
	return until, nil
}

// LockClient ends the unlock of a client of the owner userID. It returns
// ErrNotFound when there is none.
func (s *Store) LockClient(ctx context.Context, clientID, userID string) error {
	res, err := s.exec(ctx, s.db, `DELETE FROM client_unlocks WHERE client_id = ? AND user_id = ?`, clientID, userID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) lockClient(ctx context.Context, tx *sql.Tx, clientID string) error {
	_, err := s.exec(ctx, tx, `DELETE FROM client_unlocks WHERE client_id = ?`, clientID)
	return err
}

// capUnlocks shortens the unlocks of the clients that where selects to hours
// from when they were made, for good: when the clients get more hours again,
// one that was locked stays locked.
func (s *Store) capUnlocks(ctx context.Context, tx *sql.Tx, hours int64, where string, args ...any) error {
	if hours <= 0 {
		return nil
	}
	_, err := s.exec(ctx, tx, `UPDATE client_unlocks SET unlocked_until = unlocked_at + ? WHERE unlocked_until > unlocked_at + ?
		AND client_id IN (SELECT id FROM clients WHERE `+where+`)`, append([]any{hours * 3600, hours * 3600}, args...)...)
	return err
}

// PurgeUnlocks removes the unlocks that ended before at, and those dated
// after it: they were made while the clock was wrong, and would begin to
// count once it gets there.
func (s *Store) PurgeUnlocks(ctx context.Context, at time.Time) error {
	_, err := s.exec(ctx, s.db, `DELETE FROM client_unlocks WHERE unlocked_until <= ? OR unlocked_at > ?`, at.Unix(), at.Add(unlockSkew).Unix())
	return err
}

// ClientsWithoutOwner returns the names of the clients of the group id that
// nobody could unlock: enabled, without an owner and not exempt.
func (s *Store) ClientsWithoutOwner(ctx context.Context, groupID string) ([]string, error) {
	rows, err := s.query(ctx, s.db, `SELECT name FROM clients WHERE group_id = ? AND owner_id = '' AND enabled = ? AND sign_in_exempt = ? ORDER BY name, id`,
		groupID, true, false)
	if err != nil {
		return nil, err
	}
	return scanStrings(rows)
}

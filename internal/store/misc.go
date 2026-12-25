package store

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

// ---- sessions ----

// SessionFor is what CreateSession requires of the account, checked in the
// transaction that stores the session.
type SessionFor struct {
	// PasswordHash, when set, must still be the account's password hash:
	// the one the sign-in checked the password against.
	PasswordHash string
	// Replaces, when set, is the token hash of the session the new one
	// replaces (the second sign-in step): it must still exist, and is
	// deleted in the same transaction.
	Replaces string
	// SSOProvider and SSOSubject, when set, name the external identity
	// the sign-in went through: it must still be linked to the account
	// (an administrator may have unlinked it meanwhile).
	SSOProvider, SSOSubject string
	// Passkey, when set, is the passkey the sign-in was verified with: it
	// must still belong to the account, and its use is recorded in the
	// same transaction (usePasskey). A full session with it needs no
	// second step: a passkey is a second factor of its own.
	Passkey *PasskeyUse
}

// CreateSession inserts a session for the enabled account ss.UserID, if
// what want requires still holds; otherwise it returns ErrUserChanged
// (ErrPasskeyCounter, see usePasskey), or ErrNotFound for a deleted
// account. A full session that replaces no pending one and was not signed
// in with a passkey (a sign-in without the second factor) is created only
// while the account has no second factor. It runs in a lockedTx, with the
// password, 2FA, role, disable and SSO unlink writes, which end the
// account's sessions in their own transaction: a sign-in checked against
// the password an administrator just reset, for an account just disabled,
// that read the account before its 2FA was enabled, through an identity
// just unlinked or with a passkey just removed, gets no session, and a
// session created a moment before such a change is ended by it.
func (s *Store) CreateSession(ctx context.Context, ss *Session, want SessionFor) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		var hash string
		var disabled, totp bool
		if err := s.queryRow(ctx, tx, `SELECT password_hash, disabled, totp_enabled FROM app_users WHERE id = ?`+s.forUpdate(), ss.UserID).
			Scan(&hash, &disabled, &totp); err != nil {
			return wrapErr(err)
		}
		passkeys, err := s.countPasskeys(ctx, tx, ss.UserID)
		if err != nil {
			return err
		}
		if disabled || (want.PasswordHash != "" && hash != want.PasswordHash) ||
			((totp || passkeys > 0) && !ss.MFAPending && want.Replaces == "" && want.Passkey == nil) {
			return ErrUserChanged
		}
		if want.Passkey != nil {
			if want.Passkey.UserID != ss.UserID {
				return ErrUserChanged
			}
			if err := s.usePasskey(ctx, tx, *want.Passkey); err != nil {
				return err
			}
		}
		if want.SSOProvider != "" {
			var n int
			if err := s.queryRow(ctx, tx, `SELECT COUNT(*) FROM sso_identities WHERE provider = ? AND subject = ? AND user_id = ?`,
				want.SSOProvider, want.SSOSubject, ss.UserID).Scan(&n); err != nil {
				return err
			}
			if n == 0 {
				return ErrUserChanged
			}
		}
		if want.Replaces != "" {
			res, err := s.exec(ctx, tx, `DELETE FROM sessions WHERE id_hash = ? AND user_id = ?`, want.Replaces, ss.UserID)
			if err != nil {
				return err
			}
			if n, err := res.RowsAffected(); err != nil || n != 1 {
				if err == nil {
					err = ErrUserChanged
				}
				return err
			}
		}
		_, err = s.exec(ctx, tx, `INSERT INTO sessions (id_hash, user_id, mfa_pending, created_at, last_seen, expires_at, ip, user_agent)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			ss.IDHash, ss.UserID, ss.MFAPending, ss.CreatedAt, ss.LastSeen, ss.ExpiresAt, clean(ss.IP, 64), clean(ss.UserAgent, 500))
		return wrapErr(err)
	})
}

// GetSession returns a session by its token hash.
func (s *Store) GetSession(ctx context.Context, idHash string) (*Session, error) {
	ss := &Session{}
	err := s.queryRow(ctx, s.db, `SELECT id_hash, user_id, mfa_pending, created_at, last_seen, expires_at, ip, user_agent
		FROM sessions WHERE id_hash = ?`, idHash).
		Scan(&ss.IDHash, &ss.UserID, &ss.MFAPending, &ss.CreatedAt, &ss.LastSeen, &ss.ExpiresAt, &ss.IP, &ss.UserAgent)
	if err != nil {
		return nil, wrapErr(err)
	}
	return ss, nil
}

// TouchSession updates the last activity time.
func (s *Store) TouchSession(ctx context.Context, idHash string, at int64) error {
	_, err := s.exec(ctx, s.db, `UPDATE sessions SET last_seen = ? WHERE id_hash = ?`, at, idHash)
	return err
}

// RenewSession gives the session with the token hash idHash the token with
// the hash to, and changes nothing else. It returns ErrNotFound when there
// is no such session (any more).
func (s *Store) RenewSession(ctx context.Context, idHash, to string) error {
	res, err := s.exec(ctx, s.db, `UPDATE sessions SET id_hash = ? WHERE id_hash = ?`, to, idHash)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return cmp.Or(err, ErrNotFound)
	}
	return nil
}

// DeleteSession removes a session.
func (s *Store) DeleteSession(ctx context.Context, idHash string) error {
	_, err := s.exec(ctx, s.db, `DELETE FROM sessions WHERE id_hash = ?`, idHash)
	return err
}

// ListSessions returns the sessions the account userID is signed in with at
// time at, most recently active first: past their second sign-in step, not
// expired, and active since idleBefore.
func (s *Store) ListSessions(ctx context.Context, userID string, at, idleBefore int64) ([]*Session, error) {
	rows, err := s.query(ctx, s.db, `SELECT id_hash, user_id, mfa_pending, created_at, last_seen, expires_at, ip, user_agent
		FROM sessions WHERE user_id = ? AND mfa_pending = ? AND expires_at > ? AND last_seen >= ? AND created_at <= ? AND last_seen <= ?
		ORDER BY last_seen DESC, created_at DESC, id_hash`, userID, false, at, idleBefore, notAhead(at), notAhead(at))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Session
	for rows.Next() {
		ss := &Session{}
		if err := rows.Scan(&ss.IDHash, &ss.UserID, &ss.MFAPending, &ss.CreatedAt, &ss.LastSeen, &ss.ExpiresAt, &ss.IP, &ss.UserAgent); err != nil {
			return nil, err
		}
		out = append(out, ss)
	}
	return out, rows.Err()
}

// EndSession removes one session of the account userID; it returns
// ErrNotFound when the account has no such session (any more).
func (s *Store) EndSession(ctx context.Context, userID, idHash string) error {
	res, err := s.exec(ctx, s.db, `DELETE FROM sessions WHERE id_hash = ? AND user_id = ?`, idHash, userID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteUserSessions removes all sessions of a user except keepHash, and
// locks the user's clients (see endSessions).
func (s *Store) DeleteUserSessions(ctx context.Context, userID, keepHash string) error {
	return s.retryTx(ctx, func(tx *sql.Tx) error {
		// As in UnlockClient: neither passes the other unseen.
		if _, err := s.selectUser(ctx, tx, `WHERE id = ?`+s.forUpdate(), userID); err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		return s.endSessions(ctx, tx, userID, keepHash)
	})
}

// endSessions removes the sessions of the account userID except keep (a
// session token hash, or ""), in q: the password, 2FA, role and disable
// writes end them in their own transaction, so no session outlives the
// change by a moment, nor for good when the deletion fails.
//
// It locks the user's clients too (see unlocks.go): whoever had one of
// those sessions may have unlocked a client with it.
func (s *Store) endSessions(ctx context.Context, q querier, userID, keep string) error {
	if _, err := s.exec(ctx, q, `DELETE FROM sessions WHERE user_id = ? AND id_hash <> ?`, userID, keep); err != nil {
		return err
	}
	_, err := s.exec(ctx, q, `DELETE FROM client_unlocks WHERE user_id = ?`, userID)
	return err
}

// ownSession returns ErrUserChanged unless session (a token hash) is still
// a session of the account userID, past its second sign-in step: a user's
// own change of a password, a second factor or an address goes through only
// from a session that still exists when it is written, so one that a
// sign-out, an administrator or another change just ended leaves nothing
// behind. With session "" nothing is asked.
func (s *Store) ownSession(ctx context.Context, tx *sql.Tx, userID, session string) error {
	if session == "" {
		return nil
	}
	var pending bool
	err := s.queryRow(ctx, tx, `SELECT mfa_pending FROM sessions WHERE id_hash = ? AND user_id = ?`, session, userID).Scan(&pending)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && pending) {
		return ErrUserChanged
	}
	return err
}

// PurgeSessions deletes expired and idle sessions, and those of Ahead.
func (s *Store) PurgeSessions(ctx context.Context, at int64, idleBefore int64) error {
	_, err := s.exec(ctx, s.db, `DELETE FROM sessions WHERE expires_at <= ? OR last_seen < ? OR created_at > ? OR last_seen > ?`, at, idleBefore, notAhead(at), notAhead(at))
	return err
}

// ---- one-time links ----

// MaxActiveLinks is how many one-time links to a client can work at a time.
const MaxActiveLinks = 20

// ErrTooManyLinks is returned when a client already has MaxActiveLinks.
var ErrTooManyLinks = errors.New("store: the client has as many one-time links as it can have")

// ErrOwnerDisabled is returned for a client that is cut off with its owner's
// account: nobody is given it meanwhile.
var ErrOwnerDisabled = errors.New("store: the account of the client's owner is disabled")

// CreateOneTimeLink stores a link to the client c, with the errors of
// SetClientKeys, ErrTooManyLinks and ErrOwnerDisabled, and writes e (when
// not nil) in the same transaction: a link whose creation cannot be recorded
// is not created. Like every
// change to one-time links, it is run again after a deadlock.
func (s *Store) CreateOneTimeLink(ctx context.Context, l *OneTimeLink, c *Client, e *AuditEntry) error {
	l.CreatedAt, l.ClientID = now(), c.ID
	return s.retryTx(ctx, func(tx *sql.Tx) error {
		if err := s.checkClientScope(ctx, tx, c); err != nil {
			return err
		}
		if c.OwnerID != "" && !c.KeepWithoutOwner {
			var off bool
			err := s.queryRow(ctx, tx, `SELECT disabled FROM app_users WHERE id = ?`+s.forUpdate(), c.OwnerID).Scan(&off)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if off {
				return ErrOwnerDisabled
			}
		}
		var n int
		if err := s.queryRow(ctx, tx, `SELECT COUNT(*) FROM one_time_links WHERE client_id = ? AND used_at = 0 AND expires_at > ? AND created_at <= ?`, c.ID, l.CreatedAt, notAhead(l.CreatedAt)).Scan(&n); err != nil {
			return err
		}
		if n >= MaxActiveLinks {
			return ErrTooManyLinks
		}
		_, err := s.exec(ctx, tx, `INSERT INTO one_time_links (token_hash, client_id, kind, created_by, created_at, expires_at, used_at)
		VALUES (?, ?, ?, ?, ?, ?, 0)`, l.TokenHash, l.ClientID, l.Kind, l.CreatedBy, l.CreatedAt, l.ExpiresAt)
		if err != nil {
			return wrapErr(err)
		}
		return s.addAudit(ctx, tx, e)
	})
}

// GetOneTimeLink returns an unused, unexpired link.
func (s *Store) GetOneTimeLink(ctx context.Context, tokenHash string, at int64) (*OneTimeLink, error) {
	l := &OneTimeLink{}
	err := s.queryRow(ctx, s.db, `SELECT token_hash, client_id, kind, created_by, created_at, expires_at, used_at FROM one_time_links
		WHERE token_hash = ? AND used_at = 0 AND expires_at > ? AND created_at <= ?`, tokenHash, at, notAhead(at)).
		Scan(&l.TokenHash, &l.ClientID, &l.Kind, &l.CreatedBy, &l.CreatedAt, &l.ExpiresAt, &l.UsedAt)
	if err != nil {
		return nil, wrapErr(err)
	}
	return l, nil
}

// GetSetupLink returns a setup link that works at the time at: an unused,
// unexpired one, or one used since again, whose user may not have got the
// answer.
func (s *Store) GetSetupLink(ctx context.Context, tokenHash string, at, again int64) (*OneTimeLink, error) {
	l := &OneTimeLink{}
	err := s.queryRow(ctx, s.db, `SELECT token_hash, client_id, kind, created_by, created_at, expires_at, used_at FROM one_time_links
		WHERE token_hash = ? AND kind = ? AND created_at <= ? AND ((used_at = 0 AND expires_at > ?) OR (used_at > 0 AND used_at >= ?))`, tokenHash, LinkSetup, notAhead(at), at, again).
		Scan(&l.TokenHash, &l.ClientID, &l.Kind, &l.CreatedBy, &l.CreatedAt, &l.ExpiresAt, &l.UsedAt)
	if err != nil {
		return nil, wrapErr(err)
	}
	return l, nil
}

// ConsumeOneTimeLink atomically marks a link to a configuration as used,
// and writes e (when not nil) in the same transaction: a link whose use
// cannot be recorded stays unused. It returns false when the link was
// already used, has expired or is of another kind.
func (s *Store) ConsumeOneTimeLink(ctx context.Context, tokenHash string, at int64, e *AuditEntry) (bool, error) {
	used := false
	err := s.retryTx(ctx, func(tx *sql.Tx) error {
		res, err := s.exec(ctx, tx, `UPDATE one_time_links SET used_at = ? WHERE token_hash = ? AND kind = ? AND used_at = 0 AND expires_at > ? AND created_at <= ?`, at, tokenHash, LinkConfig, at, notAhead(at))
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if used = n == 1; !used {
			return nil
		}
		return s.addAudit(ctx, tx, e)
	})
	if err != nil {
		return false, err
	}
	return used, nil
}

// ListActiveOneTimeLinks returns the number of active links for a client.
func (s *Store) CountActiveOneTimeLinks(ctx context.Context, clientID string, at int64) (int, error) {
	var n int
	err := s.queryRow(ctx, s.db, `SELECT COUNT(*) FROM one_time_links WHERE client_id = ? AND used_at = 0 AND expires_at > ? AND created_at <= ?`, clientID, at, notAhead(at)).Scan(&n)
	return n, err
}

// RevokeOneTimeLinks deletes every link of the client clientID. It locks
// the client's row first, as link creation does, so that the two take
// turns rather than deadlock, and it tries again when the database aborts
// it as a deadlock or a serialization failure all the same.
func (s *Store) RevokeOneTimeLinks(ctx context.Context, clientID string) error {
	return s.retryTx(ctx, func(tx *sql.Tx) error {
		var one int
		err := s.queryRow(ctx, tx, `SELECT 1 FROM clients WHERE id = ?`+s.forUpdate(), clientID).Scan(&one)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		_, err = s.exec(ctx, tx, `DELETE FROM one_time_links WHERE client_id = ?`, clientID)
		return err
	})
}

// revokeLinksOf deletes the links of the clients that where (a condition on
// clients) selects: those that move to another owner or group. Whoever has
// a link to one got it from people who may have nothing to do with it any
// more. The clients are locked first, as everywhere.
func (s *Store) revokeLinksOf(ctx context.Context, tx *sql.Tx, where string, args ...any) error {
	rows, err := s.query(ctx, tx, `SELECT id FROM clients WHERE `+where+` ORDER BY id`+s.forUpdate(), args...)
	if err != nil {
		return err
	}
	ids, err := scanStrings(rows)
	if err != nil {
		return err
	}
	for batch := range slices.Chunk(ids, purgeBatch) {
		var in []any
		for _, id := range batch {
			in = append(in, id)
		}
		if _, err := s.exec(ctx, tx, `DELETE FROM one_time_links WHERE client_id IN (`+placeholders(len(in))+`)`, in...); err != nil {
			return err
		}
	}
	return nil
}

// DeleteOneTimeLink deletes the link with tokenHash, used or not.
func (s *Store) DeleteOneTimeLink(ctx context.Context, tokenHash string) error {
	_, err := s.exec(ctx, s.db, `DELETE FROM one_time_links WHERE token_hash = ?`, tokenHash)
	return err
}

// purgeBatch bounds how many links PurgeOneTimeLinks deletes at once.
const purgeBatch = 500

// PurgeOneTimeLinks deletes used or expired links older than before, and those
// made while the clock was ahead, which would be valid again later. The
// links are found without locks and deleted by their key, the condition
// checked again: a delete that scans the table would lock every link on
// MySQL, and deadlock with their creation and use.
func (s *Store) PurgeOneTimeLinks(ctx context.Context, before int64) error {
	const cond = `(expires_at < ? OR (used_at > 0 AND used_at < ?) OR created_at > ?)`
	ahead := notAhead(now())
	for {
		rows, err := s.query(ctx, s.db, `SELECT token_hash FROM one_time_links WHERE `+cond+` ORDER BY token_hash LIMIT `+strconv.Itoa(purgeBatch), before, before, ahead)
		if err != nil {
			return err
		}
		var args []any
		for rows.Next() {
			var h string
			if err := rows.Scan(&h); err != nil {
				rows.Close()
				return err
			}
			args = append(args, h)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		if len(args) == 0 {
			return nil
		}
		var n int64
		err = s.retryTx(ctx, func(tx *sql.Tx) error {
			res, err := s.exec(ctx, tx, `DELETE FROM one_time_links WHERE token_hash IN (`+placeholders(len(args))+`) AND `+cond, append(args, before, before, ahead)...)
			if err != nil {
				return err
			}
			n, err = res.RowsAffected()
			return err
		})
		// A batch that deleted nothing changed meanwhile; the next purge
		// takes it.
		if err != nil || len(args) < purgeBatch || n == 0 {
			return err
		}
	}
}

// ---- audit ----

// MaxAuditDetails is the most bytes the details of an audit entry have;
// longer ones are cut, and say so.
const MaxAuditDetails = 4000

// AddAudit appends an audit entry.
func (s *Store) AddAudit(ctx context.Context, e *AuditEntry) error {
	return s.addAudit(ctx, s.db, e)
}

// addAudit appends e, if not nil, on q.
func (s *Store) addAudit(ctx context.Context, q querier, e *AuditEntry) error {
	if e == nil {
		return nil
	}
	if e.ID == "" {
		e.ID = secure.RandomID()
	}
	if e.At == 0 {
		e.At = time.Now().UnixNano()
	}
	// Text from requests may be any bytes, which PostgreSQL and MySQL
	// refuse when they are not UTF-8 or hold a NUL: the entry would be
	// lost. e keeps the text as stored, for the copies made of it.
	e.ActorID, e.Actor, e.Action = clean(e.ActorID, 64), clean(e.Actor, 250), clean(e.Action, 64)
	e.Target, e.Details, e.IP = cut(e.Target, 250), cut(e.Details, MaxAuditDetails), clean(e.IP, 64)
	_, err := s.exec(ctx, q, `INSERT INTO audit_log (id, at, actor_id, actor, action, target, details, ip) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, e.At, e.ActorID, e.Actor, e.Action, e.Target, e.Details, e.IP)
	return err
}

// AuditFilter selects audit entries; the zero value selects all.
type AuditFilter struct {
	Query string // the actor, action or target contains it, whatever its case
	// Actions are the beginnings of the actions to select, such as
	// "client."; none selects every action.
	Actions []string
	// From and To bound the time, in unix nanoseconds: From <= at < To,
	// where 0 is no bound.
	From, To int64
}

func (f AuditFilter) where() (string, []any) {
	var conds []string
	var args []any
	if q := strings.ToLower(strings.TrimSpace(f.Query)); q != "" {
		pat := "%" + escapeLike(q) + "%"
		conds = append(conds, `(LOWER(actor) LIKE ? ESCAPE '!' OR LOWER(action) LIKE ? ESCAPE '!' OR LOWER(target) LIKE ? ESCAPE '!')`)
		args = append(args, pat, pat, pat)
	}
	if len(f.Actions) > 0 {
		var or []string
		for _, a := range f.Actions {
			or = append(or, `action LIKE ? ESCAPE '!'`)
			args = append(args, escapeLike(a)+"%")
		}
		conds = append(conds, "("+strings.Join(or, " OR ")+")")
	}
	if f.From != 0 {
		conds = append(conds, `at >= ?`)
		args = append(args, f.From)
	}
	if f.To != 0 {
		conds = append(conds, `at < ?`)
		args = append(args, f.To)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

const auditColumns = `id, at, actor_id, actor, action, target, details, ip`

// ListAudit returns the entries f selects, newest first, and how many there
// are in all.
func (s *Store) ListAudit(ctx context.Context, f AuditFilter, limit, offset int) ([]*AuditEntry, int, error) {
	where, args := f.where()
	var total int
	if err := s.queryRow(ctx, s.db, `SELECT COUNT(*) FROM audit_log`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	out, err := s.auditRows(ctx, where+` ORDER BY at DESC, id DESC LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	return out, total, err
}

// EachAudit calls fn with the entries f selects, newest first, size at a
// time, without holding a transaction meanwhile: fn may take its time, as
// when it sends them to a slow client. An error from fn ends it.
func (s *Store) EachAudit(ctx context.Context, f AuditFilter, size int, fn func([]*AuditEntry) error) error {
	where, args := f.where()
	join := " WHERE "
	if where != "" {
		join = " AND "
	}
	var last *AuditEntry
	for {
		w, a := where, args[:len(args):len(args)]
		if last != nil {
			w += join + `at <= ? AND (at < ? OR id < ?)`
			a = append(a, last.At, last.At, last.ID)
		}
		page, err := s.auditRows(ctx, w+` ORDER BY at DESC, id DESC LIMIT ?`, append(a, size)...)
		if err != nil || len(page) == 0 {
			return err
		}
		if err := fn(page); err != nil {
			return err
		}
		if len(page) < size {
			return nil
		}
		last = page[len(page)-1]
	}
}

func (s *Store) auditRows(ctx context.Context, clauses string, args ...any) ([]*AuditEntry, error) {
	rows, err := s.query(ctx, s.db, `SELECT `+auditColumns+` FROM audit_log`+clauses, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AuditEntry
	for rows.Next() {
		e := &AuditEntry{}
		if err := rows.Scan(&e.ID, &e.At, &e.ActorID, &e.Actor, &e.Action, &e.Target, &e.Details, &e.IP); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// PurgeAudit deletes entries older than before (unix nanoseconds).
func (s *Store) PurgeAudit(ctx context.Context, before int64) error {
	_, err := s.exec(ctx, s.db, `DELETE FROM audit_log WHERE at < ?`, before)
	return err
}

func escapeLike(s string) string {
	r := strings.NewReplacer("!", "!!", "%", "!%", "_", "!_")
	return r.Replace(s)
}

// ---- settings ----

// GetSetting returns a setting value; ok is false when it is not set.
func (s *Store) GetSetting(ctx context.Context, name string) (string, bool, error) {
	return s.getSetting(ctx, s.db, name)
}

func (s *Store) getSetting(ctx context.Context, q querier, name string) (string, bool, error) {
	var v string
	err := s.queryRow(ctx, q, `SELECT val FROM app_settings WHERE name = ?`, name).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

// SetSetting creates or replaces a setting.
func (s *Store) SetSetting(ctx context.Context, name, val string) error {
	return s.tx(ctx, func(tx *sql.Tx) error { return s.setSetting(ctx, tx, name, val) })
}

// AddSettings stores settings that belong together, all of them or, when one
// of those in unless is there already, none: then another server did, and
// first is false.
func (s *Store) AddSettings(ctx context.Context, vals map[string]string, unless ...string) (first bool, err error) {
	err = s.lockedTx(ctx, func(tx *sql.Tx) error {
		first = false
		for _, name := range unless {
			var n int
			if err := s.queryRow(ctx, tx, `SELECT COUNT(*) FROM app_settings WHERE name = ?`, name).Scan(&n); err != nil || n > 0 {
				return err
			}
		}
		for name, val := range vals {
			if err := s.setSetting(ctx, tx, name, val); err != nil {
				return err
			}
		}
		first = true
		return nil
	})
	return first && err == nil, err
}

// MainGroups are the groups that may use the main server's location, as the
// caller read them and as they shall be.
type MainGroups struct{ Was, Is []string }

// ReplaceSetting sets a setting to val if it still is what the caller read:
// old, or not there (had is false). Otherwise it returns ErrChanged. With
// mainGroups it also replaces the groups that may use the main server's
// location (see SetLocationGroups), in the same transaction, if they still
// are what the caller read too, and with check it stores nothing when that returns an error for the clients there are.
func (s *Store) ReplaceSetting(ctx context.Context, name, old string, had bool, val string, mainGroups *MainGroups, check func(all []*Client) error) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		if check != nil {
			all, err := s.listClients(ctx, tx, ClientScope{All: true})
			if err != nil {
				return err
			}
			if err := check(all); err != nil {
				return err
			}
		}
		var cur string
		err := s.queryRow(ctx, tx, `SELECT val FROM app_settings WHERE name = ?`, name).Scan(&cur)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if (err == nil) != had || cur != old && had {
			return ErrChanged
		}
		if err := s.setSetting(ctx, tx, name, val); err != nil || mainGroups == nil {
			return err
		}
		if was, err := s.locationGroupIDs(ctx, tx, MainLocation); err != nil {
			return err
		} else if !sameIDs(was, mainGroups.Was) {
			return ErrChanged
		}
		return s.setLocationGroups(ctx, tx, MainLocation, mainGroups.Is)
	})
}

func (s *Store) setSetting(ctx context.Context, tx *sql.Tx, name, val string) error {
	var n int
	if err := s.queryRow(ctx, tx, `SELECT COUNT(*) FROM app_settings WHERE name = ?`, name).Scan(&n); err != nil {
		return err
	}
	var err error
	if n > 0 {
		_, err = s.exec(ctx, tx, `UPDATE app_settings SET val = ? WHERE name = ?`, val, name)
	} else {
		_, err = s.exec(ctx, tx, `INSERT INTO app_settings (name, val) VALUES (?, ?)`, name, val)
	}
	return err
}

// clean returns s as valid UTF-8 without NUL, at most n bytes long: each
// invalid byte sequence and each NUL becomes U+FFFD.
func clean(s string, n int) string { return truncate(validText(s), n) }

// cut is clean, and marks what it cut: a reader must not take the rest for
// all there was.
func cut(s string, n int) string {
	const mark = " [cut]"
	if s = validText(s); len(s) <= n {
		return s
	}
	return truncate(s, n-len(mark)) + mark
}

// validText returns s as valid UTF-8 without NUL characters, which
// PostgreSQL and MySQL refuse: invalid bytes and NULs become U+FFFD.
func validText(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	return strings.ReplaceAll(s, "\x00", "\uFFFD")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// avoid cutting a UTF-8 sequence in half
	for n > 0 && (s[n]&0xC0) == 0x80 {
		n--
	}
	return s[:n]
}

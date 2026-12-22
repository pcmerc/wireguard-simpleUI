package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

// Passkey is a WebAuthn credential of an account: a passkey, synced or
// kept on one device, or a security key.
type Passkey struct {
	ID     string
	UserID string
	// CredentialHash is CredentialHash(CredentialID): passkeys are looked up
	// by it, and no two accounts have the same.
	CredentialHash string
	CredentialID   []byte
	// PublicKey is the credential's public key, COSE encoded.
	PublicKey []byte
	Name      string
	// SignCount is the authenticator's signature counter at the last use;
	// synced passkeys keep it at 0.
	SignCount int64
	// AAGUID names the authenticator's model (hex), "" when it gives none.
	AAGUID            string
	Transports        []string
	AttestationFormat string
	// BackupEligible is set for passkeys that may be synced to other
	// devices, BackupState once they are.
	BackupEligible bool
	BackupState    bool
	CreatedAt      int64
	LastUsedAt     int64
}

// PasskeyUse is a sign-in or confirmation with a passkey that the caller
// verified: the passkey ID of the account UserID, and the signature counter
// and backup state the authenticator reported.
type PasskeyUse struct {
	ID, UserID  string
	SignCount   int64
	BackupState bool
}

// MaxPasskeys is how many passkeys an account can have.
const MaxPasskeys = 20

var (
	// ErrTooManyPasskeys is returned when an account already has
	// MaxPasskeys passkeys.
	ErrTooManyPasskeys = errors.New("store: the account has as many passkeys as it can have")
	// ErrLastFactor is returned when a change would remove a second factor
	// the account must keep.
	ErrLastFactor = errors.New("store: the account must keep its second factor")
	// ErrPasskeyCounter is returned when a passkey's signature counter did
	// not advance: two authenticators may hold the same key.
	ErrPasskeyCounter = errors.New("store: the passkey's signature counter did not advance")
)

// FactorRule is what a change of an account's second factors must leave.
type FactorRule struct {
	// Keep2FA refuses to remove the account's last second factor.
	Keep2FA bool
	// KeepPasskey refuses to remove the account's last passkey.
	KeepPasskey bool
}

// CredentialHash returns the hash a passkey with the raw credential ID id
// is stored and looked up by.
func CredentialHash(id []byte) string {
	sum := sha256.Sum256(id)
	return hex.EncodeToString(sum[:])
}

// passkeyColumns are the column names of the passkeys table (no secret:
// a passkey's private key never leaves the authenticator).
const passkeyColumns = `id, user_id, credential_hash, credential_id, public_key, name, sign_count, aaguid, transports, ` + //nolint:gosec // column names
	`attestation_format, backup_eligible, backup_state, created_at, last_used_at`

var b64 = base64.RawURLEncoding

func scanPasskey(r scanner) (*Passkey, error) {
	p := &Passkey{}
	var credID, key, transports string
	if err := r.Scan(&p.ID, &p.UserID, &p.CredentialHash, &credID, &key, &p.Name, &p.SignCount, &p.AAGUID, &transports,
		&p.AttestationFormat, &p.BackupEligible, &p.BackupState, &p.CreatedAt, &p.LastUsedAt); err != nil {
		return nil, wrapErr(err)
	}
	var err error
	if p.CredentialID, err = b64.DecodeString(credID); err != nil {
		return nil, errors.New("store: a passkey has an invalid credential ID")
	}
	if p.PublicKey, err = b64.DecodeString(key); err != nil {
		return nil, errors.New("store: a passkey has an invalid public key")
	}
	if CredentialHash(p.CredentialID) != p.CredentialHash {
		return nil, errors.New("store: a passkey's credential ID does not match its hash")
	}
	if transports != "" {
		p.Transports = strings.Split(transports, ",")
	}
	return p, nil
}

// AddPasskey stores the passkey p for the account p.UserID, enrolled from
// the session session (a token hash): only while that session still exists
// for the account, past its second sign-in step, and the account is
// enabled; otherwise it returns ErrUserChanged (ErrNotFound for a deleted
// account) and stores nothing. An account holds at most MaxPasskeys
// (ErrTooManyPasskeys), and a credential belongs to one account only
// (ErrConflict). When the account had no second factor yet, its recovery
// codes are replaced with codeHashes and first is true. The account's
// other sessions end, as with every 2FA change.
//
// It runs in a lockedTx, like the other 2FA writes: a passkey enrolled
// from a session that an administrator's 2FA reset, disable or sign-out
// just ended is not stored.
func (s *Store) AddPasskey(ctx context.Context, p *Passkey, codeHashes []string, session string) (first bool, err error) {
	err = s.lockedTx(ctx, func(tx *sql.Tx) error {
		first = false
		var disabled, totp bool
		if err := s.queryRow(ctx, tx, `SELECT disabled, totp_enabled FROM app_users WHERE id = ?`+s.forUpdate(), p.UserID).
			Scan(&disabled, &totp); err != nil {
			return wrapErr(err)
		}
		if disabled {
			return ErrUserChanged
		}
		var pending bool
		if err := s.queryRow(ctx, tx, `SELECT mfa_pending FROM sessions WHERE id_hash = ? AND user_id = ?`, session, p.UserID).
			Scan(&pending); errors.Is(err, sql.ErrNoRows) || (err == nil && pending) {
			return ErrUserChanged
		} else if err != nil {
			return err
		}
		n, err := s.countPasskeys(ctx, tx, p.UserID)
		if err != nil {
			return err
		}
		if n >= MaxPasskeys {
			return ErrTooManyPasskeys
		}
		p.CredentialHash = CredentialHash(p.CredentialID)
		p.LastUsedAt = 0
		if p.CreatedAt == 0 {
			p.CreatedAt = now()
		}
		if _, err := s.exec(ctx, tx, `INSERT INTO passkeys (`+passkeyColumns+`) VALUES (`+placeholders(14)+`)`,
			p.ID, p.UserID, p.CredentialHash, b64.EncodeToString(p.CredentialID), b64.EncodeToString(p.PublicKey),
			clean(p.Name, 128), p.SignCount, clean(p.AAGUID, 64), clean(strings.Join(p.Transports, ","), 255),
			clean(p.AttestationFormat, 64), p.BackupEligible, p.BackupState, p.CreatedAt, p.LastUsedAt); err != nil {
			return wrapErr(err)
		}
		if !totp && n == 0 {
			if err := s.replaceRecoveryCodes(ctx, tx, p.UserID, codeHashes); err != nil {
				return err
			}
			first = true
		}
		return s.endSessions(ctx, tx, p.UserID, session)
	})
	return first, err
}

func (s *Store) countPasskeys(ctx context.Context, q querier, userID string) (int, error) {
	var n int
	err := s.queryRow(ctx, q, `SELECT COUNT(*) FROM passkeys WHERE user_id = ?`, userID).Scan(&n)
	return n, err
}

// ListPasskeys returns the passkeys of the account userID, oldest first.
func (s *Store) ListPasskeys(ctx context.Context, userID string) ([]*Passkey, error) {
	rows, err := s.query(ctx, s.db, `SELECT `+passkeyColumns+` FROM passkeys WHERE user_id = ? ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Passkey
	for rows.Next() {
		p, err := scanPasskey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetPasskeyByCredential returns the passkey with the raw credential ID id.
func (s *Store) GetPasskeyByCredential(ctx context.Context, id []byte) (*Passkey, error) {
	return scanPasskey(s.queryRow(ctx, s.db, `SELECT `+passkeyColumns+` FROM passkeys WHERE credential_hash = ?`, CredentialHash(id)))
}

// RenamePasskey names the passkey id of the account userID; ErrNotFound
// when the account has no such passkey.
func (s *Store) RenamePasskey(ctx context.Context, userID, id, name string) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		if err := s.ownPasskey(ctx, tx, userID, id); err != nil {
			return err
		}
		_, err := s.exec(ctx, tx, `UPDATE passkeys SET name = ? WHERE id = ? AND user_id = ?`, clean(name, 128), id, userID)
		return err
	})
}

// ownPasskey returns ErrNotFound unless the account userID has the passkey
// id, locking it.
func (s *Store) ownPasskey(ctx context.Context, tx *sql.Tx, userID, id string) error {
	var one int
	return wrapErr(s.queryRow(ctx, tx, `SELECT 1 FROM passkeys WHERE id = ? AND user_id = ?`+s.forUpdate(), id, userID).Scan(&one))
}

// DeletePasskey removes the passkey id of the account userID (ErrNotFound
// when it has no such passkey), unless rule forbids it (ErrLastFactor),
// counted in the same transaction. The recovery codes go with the last
// second factor. The account's sessions but keep (a session token hash, or
// "") end with it: a session signed in with a lost passkey does not
// outlive its removal.
func (s *Store) DeletePasskey(ctx context.Context, userID, id string, rule FactorRule, keep string) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		var totp bool
		if err := s.queryRow(ctx, tx, `SELECT totp_enabled FROM app_users WHERE id = ?`+s.forUpdate(), userID).Scan(&totp); err != nil {
			return wrapErr(err)
		}
		if err := s.ownPasskey(ctx, tx, userID, id); err != nil {
			return err
		}
		n, err := s.countPasskeys(ctx, tx, userID)
		if err != nil {
			return err
		}
		if n == 1 && (rule.KeepPasskey || (rule.Keep2FA && !totp)) {
			return ErrLastFactor
		}
		if _, err := s.exec(ctx, tx, `DELETE FROM passkeys WHERE id = ? AND user_id = ?`, id, userID); err != nil {
			return err
		}
		if n == 1 && !totp {
			if err := s.replaceRecoveryCodes(ctx, tx, userID, nil); err != nil {
				return err
			}
		}
		return s.endSessions(ctx, tx, userID, keep)
	})
}

// UsePasskey records a confirmation with a passkey (see usePasskey).
func (s *Store) UsePasskey(ctx context.Context, use PasskeyUse) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error { return s.usePasskey(ctx, tx, use) })
}

// usePasskey stores the signature counter and backup state of a use of a
// passkey, and when it was used, in tx, which holds the assignment lock:
// only while the passkey still belongs to the account (otherwise
// ErrUserChanged) and only if the counter advanced, or both it and the
// stored one are 0 (otherwise ErrPasskeyCounter): a counter that goes back
// or stays put means another authenticator signed with the same key, or
// that another use of it was recorded meanwhile.
func (s *Store) usePasskey(ctx context.Context, tx *sql.Tx, use PasskeyUse) error {
	var count int64
	if err := s.queryRow(ctx, tx, `SELECT sign_count FROM passkeys WHERE id = ? AND user_id = ?`+s.forUpdate(), use.ID, use.UserID).
		Scan(&count); errors.Is(err, sql.ErrNoRows) {
		return ErrUserChanged
	} else if err != nil {
		return err
	}
	if use.SignCount <= count && (use.SignCount != 0 || count != 0) {
		return ErrPasskeyCounter
	}
	_, err := s.exec(ctx, tx, `UPDATE passkeys SET sign_count = ?, backup_state = ?, last_used_at = ? WHERE id = ? AND user_id = ?`,
		use.SignCount, use.BackupState, now(), use.ID, use.UserID)
	return err
}

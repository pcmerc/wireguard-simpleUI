package store

import (
	"context"
	"database/sql"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

// changeSetting is the name of the app_settings row that is another after
// every change that a server applied.
const changeSetting = "change"

// NoteChange lets the other servers that use the database see that there is
// something to apply. It is called once that is stored, see LastChange.
func (s *Store) NoteChange(ctx context.Context) error {
	return s.lockedTx(ctx, func(tx *sql.Tx) error { return s.setSetting(ctx, tx, changeSetting, secure.RandomID()) })
}

// LastChange returns what the last NoteChange stored. What is read after it
// includes that change.
func (s *Store) LastChange(ctx context.Context) (string, error) {
	v, _, err := s.GetSetting(ctx, changeSetting)
	return v, err
}

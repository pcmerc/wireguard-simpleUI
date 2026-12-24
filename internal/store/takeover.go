package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
)

// TakeOver is what TakeOverServer stores.
type TakeOver struct {
	// Settings (none: they stay) replace the setting named Name, which has
	// to be Old still, or not there (Had is false).
	Name, Old, Settings string
	Had                 bool
	// Keys are the settings that hold the server's key pair, written only
	// while there is no client. KeyName is the one with the public key,
	// which has to be KeyWas still.
	Keys            map[string]string
	KeyName, KeyWas string
	// Known are the clients there were when the addresses of Clients were
	// chosen. They have to have the same networks still.
	Known   []*Client
	Clients []*Client
	// Once names what is confirmed by this, which can be stored only once
	// ("": again and again).
	Once string
}

// ErrOnce is returned for a TakeOver that has been stored before.
var ErrOnce = errors.New("store: already taken over")

// networksOf identifies the clients and their networks.
func networksOf(cs []*Client) string {
	lines := make([]string, len(cs))
	for i, c := range cs {
		lines[i] = c.ID + " " + encodeList(c.Addresses) + encodeList(c.RoutedIPs)
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

// TakeOverServer stores the key, settings and clients of another server in
// one transaction. It returns ErrChanged, writing nothing, when what t was made
// from is no longer so, ErrNoGroup when the group of a client does not exist
// ErrConflict when there is a client with the key of one of them, and ErrOnce.
func (s *Store) TakeOverServer(ctx context.Context, t *TakeOver) error {
	at := now()
	return s.lockedTx(ctx, func(tx *sql.Tx) error {
		for _, w := range []struct {
			name, val string
			had       bool
		}{{t.Name, t.Old, t.Had}, {t.KeyName, t.KeyWas, true}} {
			var cur string
			err := s.queryRow(ctx, tx, `SELECT val FROM app_settings WHERE name = ?`, w.name).Scan(&cur)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if (err == nil) != w.had || w.had && cur != w.val {
				return ErrChanged
			}
		}
		clients, err := s.listClients(ctx, tx, ClientScope{All: true})
		if err != nil {
			return err
		}
		if networksOf(clients) != networksOf(t.Known) || len(t.Keys) > 0 && len(clients) > 0 {
			return ErrChanged
		}
		if t.Once != "" {
			_, err := s.exec(ctx, tx, `INSERT INTO notifications_sent (kind, ref, sent_at) VALUES ('takeover', ?, ?)`, t.Once, at)
			if err = wrapErr(err); errors.Is(err, ErrConflict) {
				return ErrOnce
			} else if err != nil {
				return err
			}
		}
		if len(t.Keys) > 0 {
			for name, val := range t.Keys {
				if err := s.setSetting(ctx, tx, name, val); err != nil {
					return err
				}
			}
		}
		if t.Settings != "" {
			if err := s.setSetting(ctx, tx, t.Name, t.Settings); err != nil {
				return err
			}
		}
		groups := map[string]bool{}
		for _, c := range t.Clients {
			if !groups[c.GroupID] {
				if err := s.checkGroup(ctx, tx, c.GroupID); err != nil {
					return err
				}
				groups[c.GroupID] = true
			}
			c.CreatedAt, c.UpdatedAt = at, at
			if err := s.insertClient(ctx, tx, c); err != nil {
				return err
			}
		}
		return nil
	})
}

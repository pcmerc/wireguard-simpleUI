package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

// Alerts are problems of the server and its workers that administrators are
// told about. They are kept in the database, with the messages about them
// that still have to be sent, so that a restart neither repeats nor loses
// any. The channels they are sent to are part of a backup; the alerts are
// not.

// MaxAlertChannels is the most channels there can be.
const MaxAlertChannels = 20

// ErrTooManyChannels is returned when there are MaxAlertChannels already.
var ErrTooManyChannels = errors.New("store: too many alert channels")

// AlertEmail is the format of a channel that sends email. The others are
// those of webhooks.
const AlertEmail = "email"

// AlertChannel is where messages about alerts are sent.
type AlertChannel struct {
	ID       string
	Name     string
	Format   string
	Target   string // the email address, or the address of the webhook (encrypted)
	Host     string // the host of the webhook, to show
	Secret   string // what the messages are signed with (encrypted), or ""
	Language string
	Kinds    []string // the kinds of alerts it gets
	Enabled  bool

	CreatedAt int64
	UpdatedAt int64
	SentAt    int64 // when a message was sent last
	FailedAt  int64 // when sending began to fail; 0: it works
	Error     string
}

// Alert is a problem.
type Alert struct {
	ID         string
	Kind       string
	Subject    string // the location, or ""
	Name       string // what a message calls the subject
	Detail     string // shown to administrators only, never sent
	RaisedAt   int64  // when the problem began
	ResolvedAt int64  // when it ended; 0: it has not
	Server     string // the Instance that sees it, which also says when it ended
	Host       string // that one's
	// Own says that it is a problem of the server itself, of which each can
	// have one: it is not in the database. Nor is Once, which says that the
	// problem is told only if it was not before.
	Own, Once bool
}

// Limits on what is kept of a text that others may have a part in: an error
// can be the answer of a server.
const (
	maxAlertText    = 4000
	maxChannelError = 1000
)

// AlertText returns s as the name or detail of an alert is kept.
func AlertText(s string) string { return cut(s, maxAlertText) }

// AlertMessage is a message about an alert to a channel.
type AlertMessage struct {
	ID        string
	Channel   string
	Alert     *Alert
	Resolved  bool // tells that the problem ended
	CreatedAt int64
	Attempts  int64 // begun
	NextAt    int64 // when to try next
}

const channelColumns = `id, name, format, target, host, secret, language, kinds, enabled, created_at, updated_at, sent_at, failed_at, error`

func scanChannel(r scanner) (*AlertChannel, error) {
	c := &AlertChannel{}
	var kinds string
	if err := r.Scan(&c.ID, &c.Name, &c.Format, &c.Target, &c.Host, &c.Secret, &c.Language, &kinds, &c.Enabled,
		&c.CreatedAt, &c.UpdatedAt, &c.SentAt, &c.FailedAt, &c.Error); err != nil {
		return nil, wrapErr(err)
	}
	c.Kinds = decodeList(kinds)
	return c, nil
}

// ListAlertChannels returns every channel ordered by name.
func (s *Store) ListAlertChannels(ctx context.Context) ([]*AlertChannel, error) {
	return s.listAlertChannels(ctx, s.db)
}

func (s *Store) listAlertChannels(ctx context.Context, q querier) ([]*AlertChannel, error) {
	rows, err := s.query(ctx, q, `SELECT `+channelColumns+` FROM alert_channels ORDER BY name, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AlertChannel
	for rows.Next() {
		c, err := scanChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetAlertChannel returns a channel by ID.
func (s *Store) GetAlertChannel(ctx context.Context, id string) (*AlertChannel, error) {
	return scanChannel(s.queryRow(ctx, s.db, `SELECT `+channelColumns+` FROM alert_channels WHERE id = ?`, id))
}

// CreateAlertChannel adds c, whose ID is set already: its secrets are
// encrypted for it.
func (s *Store) CreateAlertChannel(ctx context.Context, c *AlertChannel) error {
	c.CreatedAt = now()
	c.UpdatedAt = c.CreatedAt
	return s.retryTx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := s.queryRow(ctx, tx, `SELECT COUNT(*) FROM alert_channels`).Scan(&n); err != nil {
			return err
		}
		if n >= MaxAlertChannels {
			return ErrTooManyChannels
		}
		_, err := s.exec(ctx, tx, `INSERT INTO alert_channels (`+channelColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, '')`,
			c.ID, c.Name, c.Format, c.Target, c.Host, c.Secret, c.Language, encodeList(c.Kinds), c.Enabled, c.CreatedAt, c.UpdatedAt)
		return err
	})
}

// ChannelVersion identifies what the form of a channel shows and saves of
// it, and what its messages are sent with.
func ChannelVersion(c *AlertChannel) string {
	b, _ := json.Marshal([]any{c.ID, c.Name, c.Target, c.Secret, c.Language, encodeList(c.Kinds), c.Enabled})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

// UpdateAlertChannel saves what a form changes of c: its name, target,
// secret, language, kinds and whether it is enabled. What it failed with is
// forgotten. version is ChannelVersion of the channel as the form showed it;
// when it is another by now, ErrChanged is returned.
func (s *Store) UpdateAlertChannel(ctx context.Context, c *AlertChannel, version string) error {
	c.UpdatedAt = now()
	return s.retryTx(ctx, func(tx *sql.Tx) error {
		cur, err := scanChannel(s.queryRow(ctx, tx, `SELECT `+channelColumns+` FROM alert_channels WHERE id = ?`+s.forUpdate(), c.ID))
		if err != nil {
			return err
		}
		if ChannelVersion(cur) != version {
			return ErrChanged
		}
		if _, err := s.exec(ctx, tx, `UPDATE alert_channels SET name = ?, target = ?, host = ?, secret = ?, language = ?, kinds = ?, enabled = ?,
			updated_at = ?, failed_at = 0, error = '' WHERE id = ?`,
			c.Name, c.Target, c.Host, c.Secret, c.Language, encodeList(c.Kinds), c.Enabled, c.UpdatedAt, c.ID); err != nil {
			return err
		}
		if !c.Enabled {
			return s.dropUnsent(ctx, tx, c.ID)
		}
		_, err = s.exec(ctx, tx, `UPDATE alert_messages SET next_at = 0 WHERE channel_id = ? AND done_at = 0`, c.ID)
		return err
	})
}

// dropUnsent forgets the messages that wait for the channel id.
func (s *Store) dropUnsent(ctx context.Context, tx *sql.Tx, id string) error {
	_, err := s.exec(ctx, tx, `UPDATE alert_messages SET done_at = ? WHERE channel_id = ? AND done_at = 0`, now(), id)
	return err
}

// DeleteAlertChannel removes a channel and the messages that wait for it.
func (s *Store) DeleteAlertChannel(ctx context.Context, id string) error {
	return s.retryTx(ctx, func(tx *sql.Tx) error {
		// The channel first, as everywhere: sending locks it too.
		if _, err := s.exec(ctx, tx, `DELETE FROM alert_channels WHERE id = ?`, id); err != nil {
			return err
		}
		_, err := s.exec(ctx, tx, `DELETE FROM alert_messages WHERE channel_id = ?`, id)
		return err
	})
}

const alertColumns = `a.id, a.kind, a.subject, a.name, a.detail, a.raised_at, a.resolved_at, a.server, a.host`

func alertFields(a *Alert) []any {
	return []any{&a.ID, &a.Kind, &a.Subject, &a.Name, &a.Detail, &a.RaisedAt, &a.ResolvedAt, &a.Server, &a.Host}
}

func (s *Store) alerts(ctx context.Context, where string, args ...any) ([]*Alert, error) {
	rows, err := s.query(ctx, s.db, `SELECT `+alertColumns+` FROM alerts a `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Alert
	for rows.Next() {
		a := &Alert{}
		if err := rows.Scan(alertFields(a)...); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// OpenAlerts returns the problems that have not ended, the oldest first.
func (s *Store) OpenAlerts(ctx context.Context) ([]*Alert, error) {
	return s.alerts(ctx, `WHERE a.resolved_at = 0 ORDER BY a.raised_at, a.id`)
}

// PastAlerts returns the last n problems that ended, the newest first.
func (s *Store) PastAlerts(ctx context.Context, n int) ([]*Alert, error) {
	return s.alerts(ctx, `WHERE a.resolved_at > 0 ORDER BY a.resolved_at DESC, a.id LIMIT ?`, n)
}

// RaiseAlert records the problem a, which gets an ID, and a message about it
// for every enabled channel that gets its kind. When another server that sees
// the same problem was first, it changes nothing and returns false.
func (s *Store) RaiseAlert(ctx context.Context, a *Alert) (raised bool, err error) {
	a.ID, a.Name, a.Detail = secure.RandomID(), AlertText(a.Name), AlertText(a.Detail)
	err = s.lockedTx(ctx, func(tx *sql.Tx) error {
		raised = false
		q, args := `SELECT COUNT(*) FROM alerts WHERE resolved_at = 0 AND kind = ? AND subject = ?`, []any{a.Kind, a.Subject}
		if a.Once {
			q, args = `SELECT COUNT(*) FROM alerts WHERE kind = ? AND subject = ?`, []any{a.Kind, a.Subject}
		} else if a.Own {
			q, args = q+` AND server = ?`, append(args, a.Server)
		}
		var n int
		if err := s.queryRow(ctx, tx, q, args...).Scan(&n); err != nil || n > 0 {
			return err
		}
		raised = true
		if _, err := s.exec(ctx, tx, `INSERT INTO alerts (id, kind, subject, name, detail, raised_at, resolved_at, server, host) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)`,
			a.ID, a.Kind, a.Subject, a.Name, a.Detail, a.RaisedAt, a.Server, a.Host); err != nil {
			return err
		}
		channels, err := s.listAlertChannels(ctx, tx)
		if err != nil {
			return err
		}
		for _, c := range channels {
			if c.Enabled && slices.Contains(c.Kinds, a.Kind) {
				if err := s.addMessage(ctx, tx, c.ID, a.ID, false); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return raised && err == nil, err
}

func (s *Store) addMessage(ctx context.Context, tx *sql.Tx, channel, alert string, resolved bool) error {
	_, err := s.exec(ctx, tx, `INSERT INTO alert_messages (id, channel_id, alert_id, resolved, created_at, attempts, next_at, done_at) VALUES (?, ?, ?, ?, ?, 0, 0, 0)`,
		secure.RandomID(), channel, alert, resolved, now())
	return err
}

// UpdateAlert saves the name, the detail and the server of an alert.
func (s *Store) UpdateAlert(ctx context.Context, a *Alert) error {
	_, err := s.exec(ctx, s.db, `UPDATE alerts SET name = ?, detail = ?, server = ?, host = ? WHERE id = ?`, AlertText(a.Name), AlertText(a.Detail), a.Server, a.Host, a.ID)
	return err
}

// ResolveAlert records that the problem a ended at a.ResolvedAt, unless that
// is recorded already. With tell, the enabled channels that were told of it
// get a message.
func (s *Store) ResolveAlert(ctx context.Context, a *Alert, tell bool) error {
	return s.retryTx(ctx, func(tx *sql.Tx) error {
		res, err := s.exec(ctx, tx, `UPDATE alerts SET resolved_at = ? WHERE id = ? AND resolved_at = 0`, a.ResolvedAt, a.ID)
		if err != nil || !tell {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		rows, err := s.query(ctx, tx, `SELECT DISTINCT m.channel_id FROM alert_messages m JOIN alert_channels c ON c.id = m.channel_id
			WHERE m.alert_id = ? AND m.resolved = ? AND c.enabled = ?`, a.ID, false, true)
		if err != nil {
			return err
		}
		channels, err := scanStrings(rows)
		if err != nil {
			return err
		}
		for _, c := range channels {
			if err := s.addMessage(ctx, tx, c, a.ID, true); err != nil {
				return err
			}
		}
		return nil
	})
}

// nextMessage returns the oldest message that waits for a channel, or
// ErrNotFound when there is none, and when it is not its time yet: messages
// are sent in their order.
func (s *Store) nextMessage(ctx context.Context, q querier, channel string, at int64) (*AlertMessage, error) {
	m := &AlertMessage{Channel: channel, Alert: &Alert{}}
	err := s.queryRow(ctx, q, `SELECT m.id, m.resolved, m.created_at, m.attempts, m.next_at, `+alertColumns+`
		FROM alert_messages m JOIN alerts a ON a.id = m.alert_id WHERE m.channel_id = ? AND m.done_at = 0
		ORDER BY m.created_at, a.raised_at, m.alert_id, m.resolved LIMIT 1`, channel).
		Scan(append([]any{&m.ID, &m.Resolved, &m.CreatedAt, &m.Attempts, &m.NextAt}, alertFields(m.Alert)...)...)
	if err != nil {
		return nil, wrapErr(err)
	}
	if m.NextAt > at {
		return nil, ErrNotFound
	}
	return m, nil
}

// TakeAlertMessage returns the next message for the channel id at the time
// at, to be sent now, and the channel as it is now. It returns ErrNotFound
// when there is nothing to send. The attempt is counted first, and the
// message waits for as long as wait says for the attempts made: when its
// outcome cannot be recorded it is not sent again and again.
func (s *Store) TakeAlertMessage(ctx context.Context, id string, at int64, wait func(attempts int64) int64) (*AlertChannel, *AlertMessage, error) {
	if _, err := s.nextMessage(ctx, s.db, id, at); err != nil {
		return nil, nil, err // mostly: there is none
	}
	var (
		c *AlertChannel
		m *AlertMessage
	)
	err := s.retryTx(ctx, func(tx *sql.Tx) error {
		var err error
		if c, err = scanChannel(s.queryRow(ctx, tx, `SELECT `+channelColumns+` FROM alert_channels WHERE id = ?`+s.forUpdate(), id)); err != nil {
			return err
		}
		if !c.Enabled {
			return ErrNotFound
		}
		if m, err = s.nextMessage(ctx, tx, id, at); err != nil {
			return err
		}
		m.Attempts++
		m.NextAt = at + wait(m.Attempts)
		_, err = s.exec(ctx, tx, `UPDATE alert_messages SET attempts = ?, next_at = ? WHERE id = ?`, m.Attempts, m.NextAt, m.ID)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return c, m, nil
}

// AlertMessageSent records that m was sent to the channel c.
func (s *Store) AlertMessageSent(ctx context.Context, c *AlertChannel, m *AlertMessage, at int64) error {
	return s.messageDone(ctx, c, func(tx *sql.Tx, same bool) error {
		if _, err := s.exec(ctx, tx, `UPDATE alert_messages SET done_at = ? WHERE id = ?`, at, m.ID); err != nil || !same {
			return err
		}
		_, err := s.exec(ctx, tx, `UPDATE alert_channels SET sent_at = ?, failed_at = 0, error = '' WHERE id = ?`, at, c.ID)
		return err
	})
}

// AlertMessageFailed records why m could not be sent to the channel c. It is
// tried again at next; 0: not any more. When the channel was changed
// meanwhile, that says nothing about it, and m is tried as the change says.
func (s *Store) AlertMessageFailed(ctx context.Context, c *AlertChannel, m *AlertMessage, at, next int64, reason string) error {
	done := int64(0)
	if next == 0 {
		done = at
	}
	return s.messageDone(ctx, c, func(tx *sql.Tx, same bool) error {
		if !same {
			return nil
		}
		if _, err := s.exec(ctx, tx, `UPDATE alert_messages SET next_at = ?, done_at = ? WHERE id = ?`, next, done, m.ID); err != nil {
			return err
		}
		_, err := s.exec(ctx, tx, `UPDATE alert_channels SET failed_at = CASE WHEN failed_at = 0 THEN ? ELSE failed_at END, error = ? WHERE id = ?`, at, cut(reason, maxChannelError), c.ID)
		return err
	})
}

// messageDone runs fn, which records what became of a message to the channel
// c, unless c was deleted. It tells fn whether c is still as it was then.
func (s *Store) messageDone(ctx context.Context, c *AlertChannel, fn func(tx *sql.Tx, same bool) error) error {
	return s.retryTx(ctx, func(tx *sql.Tx) error {
		cur, err := scanChannel(s.queryRow(ctx, tx, `SELECT `+channelColumns+` FROM alert_channels WHERE id = ?`+s.forUpdate(), c.ID))
		if errors.Is(err, ErrNotFound) {
			return nil
		} else if err != nil {
			return err
		}
		return fn(tx, cur.UpdatedAt == c.UpdatedAt && ChannelVersion(cur) == ChannelVersion(c))
	})
}

// PurgeAlerts removes the problems that ended before the given time, and
// what was sent about them.
func (s *Store) PurgeAlerts(ctx context.Context, before int64) error {
	return s.retryTx(ctx, func(tx *sql.Tx) error {
		if _, err := s.exec(ctx, tx, `DELETE FROM alerts WHERE resolved_at > 0 AND resolved_at < ?`, before); err != nil {
			return err
		}
		_, err := s.exec(ctx, tx, `DELETE FROM alert_messages WHERE alert_id NOT IN (SELECT id FROM alerts)`)
		return err
	})
}

// LockedUsernames returns the names of the accounts that are locked at the
// time at because of failed sign-ins, at most n, and how many there are.
func (s *Store) LockedUsernames(ctx context.Context, at int64, n int) ([]string, int, error) {
	var total int
	until := notAhead(at + int64(MaxLockout.Seconds())) // see User.Locked
	if err := s.queryRow(ctx, s.db, `SELECT COUNT(*) FROM app_users WHERE locked_until > ? AND locked_until <= ?`, at, until).Scan(&total); err != nil || total == 0 {
		return nil, 0, err
	}
	rows, err := s.query(ctx, s.db, `SELECT username FROM app_users WHERE locked_until > ? AND locked_until <= ? ORDER BY username LIMIT ?`, at, until, n)
	if err != nil {
		return nil, 0, err
	}
	names, err := scanStrings(rows)
	return names, total, err
}

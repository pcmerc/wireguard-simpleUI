package core

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/webhook"
)

// Kinds of alerts (translation keys alert.<kind>, alert.<kind>.raised and
// alert.<kind>.resolved).
const (
	AlertOffline    = "worker_offline"
	AlertNotApplied = "not_applied"
	AlertBackup     = "backup_failed"
	AlertForward    = "audit_forward_failed"
	AlertLocked     = "accounts_locked"
	AlertUpdate     = "update_available" // not a problem yet: a newer version
)

// AlertKinds returns the kinds of alerts there can be here.
func (svc *Service) AlertKinds() []string {
	k := []string{AlertNotApplied, AlertBackup, AlertForward, AlertLocked, AlertUpdate}
	if svc.Distributed() {
		k = append([]string{AlertOffline}, k...)
	}
	return k
}

const (
	alertTick = 10 * time.Second
	// alertClear is how long a problem has to be gone before it is over:
	// one that comes and goes is told once.
	alertClear = 5 * time.Minute
	// lockedClear is the same for locked accounts: whoever tries passwords
	// for hours causes one message, not one for every lock.
	lockedClear = time.Hour
	// alertGiveUp is how long sending a message is tried.
	alertGiveUp = 24 * time.Hour
	// alertSendTimeout bounds one attempt.
	alertSendTimeout = time.Minute
	// alertKeep is how long problems that are over are kept.
	alertKeep = 90 * 24 * time.Hour
	// maxLockedNames is how many locked accounts a message names.
	maxLockedNames = 5
)

// alertDelay is how long a problem of a kind lasts before it is told: many
// are over by themselves in a moment, such as a worker that restarts.
func alertDelay(kind string) time.Duration {
	switch kind {
	case AlertOffline, AlertForward:
		return 5 * time.Minute
	case AlertNotApplied:
		return time.Minute
	}
	return 0
}

type alertKey struct{ kind, subject string }

// own reports whether each server that uses the database can have the
// problem for itself. The others are the same for all of them.
func (k alertKey) own() bool {
	return k.kind == AlertBackup || k.kind == AlertForward || k == alertKey{AlertNotApplied, store.MainLocation}
}

// problem is what is wrong now.
type problem struct {
	name   string
	detail string
	since  time.Time // zero: not known; then when it was first seen
	// unknown says that whether it is still wrong cannot be told, such as
	// the state of a worker without contact: an alert stays as it is.
	unknown bool
	// elsewhere says that a worker without contact to this server had some
	// since, by the database: with another main server, if there is one.
	elsewhere bool
}

// alertState is what checkAlerts remembers between its runs.
type alertState struct {
	mu    sync.Mutex
	since map[alertKey]time.Time // when a problem was first seen
	clear map[string]time.Time   // since when the problem of an open alert is gone, by its ID
	marks map[string]serverMark  // the records of the other servers
	met   map[string]bool        // the servers that ran next to this one
}

// serverMark is when a server's record changed last, by this one's clock:
// theirs may differ.
type serverMark struct{ at, seen int64 }

// problems returns what is wrong at time now, and everything that it looked
// at.
func (svc *Service) problems(ctx context.Context, now time.Time) (wrong map[alertKey]problem, watched map[alertKey]bool, err error) {
	wrong, watched = map[alertKey]problem{}, map[alertKey]bool{}
	infos, err := svc.Locations(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, li := range infos {
		p := problem{name: li.Name}
		offline, notApplied := alertKey{AlertOffline, li.ID}, alertKey{AlertNotApplied, li.ID}
		if li.Main {
			watched[notApplied] = true
			_, err := svc.Status()
			if err == nil {
				err = svc.LimitsErr()
			}
			if err == nil {
				err = svc.RouteErr()
			}
			if err != nil {
				p.detail = err.Error()
				wrong[notApplied] = p
			}
			continue
		}
		if !li.Enabled || !li.Location.Joined() {
			continue
		}
		watched[offline], watched[notApplied] = true, true
		st, ok := svc.LocationStatusOf(li.ID)
		if !ok || !st.Online(now) {
			p.since = st.LastSeen
			seen := time.Unix(li.Location.LastSeen, 0)
			if seen.After(st.LastSeen) {
				p.elsewhere = now.Sub(seen).Abs() < 5*time.Minute
				if !p.since.IsZero() && seen.Before(now) {
					p.since = seen
				}
			}
			wrong[offline] = p
			wrong[notApplied] = problem{unknown: true}
		} else if p.detail = cmp.Or(st.Error, st.LimitsError); p.detail != "" {
			wrong[notApplied] = p
		}
	}
	if svc.Cfg.Backup.Passphrase != "" {
		k := alertKey{AlertBackup, ""}
		watched[k] = true
		svc.backups.mu.Lock()
		if err := svc.backups.err; err != nil {
			wrong[k] = problem{detail: err.Error()}
		}
		svc.backups.mu.Unlock()
	}
	if svc.Forward != nil {
		k := alertKey{AlertForward, ""}
		watched[k] = true
		if st := svc.Forward.Status(); st.Err != "" {
			wrong[k] = problem{detail: st.Target + ": " + st.Err, since: st.Since}
		} else if !st.Known {
			wrong[k] = problem{unknown: true} // just started
		}
	}
	names, n, err := svc.Store.LockedUsernames(ctx, now.Unix(), maxLockedNames)
	if err != nil {
		return nil, nil, err
	}
	locked := alertKey{AlertLocked, ""}
	watched[locked] = true
	if n > 0 {
		name := strings.Join(names, ", ")
		if more := n - len(names); more > 0 {
			name += fmt.Sprintf(" (+%d)", more)
		}
		wrong[locked] = problem{name: name}
	}
	// It is not watched: that it was installed, or that there is a newer one,
	// needs no message.
	if up, err := svc.Update(ctx); err != nil {
		return nil, nil, err
	} else if up.Newer {
		wrong[alertKey{AlertUpdate, up.Latest}] = problem{name: up.Latest}
	}
	return wrong, watched, nil
}

// servers returns the ID and the host name of this server, and which others
// use the same database now, with their host names (svc.alerts.mu held).
func (svc *Service) servers(ctx context.Context, now time.Time) (self, host string, others map[string]string, err error) {
	svc.running.mu.Lock()
	self = svc.running.id
	svc.running.mu.Unlock()
	all, err := svc.Store.Instances(ctx)
	if err != nil {
		return "", "", nil, err
	}
	others = map[string]string{}
	marks := map[string]serverMark{}
	first := svc.alerts.marks == nil // the first time this server looks
	for _, in := range all {
		if in.ID == self {
			host = in.Host
			continue
		}
		m, ok := svc.alerts.marks[in.ID]
		if ok && m.at != in.At || !ok && !first {
			// It recorded that it runs while this one did.
			if svc.alerts.met == nil {
				svc.alerts.met = map[string]bool{}
			}
			svc.alerts.met[in.ID] = true
		}
		if !ok || m.at != in.At {
			m = serverMark{in.At, now.Unix()}
		}
		marks[in.ID] = m
		if now.Sub(time.Unix(m.seen, 0)) < 3*RunningInterval {
			others[in.ID] = in.Host
		}
	}
	svc.alerts.marks = marks
	if host == "" {
		host, _ = os.Hostname()
	}
	return self, host, others, nil
}

// checkAlerts raises an alert for every problem that lasts, and resolves
// those that are over.
func (svc *Service) checkAlerts(ctx context.Context, now time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	found, watched, err := svc.problems(ctx, now)
	if err != nil {
		return err
	}
	open, err := svc.Store.OpenAlerts(ctx)
	if err != nil {
		return err
	}
	st := &svc.alerts
	st.mu.Lock()
	defer st.mu.Unlock()
	self, host, others, err := svc.servers(ctx, now)
	if err != nil {
		return err
	}
	for k, p := range found {
		if len(others) > 0 && p.elsewhere {
			delete(found, k)
			continue
		}
		if len(others) > 0 && p.detail != "" {
			p.detail = host + ": " + p.detail
		}
		p.name, p.detail = store.AlertText(p.name), store.AlertText(p.detail) // as they are kept
		found[k] = p
	}
	if st.since == nil {
		st.since = map[alertKey]time.Time{}
	}
	var errs []error
	isOpen := map[alertKey]bool{}
	for _, a := range open {
		if k := (alertKey{a.Kind, a.Subject}); a.Server == self || !k.own() {
			isOpen[k] = true
		}
	}
	gone := map[string]time.Time{} // what stays of st.clear
	for _, a := range open {
		k := alertKey{a.Kind, a.Subject}
		p, wrong := found[k]
		// A worker says itself whether it works, also when it reported to
		// another server before.
		says := a.Kind == AlertNotApplied && !k.own() && watched[k]
		if _, runs := others[a.Server]; runs && !says {
			continue // what this server sees says nothing about that one
		}
		// What a server that stopped had for itself goes on with the one that
		// runs in its place: on the same host, or alone and only since then,
		// as a container that was made anew. Another one, which ran next to
		// it, cannot tell whether it is over.
		// Neither can one that has the new version already tell whether the one
		// that told of it, and is started again just now, has it too.
		lost := k.kind == AlertUpdate && !wrong && a.Server != self && len(others) > 0
		if k.own() && a.Server != self {
			here := a.Host == host || len(others) == 0 && !st.met[a.Server]
			if !here && slices.Contains(slices.Collect(maps.Values(others)), a.Host) {
				continue
			}
			lost = isOpen[k] || !here && (!wrong || p.unknown)
			isOpen[k] = isOpen[k] || !lost
		}
		if wrong && !lost {
			if !p.unknown && (p.name != a.Name || p.detail != a.Detail || a.Server != self || a.Host != host) {
				a.Name, a.Detail, a.Server, a.Host = p.name, p.detail, self, host
				errs = append(errs, svc.Store.UpdateAlert(ctx, a))
			}
			continue
		}
		since, ok := st.clear[a.ID]
		if !ok {
			since = now
		}
		wait := alertClear
		if a.Kind == AlertLocked {
			wait = lockedClear
		}
		if (watched[k] || lost) && now.Sub(since) < wait {
			gone[a.ID] = since
			continue
		}
		a.ResolvedAt = since.Unix()
		// That nobody is locked any more needs no message. And what is not
		// watched any more, such as a location that was turned off or
		// deleted, does not work again.
		if err := svc.Store.ResolveAlert(ctx, a, watched[k] && !lost && a.Kind != AlertLocked); err != nil {
			gone[a.ID] = since
			errs = append(errs, err)
			continue
		}
		svc.Log.Info("a problem is over", "kind", a.Kind, "location", a.Name)
	}
	st.clear = gone
	for k := range st.since {
		if p, ok := found[k]; !ok || p.unknown {
			delete(st.since, k)
		}
	}
	for k, p := range found {
		if p.unknown || isOpen[k] {
			continue
		}
		if st.since[k].IsZero() {
			st.since[k] = now
		}
		since := st.since[k]
		if now.Sub(since) < alertDelay(k.kind) {
			continue
		}
		if !p.since.IsZero() && p.since.Before(since) {
			since = p.since
		}
		a := &store.Alert{Kind: k.kind, Subject: k.subject, Name: p.name, Detail: p.detail, RaisedAt: since.Unix(), Server: self, Host: host, Own: k.own(), Once: k.kind == AlertUpdate}
		raised, err := svc.Store.RaiseAlert(ctx, a)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !raised {
			continue // another server was first
		}
		svc.Log.Warn("a problem lasts", "kind", k.kind, "location", p.name)
	}
	return errors.Join(errs...)
}

// watchAlerts looks for problems, and sends the messages about them.
func (svc *Service) watchAlerts(ctx context.Context) {
	go svc.sendAlerts(ctx)
	t := time.NewTicker(alertTick)
	defer t.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		err := svc.checkAlerts(ctx, time.Now())
		if err != nil && !failing && ctx.Err() == nil {
			svc.Log.Error("checking for problems to alert about failed", "err", err)
		}
		failing = err != nil
	}
}

// alertSending is the state of sending the messages, by channel.
type alertSending struct {
	mu      sync.Mutex
	busy    map[string]bool
	failing map[string]error // of the database, not of the channel
	wg      sync.WaitGroup
}

// sendAlerts sends the messages that wait.
func (svc *Service) sendAlerts(ctx context.Context) {
	t := time.NewTicker(alertTick)
	defer t.Stop()
	failing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		err := svc.startSending(ctx)
		if err != nil && !failing && ctx.Err() == nil {
			svc.Log.Error("sending alerts failed", "err", err)
		}
		failing = err != nil
	}
}

// startSending begins to send what waits for each channel, unless that goes
// on already. A channel that does not answer holds up no other.
func (svc *Service) startSending(ctx context.Context) error {
	channels, err := svc.Store.ListAlertChannels(ctx)
	if err != nil {
		return err
	}
	st := &svc.sending
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.busy == nil {
		st.busy, st.failing = map[string]bool{}, map[string]error{}
	}
	for _, c := range channels {
		if !c.Enabled || st.busy[c.ID] {
			continue
		}
		st.busy[c.ID] = true
		st.wg.Go(func() {
			err := svc.deliverTo(ctx, c.ID)
			st.mu.Lock()
			defer st.mu.Unlock()
			delete(st.busy, c.ID)
			if err == nil {
				delete(st.failing, c.ID)
				return
			}
			if st.failing[c.ID] == nil && ctx.Err() == nil {
				svc.Log.Error("sending alerts failed", "channel", c.Name, "err", err)
			}
			st.failing[c.ID] = err
		})
	}
	return nil
}

// alertRetry returns after how many seconds a message is tried again when
// attempts were made.
func alertRetry(attempts int64) int64 {
	return int64(min(30*time.Second<<min(attempts-1, 10), time.Hour) / time.Second)
}

// deliverTo sends what waits for the channel id, in its order, until that
// fails. The error is one of the database; that of the channel is recorded
// with it.
func (svc *Service) deliverTo(ctx context.Context, id string) error {
	for ctx.Err() == nil {
		// The channel is read each time: it can be changed at any time.
		c, m, err := svc.Store.TakeAlertMessage(ctx, id, time.Now().Unix(), alertRetry)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		} else if err != nil {
			return err
		}
		serr := svc.sendAlert(ctx, c, alertMessageID(m), svc.alertText(c.Language, m), m)
		if serr != nil && ctx.Err() != nil {
			return nil // stopping; it waits for the next start
		}
		// Recorded also while stopping, or it is sent again.
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), readTimeout)
		at := time.Now()
		if serr == nil {
			err = svc.Store.AlertMessageSent(rctx, c, m, at.Unix())
		} else {
			next := int64(0)
			if at.Sub(time.Unix(m.CreatedAt, 0)) < alertGiveUp {
				next = at.Unix() + alertRetry(m.Attempts)
			}
			svc.Log.Warn("sending an alert failed", "channel", c.Name, "err", serr, "retry", next > 0)
			err = svc.Store.AlertMessageFailed(rctx, c, m, at.Unix(), next, serr.Error())
		}
		cancel()
		if err != nil || serr != nil {
			return err
		}
	}
	return nil
}

// alertMessageID names a message to its receiver: the same every time it is
// sent, so that one it got twice can be told.
func alertMessageID(m *store.AlertMessage) string { return "msg_" + m.ID }

// alertText is what a message says: a first line for people who only see
// that one, and nothing about the inside of the server, since it goes
// through the services of others.
func (svc *Service) alertText(lang string, m *store.AlertMessage) string {
	lang = svc.LangFor(nil, lang)
	head, what := "alert.problem", ".raised"
	at := m.Alert.RaisedAt
	if m.Resolved {
		head, what, at = "alert.solved", ".resolved", m.Alert.ResolvedAt
	}
	args := []any{mailTime(time.Unix(at, 0))}
	switch m.Alert.Kind {
	case AlertOffline, AlertNotApplied:
		name := m.Alert.Name
		if name == "" {
			name = svc.tr(lang, "location.main")
		}
		args = []any{name, args[0]}
	case AlertLocked:
		args = []any{m.Alert.Name}
	case AlertUpdate:
		return svc.tr(lang, "alert."+m.Alert.Kind+what, m.Alert.Name)
	}
	return svc.tr(lang, head) + ": " + svc.tr(lang, "alert."+m.Alert.Kind+what, args...)
}

// alertData is the machine readable part of a message.
type alertData struct {
	Alert      string     `json:"alert"`
	Kind       string     `json:"kind"`
	Location   string     `json:"location,omitempty"`
	Version    string     `json:"version,omitempty"` // of AlertUpdate
	RaisedAt   time.Time  `json:"raised_at"`
	ResolvedAt *time.Time `json:"resolved_at,omitempty"`
}

// sendAlert sends text to the channel c; m is nil for a test.
func (svc *Service) sendAlert(ctx context.Context, c *store.AlertChannel, id, text string, m *store.AlertMessage) error {
	ctx, cancel := context.WithTimeout(ctx, alertSendTimeout)
	defer cancel()
	if c.Format == store.AlertEmail {
		if svc.Mailer == nil {
			return ErrMailUnavailable
		}
		lang := svc.LangFor(nil, c.Language)
		return svc.Mailer.SendNow(ctx, svc.compose(lang, c.Target, "", svc.tr(lang, "alert.subject"), text))
	}
	url, secret, err := svc.alertSecrets(c)
	if err != nil {
		return err
	}
	w := webhook.Message{ID: id, Type: "alert.test", Time: time.Now().UTC(), Server: svc.Cfg.BaseURL, Text: "wireguard-simpleUI: " + text}
	if m != nil {
		w.Type = "alert.raised"
		d := alertData{Alert: m.Alert.ID, Kind: m.Alert.Kind, Location: m.Alert.Name, RaisedAt: time.Unix(m.Alert.RaisedAt, 0).UTC()}
		switch m.Alert.Kind {
		case AlertLocked:
			d.Location = ""
		case AlertUpdate:
			d.Location, d.Version = "", m.Alert.Name
		}
		if m.Resolved {
			w.Type = "alert.resolved"
			at := time.Unix(m.Alert.ResolvedAt, 0).UTC()
			d.ResolvedAt = &at
		}
		w.Data = d
	}
	if c.Format != webhook.FormatJSON && svc.Cfg.BaseURL != "" {
		w.Text += "\n" + svc.Cfg.BaseURL + "/alerts"
	}
	return svc.webhooks().Send(ctx, url, c.Format, secret, w)
}

func (svc *Service) webhooks() *webhook.Sender {
	svc.webhookOnce.Do(func() {
		if svc.webhookSender == nil {
			svc.webhookSender = webhook.NewSender(svc.Cfg.Alerts.AllowPrivateWebhooks)
		}
	})
	return svc.webhookSender
}

// ---- channels ----

func aadChannel(id, what string) string { return "alert_channel:" + id + ":" + what }

func (svc *Service) alertSecrets(c *store.AlertChannel) (url, secret string, err error) {
	if url, err = svc.Box.OpenString(c.Target, aadChannel(c.ID, "url")); err != nil {
		return "", "", errors.New("the stored webhook address cannot be decrypted")
	}
	if c.Secret != "" {
		if secret, err = svc.Box.OpenString(c.Secret, aadChannel(c.ID, "secret")); err != nil {
			return "", "", errors.New("the stored signing secret cannot be decrypted")
		}
	}
	return url, secret, nil
}

// ChannelInput is what a form says about an alert channel.
type ChannelInput struct {
	Name     string
	Format   string // of a new channel
	Target   string // the email address, or that of the webhook; "": as it is
	Language string
	Kinds    []string
	Enabled  bool
	// NewSecret asks for a new signing secret for an existing channel.
	NewSecret bool
	// Version is store.ChannelVersion of the existing channel as the form
	// showed it.
	Version string
}

// AlertFormats are the formats of a channel.
var AlertFormats = append([]string{store.AlertEmail}, webhook.Formats...)

// SaveAlertChannel creates a channel, or changes the channel c. It returns
// the signing secret when it made one: it is shown this once.
func (svc *Service) SaveAlertChannel(ctx context.Context, c *store.AlertChannel, in ChannelInput) (*store.AlertChannel, string, error) {
	var errs []string
	isNew := c == nil
	n := store.AlertChannel{}
	if isNew {
		n.ID, n.Format = secure.RandomID(), in.Format
		if !slices.Contains(AlertFormats, n.Format) {
			errs = append(errs, "alert.err_format")
		}
	} else {
		n = *c
	}
	var ok bool
	if n.Name, ok = CleanText(in.Name, 128); !ok || n.Name == "" {
		errs = append(errs, "alert.err_name")
	}
	if n.Language = in.Language; svc.I18n != nil && !svc.I18n.Has(n.Language) {
		errs = append(errs, "alert.err_language")
	}
	n.Enabled, n.Kinds = in.Enabled, nil
	for _, k := range svc.AlertKinds() {
		if slices.Contains(in.Kinds, k) {
			n.Kinds = append(n.Kinds, k)
		}
	}
	if len(n.Kinds) == 0 {
		errs = append(errs, "alert.err_kinds")
	} else if !svc.Distributed() && (len(n.Kinds) == len(svc.AlertKinds()) || !isNew && slices.Contains(c.Kinds, AlertOffline)) {
		// Whoever wants to know everything gets that too, should this
		// server have other locations one day.
		n.Kinds = append(n.Kinds, AlertOffline)
	}
	switch target := strings.TrimSpace(in.Target); {
	case target == "" && !isNew:
	case n.Format == store.AlertEmail:
		addr, ok := NormalizeEmail(target)
		if !ok || addr == "" {
			errs = append(errs, "alert.err_email")
		}
		n.Target = addr
	default:
		u, err := webhook.ParseURL(target, svc.Cfg.Alerts.AllowPrivateWebhooks)
		if errors.Is(err, webhook.ErrNotAllowed) {
			errs = append(errs, "alert.err_private")
			break
		} else if err != nil {
			errs = append(errs, "alert.err_url")
			break
		}
		n.Host = u.Host
		if n.Target, err = svc.Box.SealString(u.String(), aadChannel(n.ID, "url")); err != nil {
			return nil, "", err
		}
	}
	if len(errs) > 0 {
		return nil, "", &ValidationError{Errs: errs}
	}
	secret := ""
	if n.Format == webhook.FormatJSON && (isNew || in.NewSecret) {
		secret = webhook.NewSecret()
		var err error
		if n.Secret, err = svc.Box.SealString(secret, aadChannel(n.ID, "secret")); err != nil {
			return nil, "", err
		}
	}
	var err error
	if isNew {
		err = svc.Store.CreateAlertChannel(ctx, &n)
	} else {
		err = svc.Store.UpdateAlertChannel(ctx, &n, in.Version)
	}
	switch {
	case errors.Is(err, store.ErrTooManyChannels):
		return nil, "", &ValidationError{Errs: []string{"alert.err_too_many"}}
	case errors.Is(err, store.ErrChanged):
		return nil, "", &ValidationError{Errs: []string{"alert.err_changed"}}
	case err != nil:
		return nil, "", err
	}
	return &n, secret, nil
}

// TestAlertChannel sends a test message to c, now.
func (svc *Service) TestAlertChannel(ctx context.Context, c *store.AlertChannel) error {
	err := svc.sendAlert(ctx, c, "msg_"+secure.RandomID(), svc.tr(svc.LangFor(nil, c.Language), "alert.test"), nil)
	if errors.Is(err, mail.ErrNotConfigured) {
		return ErrMailUnavailable
	}
	return err
}

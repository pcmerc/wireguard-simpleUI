// Package core contains the application services shared by the web layer:
// settings, WireGuard and firewall synchronisation, client lifecycle,
// configuration rendering, auditing and background jobs.
package core

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auditfwd"
	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/firewall"
	"github.com/pcmerc/wireguard-simpleui/internal/i18n"
	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/webhook"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

var storeAll = store.ClientScope{All: true}

// Service wires the application together.
type Service struct {
	Cfg       *config.Config
	Store     *store.Store
	Box       *secure.Box
	Device    wg.Device
	Collector *wg.Collector
	Firewall  *firewall.Manager
	Log       *slog.Logger
	// Mailer sends email; nil disables email entirely.
	Mailer *mail.Mailer
	// I18n translates emails.
	I18n *i18n.Bundle
	// Forward, when set, gets a copy of every audit log entry.
	Forward *auditfwd.Forwarder
	// Master is the master secret key, which backups hold.
	Master []byte
	// Version is the version of this program.
	Version string
	// ClusterCert is the main server's certificate (DER), which join tokens
	// carry; nil when not distributed.
	ClusterCert []byte

	backups backupState
	running runningState
	statsState

	caOnce sync.Once
	caPool *x509.CertPool
	caErr  error

	syncMu   sync.Mutex
	applyMu  sync.Mutex // held while a plan is applied, not while the database is read
	applier  Applier
	statusMu sync.RWMutex
	wgErr    error
	syncedAt time.Time
	applied  *Snapshot // the main server's, applied last or tried to
	// appliedKey is the server's key that went with it, sealed.
	appliedKey string

	unlockOnce  sync.Once
	unlockCheck chan struct{}

	history  historian
	counting countClock
	// purgeClock tells whether the time can be relied on to delete what is
	// old, since purgeFrom.
	purgeClock clock
	purgeFrom  time.Time
	// untold is about whose data an email could not be sent, and at which
	// level (of noteBandwidth).
	untold map[string]int64

	setups        signal // devices were set up; see applySetups
	alerts        alertState
	sending       alertSending
	notices       noticeLimits
	webhookOnce   sync.Once
	webhookSender *webhook.Sender
	updates       updateState
}

const (
	settingServerPrivate = "server_private_key"
	settingServerPublic  = "server_public_key"
)

// ErrWrongKey is returned when the secret key does not decrypt what is
// in the database.
var ErrWrongKey = errors.New("core: cannot decrypt server key; is the secret key correct?")

// Init prepares first-run state: server keys, settings and the bootstrap
// administrator.
func (svc *Service) Init(ctx context.Context) error {
	if _, ok, err := svc.Store.GetSetting(ctx, settingServerPrivate); err != nil {
		return err
	} else if !ok {
		kp, err := wg.GenerateKeyPair()
		if err != nil {
			return err
		}
		sealed, err := svc.Box.SealString(kp.Private, "server:private_key")
		if err != nil {
			return err
		}
		// Another server may start for the first time at the same moment.
		first, err := svc.Store.AddSettings(ctx, map[string]string{settingServerPrivate: sealed, settingServerPublic: kp.Public}, settingServerPrivate, settingServerPublic)
		if err != nil {
			return err
		}
		if first {
			svc.Log.Info("generated WireGuard server key pair", "public_key", kp.Public)
		}
	}
	for {
		// Another server may take over a WireGuard server meanwhile, which
		// stores a new pair.
		if err := svc.checkServerKey(ctx); err == nil {
			break
		} else if !errors.Is(err, store.ErrChanged) {
			return err
		}
	}
	if _, ok, err := svc.Store.GetSetting(ctx, settingsKey); err != nil {
		return err
	} else if !ok {
		ipv6 := svc.Cfg.WireGuard.Implementation == "mock" || ipv6Available()
		if !ipv6 {
			svc.Log.Warn("IPv6 is disabled on this host; using IPv4-only server addresses and DNS")
		}
		s := firstRunSettings(svc.Cfg, ipv6)
		if err := s.Validate(); err != nil {
			return err
		}
		b, err := encodeSettings(s)
		if err != nil {
			return err
		}
		if _, err := svc.Store.AddSettings(ctx, map[string]string{settingsKey: b}, settingsKey); err != nil {
			return err
		}
	}
	names, err := svc.Store.ReleaseOrphans(ctx)
	if err != nil {
		return err
	}
	for _, name := range names {
		svc.Log.Warn("client disabled: the account that it belonged to does not exist", "client", name)
		svc.Audit(ctx, nil, "", "client.disabled", name, "the account that it belonged to does not exist")
	}
	return svc.bootstrapAdmin(ctx)
}

// checkServerKey makes sure that the master key decrypts the server key, and
// refuses to run with the wrong key rather than silently generating new
// secrets. It corrects the public key if it is not that of the private one:
// the interface has the private key and the clients are told the public one,
// so nobody could connect. It returns store.ErrChanged when the keys were
// replaced meanwhile.
func (svc *Service) checkServerKey(ctx context.Context) error {
	// Read first: a pair stored after that has another one.
	stored, had, err := svc.Store.GetSetting(ctx, settingServerPublic)
	if err != nil {
		return err
	}
	priv, err := svc.serverPrivateKey(ctx)
	if err != nil {
		return err
	}
	pub, err := wg.PublicKey(priv)
	if err != nil {
		return fmt.Errorf("core: the server's private key: %w", err)
	}
	if stored == pub {
		return nil
	}
	if err := svc.Store.ReplaceSetting(ctx, settingServerPublic, stored, had, pub, nil, nil); err != nil {
		return err
	}
	svc.Log.Error("the stored public key of the server was not that of its private key; corrected: clients that got their configuration before need it again", "was", stored, "public_key", pub)
	return nil
}

// SaveSettingsRaw stores settings without applying them.
func (svc *Service) SaveSettingsRaw(ctx context.Context, s Settings) error {
	b, err := encodeSettings(s)
	if err != nil {
		return err
	}
	return svc.Store.SetSetting(ctx, settingsKey, b)
}

func (svc *Service) bootstrapAdmin(ctx context.Context) error {
	n, err := svc.Store.CountUsers(ctx)
	if err != nil || n > 0 {
		return err
	}
	if err := svc.Cfg.Bootstrap.PasswordMissing; err != nil {
		return fmt.Errorf("the password of the first administrator: %w", err)
	}
	username := NormalizeUsername(svc.Cfg.Bootstrap.AdminUsername)
	if !ValidUsername(username) {
		return fmt.Errorf("core: invalid bootstrap admin username %q", svc.Cfg.Bootstrap.AdminUsername)
	}
	password := svc.Cfg.Bootstrap.AdminPassword
	generated := password == ""
	if generated {
		password = auth.GeneratePassword()
	} else if err := auth.CheckPasswordPolicy(password, username); err != nil {
		return fmt.Errorf("core: bootstrap admin password does not meet the policy (min %d chars, 3 character classes): %v", auth.MinPasswordLength, err)
	}
	hash, err := auth.HashPassword(ctx, password)
	if err != nil {
		return err
	}
	u := &store.User{
		Username: username, DisplayName: "Administrator", PasswordHash: hash, Role: rbac.RoleAdmin,
		MustChangePassword: true, ClientQuota: -1, Language: "",
	}
	if err := svc.Store.CreateUser(ctx, u); errors.Is(err, store.ErrConflict) {
		svc.Log.Info("another server that started at the same moment made the administrator", "username", username)
		return nil
	} else if err != nil {
		return err
	}
	svc.Audit(ctx, nil, "", "user.bootstrap", username, "initial administrator created")
	if generated {
		// Written to stderr only once; the password must be changed at first login.
		fmt.Fprintf(os.Stderr, "\n================================================================\n"+
			" wireguard-simpleUI initial administrator\n   username: %s\n   password: %s\n"+
			" You will be asked to change this password at first login.\n"+
			"================================================================\n\n", username, password)
	}
	return nil
}

func (svc *Service) serverPrivateKey(ctx context.Context) (string, error) {
	sealed, ok, err := svc.Store.GetSetting(ctx, settingServerPrivate)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", ErrNoServerKey
	}
	priv, err := svc.Box.OpenString(sealed, "server:private_key")
	if err != nil {
		return "", fmt.Errorf("%w (%v)", ErrWrongKey, err)
	}
	return priv, nil
}

// ServerPublicKey returns the server public key.
func (svc *Service) ServerPublicKey(ctx context.Context) (string, error) {
	v, _, err := svc.Store.GetSetting(ctx, settingServerPublic)
	return v, err
}

// Sync brings the WireGuard device and firewall in line with the database.
func (svc *Service) Sync(ctx context.Context) error {
	// Without it the other servers see the change when they apply everything
	// again.
	nctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	if err := svc.Store.NoteChange(nctx); err != nil {
		svc.Log.Warn("other servers with this database apply the change later: it could not be announced", "err", err)
	}
	cancel()
	return svc.resync(ctx)
}

// resync is Sync when nothing was changed here.
func (svc *Service) resync(ctx context.Context) error {
	svc.syncMu.Lock()
	defer svc.syncMu.Unlock()
	err := svc.sync(ctx)
	svc.statusMu.Lock()
	svc.wgErr = err
	svc.syncedAt = time.Now()
	svc.statusMu.Unlock()
	// Workers fetch their snapshots again after every change.
	svc.notifyChange()
	if err != nil {
		svc.Log.Error("synchronising WireGuard failed", "err", err)
	}
	return err
}

// NotAppliedError is returned for a change that was stored, but could not
// be applied. It is tried again (see retrySync).
type NotAppliedError struct{ Err error }

func (e *NotAppliedError) Error() string {
	return "core: the change was saved, but not applied: " + e.Err.Error()
}

func (e *NotAppliedError) Unwrap() error { return e.Err }

// apply applies a change that was stored.
func (svc *Service) apply(ctx context.Context) error {
	if err := svc.Sync(ctx); err != nil {
		return &NotAppliedError{err}
	}
	return nil
}

// Status returns the result of the last synchronisation.
func (svc *Service) Status() (time.Time, error) {
	svc.statusMu.RLock()
	defer svc.statusMu.RUnlock()
	return svc.syncedAt, svc.wgErr
}

// LimitsErr returns why the speed limits do not hold on this server, or nil.
// Everything else does then, and no client is left out.
func (svc *Service) LimitsErr() error { return svc.Firewall.LimitsErr() }

// readTimeout bounds reading what to serve from the database. One that does
// not answer, such as on a host that is gone, would otherwise hold up every
// change until the connection fails, which can take many minutes.
const readTimeout = 30 * time.Second

// ownSnapshot returns what the main server has to serve, and its key.
func (svc *Service) ownSnapshot(ctx context.Context) (*Snapshot, string, error) {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	// First: what follows then has that change.
	change, err := svc.Store.LastChange(ctx)
	if err != nil {
		return nil, "", err
	}
	s, err := svc.Settings(ctx)
	if err != nil {
		return nil, "", err
	}
	priv, err := svc.serverPrivateKey(ctx)
	if err != nil {
		return nil, "", err
	}
	groups, err := svc.Store.LocationGroups(ctx)
	if err != nil {
		return nil, "", err
	}
	snap, err := svc.buildSnapshot(ctx, s, svc.mainInfo(s, groups))
	if err != nil {
		return nil, "", err
	}
	snap.unlocked.change = change
	svc.NoteGiven(store.MainLocation, snap)
	return snap, priv, nil
}

func (svc *Service) sync(ctx context.Context) error {
	snap, priv, err := svc.ownSnapshot(ctx)
	if err != nil {
		return err
	}
	key, err := svc.Box.SealString(priv, appliedKeyContext)
	if err != nil {
		return err
	}
	svc.applyMu.Lock()
	defer svc.applyMu.Unlock()
	plan, err := PlanFromSnapshot(snap, svc.Cfg.WireGuard.Implementation, time.Now(), svc.Log)
	if err != nil {
		return err
	}
	svc.applier.Device, svc.applier.Firewall, svc.applier.Log = svc.Device, svc.Firewall, svc.Log
	err = svc.applier.Apply(ctx, plan, priv)
	svc.statusMu.Lock()
	svc.applied, svc.appliedKey = snap, key
	svc.statusMu.Unlock()
	if err == nil {
		svc.statsMu.Lock()
		svc.noteApplied(store.MainLocation, time.Now())
		svc.statsMu.Unlock()
	}
	return err
}

const appliedKeyContext = "server:applied_key"

// applyLast applies again what was applied last, less the clients whose time
// is up. Unlike Sync it does not need the database.
func (svc *Service) applyLast(ctx context.Context) error {
	svc.applyMu.Lock()
	defer svc.applyMu.Unlock()
	svc.statusMu.RLock()
	snap, key := svc.applied, svc.appliedKey
	svc.statusMu.RUnlock()
	if snap == nil {
		return nil
	}
	priv, err := svc.Box.OpenString(key, appliedKeyContext)
	if err != nil {
		return err
	}
	plan, err := PlanFromSnapshot(snap, svc.Cfg.WireGuard.Implementation, time.Now(), svc.Log)
	if err != nil {
		return err
	}
	return svc.applier.Apply(ctx, plan, priv)
}

// safePeers returns the peers that are safe to keep while the firewall spec
// want could not be applied: those whose rules are identical in the last
// applied spec (still active), and unfiltered peers when isolation is off,
// which need no rule at all.
func safePeers(peers []wg.ServerPeer, ids []string, want, applied *firewall.Spec) []wg.ServerPeer {
	active := map[string]firewall.Client{}
	if applied != nil && (applied.ClientIsolation || !want.ClientIsolation) {
		for _, c := range applied.Clients {
			active[c.ID] = c
		}
	}
	wantByID := map[string]firewall.Client{}
	for _, c := range want.Clients {
		wantByID[c.ID] = c
	}
	var out []wg.ServerPeer
	for i, p := range peers {
		c := wantByID[ids[i]]
		if old, ok := active[c.ID]; (ok && old.Equal(c)) || (!c.Filter && !want.ClientIsolation) {
			out = append(out, p)
		}
	}
	return out
}

// hostResolvers returns the DNS entries that are addresses of the server
// itself on the tunnel, which a filtered client must still reach.
func hostResolvers(dns []string, nets []netip.Prefix) []netip.Addr {
	var out []netip.Addr
	for _, d := range dns {
		a, err := netip.ParseAddr(d)
		if err != nil {
			continue
		}
		for _, n := range nets {
			if n.Addr() == a {
				out = append(out, a)
				break
			}
		}
	}
	return out
}

func maskAll(ps []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, len(ps))
	for i, p := range ps {
		out[i] = p.Masked()
	}
	return out
}

// RulesInterval is how often a server checks that its firewall rules are
// still there: when the host's own firewall is loaded again, they may go
// with it, and nothing restricts the clients that are connected.
const RulesInterval = 10 * time.Second

// RunBackground starts periodic jobs until ctx is cancelled. The Mailer is
// not one of them: requests that end later send emails, too.
func (svc *Service) RunBackground(ctx context.Context) {
	go svc.Collector.Run(ctx)
	go svc.watchUnlocks(ctx)
	go svc.watchApplied(ctx)
	go svc.applySetups(ctx, setupGrace)
	go svc.watchHistory(ctx)
	go svc.watchAlerts(ctx)
	go svc.watchUpdate(ctx)
	go svc.watchPurge(ctx)
	go svc.watchBackups(ctx, 5*time.Minute, backupHangs)
	expiry := time.NewTicker(30 * time.Second)
	resync := time.NewTicker(5 * time.Minute)
	retry := time.NewTicker(retryInterval)
	defer retry.Stop()
	defer expiry.Stop()
	defer resync.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-expiry.C:
			svc.expire(ctx)
		case <-retry.C:
			svc.retrySync(ctx)
		case <-resync.C:
			// Periodically re-assert state in case something else changed
			// the interface or firewall.
			_ = svc.resync(ctx)
		}
	}
}

// watchPurge deletes what is old, once an hour. It does so on its own: when
// the database holds it up, such as for a server that vanished in the middle
// of a change, clients that expire are still disabled.
func (svc *Service) watchPurge(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	// The clock may be set only now, when the host has just started.
	svc.purgeFrom = time.Now()
	svc.purgeClock.right(svc.purgeFrom.Round(0), 0)
	first := time.NewTimer(firstPurge)
	defer first.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-first.C:
		}
		svc.purge(ctx)
	}
}

// retryInterval is how long after a synchronisation that failed the next is
// tried, as on workers.
const retryInterval = 30 * time.Second

// RouteErr returns why this server has no route to some networks behind
// clients, or nil. It does not affect anything else.
func (svc *Service) RouteErr() error { return svc.applier.RouteErr() }

// retrySync synchronises again when that failed: clients may be left out.
// Whether another server still has the interface is for restoreRules to see.
func (svc *Service) retrySync(ctx context.Context) {
	if _, err := svc.Status(); err != nil && !svc.applier.Foreign() {
		_ = svc.resync(ctx)
	}
}

// LogRestored logs what RestoreRules did.
func LogRestored(log *slog.Logger, err error) {
	if errors.Is(err, firewall.ErrIPv6) {
		log.Error("something else on this host removed the firewall rules; only those for IPv4 are in place again, and clients that need others are disconnected", "err", err)
		return
	}
	if err != nil {
		log.Error("something else on this host removed the firewall rules, and applying them again failed; clients they restrict are disconnected", "err", err)
		return
	}
	log.Warn("something else on this host removed the firewall rules; they were applied again")
}

// LogLimitsRestored logs what RestoreLimits did. That it failed is logged by
// the firewall.
func LogLimitsRestored(log *slog.Logger, err error) {
	if err == nil {
		log.Warn("something else on this host removed the speed limits; they were applied again")
	}
}

// restoreRules applies the firewall rules again if they are gone. If that
// fails, retrySync connects the clients again that need none.
func (svc *Service) restoreRules(ctx context.Context) {
	svc.applyMu.Lock()
	lost := svc.applier.Lost(ctx)
	svc.applyMu.Unlock()
	if lost {
		// First without the database, which may not answer: until then
		// clients could be connected that no rule restricts.
		_ = svc.applyLast(ctx)
		_ = svc.resync(ctx)
	}
	svc.applyMu.Lock()
	gone, err := svc.applier.RestoreRules(ctx)
	svc.applyMu.Unlock()
	if gone {
		LogRestored(svc.Log, err)
	}
	if err != nil {
		svc.statusMu.Lock()
		svc.wgErr = err
		svc.statusMu.Unlock()
		return
	}
	svc.applyMu.Lock()
	gone, err = svc.applier.RestoreLimits(ctx)
	svc.applyMu.Unlock()
	if gone {
		LogLimitsRestored(svc.Log, err)
	}
}

func (svc *Service) expire(ctx context.Context) {
	// They are disconnected without it (see watchApplied).
	dctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	n := 0
	entry := func(c *store.Client) *store.AuditEntry {
		return auditEntry(nil, "", "client.expired", c.Name, "client disabled at expiry")
	}
	err := svc.Store.DisableExpiredClients(dctx, time.Now().Unix(), entry, func(c *store.Client, e *store.AuditEntry) {
		n++
		svc.Log.Info("client expired and was disabled", "client", c.ID)
		svc.logAudit(e)
	})
	if err != nil && ctx.Err() == nil {
		svc.Log.Error("expiring clients failed", "disabled", n, "err", err)
	}
	if n > 0 && ctx.Err() == nil {
		_ = svc.Sync(ctx)
	}
}

// firstPurge is how long after the start purge runs first.
const firstPurge = 10 * time.Minute

// maxAuditRetention is for how many days audit entries can be kept: with some
// centuries, the date before which they are old has no number any more.
const maxAuditRetention = 36500

// purge deletes what is old, unless the clock jumped just now: with one that is
// ahead for a moment, that would be everything.
func (svc *Service) purge(ctx context.Context) {
	t := time.Now()
	if svc.purgeFrom.IsZero() {
		svc.purgeFrom = t
	}
	if !svc.purgeClock.right(t.Round(0), t.Sub(svc.purgeFrom)) {
		svc.Log.Warn("the clock of this host jumped; what is old is deleted in an hour", "now", t.UTC().Format(time.RFC3339))
		return
	}
	if unset, err := svc.unset(ctx, t, t.Sub(svc.purgeFrom)); err != nil || unset {
		svc.Log.Warn("the clock of this host is behind what was saved last, or that cannot be read; what is old is deleted in an hour", "now", t.UTC().Format(time.RFC3339), "err", err)
		return
	}
	did := func(what string, err error) {
		if err != nil && ctx.Err() == nil {
			svc.Log.Warn("deleting what is old failed", "what", what, "err", err)
		}
	}
	did("sessions", svc.Store.PurgeSessions(ctx, t.Unix(), t.Add(-svc.Cfg.Session.IdleTimeout).Unix()))
	did("one-time links", svc.Store.PurgeOneTimeLinks(ctx, t.Add(-24*time.Hour).Unix()))
	did("VPN sign-ins", svc.Store.PurgeUnlocks(ctx, t))
	did("alerts", svc.Store.PurgeAlerts(ctx, t.Add(-alertKeep).Unix()))
	did("links of accounts", svc.Store.PurgeAccountTokens(ctx, t.Add(-24*time.Hour).Unix()))
	did("records of emails", svc.Store.PurgeNotifications(ctx, t.AddDate(0, 0, -180).Unix()))
	if s, err := svc.Settings(ctx); err != nil {
		did("audit log and history", err)
	} else {
		did("audit log", svc.Store.PurgeAudit(ctx, t.AddDate(0, 0, -min(s.AuditRetentionDays, maxAuditRetention)).UnixNano()))
		svc.purgeHistory(ctx, &s, t)
	}
	svc.expiryWarnings(ctx)
	svc.disableUnused(ctx, t)
	if err := svc.Store.EmptyLog(ctx); err != nil {
		svc.Log.Warn("emptying the write-ahead log of the database failed", "err", err)
	}
}

// Shutdown leaves the interface and the firewall rules in place: connected
// clients survive a restart of the UI, and per-client filtering keeps being
// enforced while the process is down (removing the rules while the
// interface stays up would fail open). The rules are replaced atomically on
// the next start.
func (svc *Service) Shutdown(ctx context.Context) {
	hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	now := time.Now()
	why, err := svc.countsAt(hctx, now)
	if err == nil && why == "" { // otherwise it is counted after the next start
		err = svc.recordHistory(hctx, now, true)
	}
	if err != nil {
		svc.Log.Warn("saving the history of connections failed", "err", err)
	}
	cancel()
	// The rules stay in place: a key that was replaced must not stay too.
	svc.syncSetups(ctx)
	// A backup may take long to end, such as on a share that hangs.
	svc.waitBackup(ctx)
	svc.markStopped(ctx)
	svc.Log.Info("shutting down; WireGuard interface and firewall rules are left in place")
}

// Audit records an action. actor may be nil for system actions.
func (svc *Service) Audit(ctx context.Context, actor *store.User, ip, action, target, details string) {
	_ = svc.AuditErr(ctx, actor, ip, action, target, details)
}

// auditTimeout bounds writing an audit entry.
const auditTimeout = 30 * time.Second

type boundAuditKey struct{}

// BoundAudit marks ctx as one whose end also ends the audit writes made
// with it, such as a shutdown's, whose time is counted: its deadline and
// its cancellation then bound them.
func BoundAudit(ctx context.Context) context.Context {
	return context.WithValue(ctx, boundAuditKey{}, true)
}

// auditContext returns the context to write an entry with: for up to
// auditTimeout, and within ctx's deadline and cancellation only when ctx
// is marked by BoundAudit.
func auditContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx.Value(boundAuditKey{}) == nil {
		ctx = context.WithoutCancel(ctx)
	}
	return context.WithTimeout(ctx, auditTimeout)
}

// AuditErr is Audit, returning whether the entry was written. The entry is
// written whatever happens to ctx meanwhile, so that a request whose
// client goes away, or that runs up to its deadline, is still recorded;
// only a context marked by BoundAudit ends the write with it.
func (svc *Service) AuditErr(ctx context.Context, actor *store.User, ip, action, target, details string) error {
	e := auditEntry(actor, ip, action, target, details)
	ctx, cancel := auditContext(ctx)
	defer cancel()
	err := svc.Store.AddAudit(ctx, e)
	if err != nil {
		svc.Log.Error("writing audit log failed", "err", err, "action", action)
	}
	svc.logAudit(e)
	return err
}

// auditEntry returns the audit entry of an action; actor may be nil.
func auditEntry(actor *store.User, ip, action, target, details string) *store.AuditEntry {
	e := &store.AuditEntry{Action: action, Target: target, Details: details, IP: ip, Actor: "system"}
	if actor != nil {
		e.ActorID, e.Actor = actor.ID, actor.Username
	}
	return e
}

// logAudit writes e to the log too, and forwards it where that is set up.
func (svc *Service) logAudit(e *store.AuditEntry) {
	svc.Log.Info("audit", "actor", e.Actor, "action", e.Action, "target", e.Target, "ip", e.IP)
	if svc.Forward != nil {
		svc.Forward.Send(e)
	}
}

// forwardingSysctls are the sysctls that must be 1 for clients to reach
// anything beyond the server.
var forwardingSysctls = []string{"/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"}

// EnableIPForwarding makes sure IP forwarding is on (best effort). A sysctl
// that is already 1, for example set by Docker's `sysctls` or on the host, is
// left alone: in a container /proc/sys is read-only, so writing it would fail
// even though nothing needs to change.
func EnableIPForwarding(log *slog.Logger) { enableForwarding(log, forwardingSysctls) }

func enableForwarding(log *slog.Logger, paths []string) {
	for _, p := range paths {
		p = filepath.Clean(p)
		cur, err := os.ReadFile(p)
		switch {
		case errors.Is(err, os.ErrNotExist):
			log.Debug("forwarding sysctl not present (protocol disabled?)", "path", p)
			continue
		case err == nil && strings.TrimSpace(string(cur)) == "1":
			log.Debug("IP forwarding already enabled", "path", p)
			continue
		}
		if err := os.WriteFile(p, []byte("1\n"), 0o644); err != nil {
			log.Warn("IP forwarding is off and could not be enabled; clients can only reach the server. Set it on the host or via docker sysctls", "path", p, "err", err)
			continue
		}
		log.Info("enabled IP forwarding", "path", p)
	}
}

// NormalizeUsername lower-cases and trims a username.
func NormalizeUsername(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// ValidUsername checks the username format.
func ValidUsername(s string) bool {
	if len(s) < 2 || len(s) > 64 {
		return false
	}
	for i, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || (i > 0 && (r == '.' || r == '_' || r == '-' || r == '@'))
		if !ok {
			return false
		}
	}
	return true
}

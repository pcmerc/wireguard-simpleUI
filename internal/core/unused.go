package core

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// Clients that were not connected for Settings.UnusedDays are disabled. That
// is known from the history, and a day counts only when it was kept for
// every location the client may use: while a server was off or a worker had
// no contact, nobody knows whether the client was used, or could be.

// MinUnusedDays is the fewest days without a connection that clients can be
// disabled after.
const MinUnusedDays = 7

// Unused says how long a client was not used.
type Unused struct {
	Since int64 // when it was last connected, or since when that is known
	Days  int   // the full days since then that count
	Left  int   // after how many more it is disabled; 0: now
}

// saveWatched records on which day the history of the locations was kept.
func (svc *Service) saveWatched(ctx context.Context, h *historian, now time.Time) error {
	day := now.Unix() / 86400
	var locs []string
	for loc := range svc.collectors() {
		if at, err := svc.Collector.Healthy(); loc == store.MainLocation && (err != nil || now.Sub(at) > remoteStale) {
			continue // its statistics cannot be read
		}
		if h.watched[loc] != day {
			locs = append(locs, loc)
		}
	}
	if len(locs) == 0 {
		return nil
	}
	if err := svc.Store.WatchedDay(ctx, locs, day); err != nil {
		return err
	}
	for _, loc := range locs {
		h.watched[loc] = day
	}
	return nil
}

// countDays returns how many of the days after from and before to are in
// every one of the sets.
func countDays(sets []map[int64]bool, from, to int64) int {
	n := 0
	for d := max(from+1, to-store.MaxUnusedDays); d < to; d++ {
		if !slices.ContainsFunc(sets, func(s map[int64]bool) bool { return !s[d] }) {
			n++
		}
	}
	return n
}

// UnusedClients returns how long each client was not used that can be
// disabled for it, by ID, as the settings s say: none when they never are.
func (svc *Service) UnusedClients(ctx context.Context, s *Settings, now time.Time) (map[string]Unused, error) {
	out, _, err := svc.unusedClients(ctx, s, now)
	return out, err
}

func (svc *Service) unusedClients(ctx context.Context, s *Settings, now time.Time) (map[string]Unused, []*store.Client, error) {
	if s.UnusedDays == 0 || s.HistoryDays == 0 {
		return nil, nil, nil
	}
	last, began, err := svc.LastConnected(ctx, storeAll)
	if err != nil || began == 0 {
		return nil, nil, err
	}
	watched, err := svc.Store.WatchedDays(ctx)
	if err != nil {
		return nil, nil, err
	}
	locs, err := svc.Locations(ctx)
	if err != nil {
		return nil, nil, err
	}
	clients, a, err := svc.clientAssignments(ctx, true)
	if err != nil {
		return nil, nil, err
	}
	out := map[string]Unused{}
	today := now.Unix() / 86400
	for _, c := range clients {
		if !c.Enabled || c.KeepUnused || c.Expired(now) || a.access.OwnerOff(c) {
			continue
		}
		var days []map[int64]bool // of each location it may use
		for _, l := range locs {
			if l.Enabled && l.Ready && (!svc.Distributed() || a.allows(c, l.ID)) {
				days = append(days, watched[l.ID])
			}
		}
		if len(days) == 0 { // it can be used nowhere
			days = append(days, watched[store.MainLocation])
		}
		u := Unused{Since: max(UnusedSince(c, storeAll, last, began), c.IdleFrom)}
		u.Days = countDays(days, u.Since/86400, today)
		grace := s.UnusedWarnDays - countDays(days, s.UnusedFrom/86400, today)
		u.Left = max(s.UnusedDays-u.Days, grace, 0)
		out[c.ID] = u
	}
	return out, clients, nil
}

// disableUnused disables the clients that were not used for as long as the
// settings say, and tells the owners of those that will be before.
func (svc *Service) disableUnused(ctx context.Context, now time.Time) {
	s, err := svc.Settings(ctx)
	if err != nil || s.UnusedDays == 0 || s.HistoryDays == 0 {
		return
	}
	// First what happened until now: without it nothing is known.
	if err := svc.recordHistory(ctx, now, true); err != nil {
		svc.Log.Error("looking for unused clients failed", "err", err)
		return
	}
	unused, clients, err := svc.unusedClients(ctx, &s, now)
	if err != nil {
		svc.Log.Error("looking for unused clients failed", "err", err)
		return
	}
	mail := svc.MailConfigured(ctx)
	changed := false
	for _, c := range clients {
		u, ok := unused[c.ID]
		switch {
		case !ok:
		case u.Left == 0:
			done, err := svc.Store.DisableUnusedClient(ctx, c, u.Since)
			if err != nil {
				svc.Log.Error("disabling an unused client failed", "client", c.ID, "err", err)
			} else if done {
				changed = true
				svc.Audit(ctx, nil, "", "client.unused", c.Name, fmt.Sprintf("client disabled: not connected since %s", time.Unix(u.Since, 0).UTC().Format(time.RFC3339)))
			}
		case mail && u.Left <= s.UnusedWarnDays:
			svc.warnUnused(ctx, c, u)
		}
	}
	if changed {
		_ = svc.Sync(ctx)
	}
}

// warnUnused tells once that the client c will be disabled.
func (svc *Service) warnUnused(ctx context.Context, c *store.Client, u Unused) {
	to, name, lang := svc.clientRecipient(ctx, c)
	if to == "" {
		return
	}
	first, err := svc.Store.MarkNotified(ctx, "unused", fmt.Sprintf("%s:%d", c.ID, u.Since/86400))
	if err != nil || !first {
		return
	}
	m := svc.compose(lang, to, name, svc.tr(lang, "mail.unused.subject", c.Name),
		svc.tr(lang, "mail.unused.body", c.Name, mailTime(time.Unix(u.Since, 0)), u.Left), svc.tr(lang, "mail.unused.keep"))
	if err := svc.enqueue(ctx, m); err != nil {
		svc.Log.Warn("warning about an unused client not sent", "client", c.ID, "err", err)
	}
}

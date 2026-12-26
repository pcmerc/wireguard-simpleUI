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
	Noted int64 // since when it is known that it will be soon; 0: it will not
}

// saveWatched records on which day the history of the locations was kept.
func (svc *Service) saveWatched(ctx context.Context, h *historian, now time.Time) error {
	day := now.Unix() / 86400
	var locs []string
	for loc := range svc.collectors() {
		if h.watched[loc] != day && svc.watches(loc, now) {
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

// watches reports whether the clients of a location can use it at time now,
// and their statistics tell when they do.
func (svc *Service) watches(loc string, now time.Time) bool {
	if loc == store.MainLocation {
		at, err := svc.Collector.Healthy()
		_, syncErr := svc.Status()
		return err == nil && syncErr == nil && now.Sub(at) <= remoteStale
	}
	st, ok := svc.LocationStatusOf(loc)
	return ok && st.Complete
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
	out, _, _, err := svc.unusedClients(ctx, s, now)
	return out, err
}

// unusedClients also returns all clients, and which are cut off because
// their data is used up: they cannot be used.
func (svc *Service) unusedClients(ctx context.Context, s *Settings, now time.Time) (out map[string]Unused, clients []*store.Client, cut map[string]bool, err error) {
	if s.UnusedDays == 0 || s.HistoryDays == 0 {
		return nil, nil, nil, nil
	}
	last, began, err := svc.LastConnected(ctx, storeAll)
	if err != nil || began == 0 {
		return nil, nil, nil, err
	}
	watched, err := svc.Store.WatchedDays(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	clients, a, err := svc.clientAssignments(ctx, true)
	if err != nil {
		return nil, nil, nil, err
	}
	// Without distributed mode no worker is heard, and nobody knows whether
	// its clients use it: these days do not count, as in any other mode.
	locs, err := svc.storedLocations(ctx, *s, a.groups)
	if err != nil {
		return nil, nil, nil, err
	}
	out, cut = map[string]Unused{}, map[string]bool{}
	today := now.Unix() / 86400
	for _, c := range clients {
		if c.Enabled && a.access.OutOfData(c) {
			cut[c.ID] = true
			continue
		}
		if !c.Enabled || c.KeepUnused || c.Expired(now) || a.access.OwnerOff(c) {
			continue
		}
		var days []map[int64]bool // of each location it may use
		for _, l := range locs {
			if l.Enabled && l.Ready && a.allows(c, l.ID) {
				days = append(days, watched[l.ID])
			}
		}
		if len(days) == 0 { // it can be used nowhere
			days = append(days, watched[store.MainLocation])
		}
		u := Unused{Since: max(UnusedSince(c, storeAll, last, began), c.IdleFrom)}
		u.Days = countDays(days, u.Since/86400, today)
		u.Left = s.UnusedDays - u.Days
		if warn := s.unusedSoon(); u.Left <= warn {
			// It may have got here at once: an exemption ended, or a server
			// that kept its days from counting is gone.
			u.Noted = now.Unix()
			if c.IdleNoted > 0 {
				u.Noted = max(c.IdleNoted, s.UnusedFrom)
			}
			u.Left = max(u.Left, warn-countDays(days, u.Noted/86400-1, today), 0)
		}
		out[c.ID] = u
	}
	return out, clients, cut, nil
}

// unusedSoon returns with how many days left it is noted that a client will
// be disabled. It has at least these days from then on.
func (s *Settings) unusedSoon() int { return max(s.UnusedWarnDays, 1) }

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
	unused, clients, cut, err := svc.unusedClients(ctx, &s, now)
	if err != nil {
		svc.Log.Error("looking for unused clients failed", "err", err)
		return
	}
	mail := svc.MailConfigured(ctx)
	changed := false
	var soon, not, off []string // to be noted
	for _, c := range clients {
		if ctx.Err() != nil {
			return
		}
		if cut[c.ID] && c.IdleFrom/86400 < now.Unix()/86400 {
			// These days do not count when it can be used again.
			off = append(off, c.ID)
			continue
		}
		u, ok := unused[c.ID]
		if u.Noted > 0 && c.IdleNoted == 0 {
			soon = append(soon, c.ID)
		} else if u.Noted == 0 && c.IdleNoted > 0 {
			not = append(not, c.ID)
		}
		switch {
		case !ok:
		case u.Left == 0:
			e := auditEntry(nil, "", "client.unused", c.Name, fmt.Sprintf("client disabled: not connected since %s", time.Unix(u.Since, 0).UTC().Format(time.RFC3339)))
			done, err := svc.Store.DisableUnusedClient(ctx, c, u.Since, e)
			if err != nil {
				svc.Log.Error("disabling an unused client failed", "client", c.ID, "err", err)
			} else if done {
				changed = true
				svc.logAudit(e)
			}
		case mail && u.Left <= s.UnusedWarnDays:
			svc.warnUnused(ctx, c, u)
		}
	}
	if err := svc.Store.NotUnusedUntil(ctx, off, now.Unix()); err != nil {
		svc.Log.Error("recording unused clients failed", "err", err)
	}
	for at, ids := range map[int64][]string{now.Unix(): soon, 0: not} {
		if err := svc.Store.NoteUnused(ctx, ids, at); err != nil {
			svc.Log.Error("recording unused clients failed", "err", err)
		}
	}
	if changed {
		_ = svc.Sync(ctx)
	}
}

// warnUnused tells once that the client c will be disabled.
func (svc *Service) warnUnused(ctx context.Context, c *store.Client, u Unused) {
	r, err := svc.clientRecipient(ctx, c)
	if err != nil || r.to == "" {
		return
	}
	m := svc.compose(r.lang, r.to, r.name, svc.tr(r.lang, "mail.unused.subject", r.about),
		svc.tr(r.lang, "mail.unused.body", r.about, mailTime(time.Unix(u.Since, 0)), u.Left), svc.tr(r.lang, "mail.unused.keep"))
	if err := svc.enqueueOnce(ctx, "unused", fmt.Sprintf("%s:%d", c.ID, u.Noted/86400), r, m); err != nil {
		svc.Log.Warn("warning about an unused client not sent yet", "client", c.ID, "err", err)
	}
}

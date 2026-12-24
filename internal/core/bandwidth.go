package core

import (
	"context"
	"fmt"
	"maps"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// Clients whose data, or their owner's, is used up are left out of every
// snapshot until the period ends, like locked ones, or slowed down, as the
// limit says (see store.Bandwidth). What was moved is counted with the
// history, about once a minute.

// SnapshotLimit is the speed of a client, or of all clients of one user
// together, at one location.
type SnapshotLimit struct {
	ID     string `json:"id"`
	Shared bool   `json:"shared,omitempty"` // of a user
	Up     int    `json:"up,omitempty"`     // kbit/s
	Down   int    `json:"down,omitempty"`
}

// checkBandwidth validates a limit before it is saved.
func (s *Settings) checkBandwidth(v *ValidationError, b store.Bandwidth) {
	switch {
	case !b.Valid():
		v.add("bandwidth.err_invalid")
	case b.Bytes > 0 && s.HistoryDays == 0:
		v.add("bandwidth.err_history") // nobody counts
	}
}

func (svc *Service) checkBandwidth(ctx context.Context, limits ...store.Bandwidth) error {
	s, err := svc.Settings(ctx)
	if err != nil {
		return err
	}
	v := &ValidationError{}
	for _, b := range limits {
		s.checkBandwidth(v, b)
	}
	return v.err()
}

// CheckUserBandwidth validates the limits of the user form.
func (svc *Service) CheckUserBandwidth(ctx context.Context, b store.OwnBandwidth) error {
	return svc.checkBandwidth(ctx, b.Bandwidth)
}

// bandwidthOver returns the subjects whose data is used up, with what
// follows from it, and when the first of their periods ends; 0: none does.
func bandwidthOver(clients []*store.Client, a *store.Access) (over map[string]string, next int64) {
	over = map[string]string{}
	if !a.Bandwidth.Data {
		return over, 0
	}
	add := func(u store.BandwidthUse) {
		if u.Over() && u.Action != store.ActionWarn {
			over[u.Subject] = u.Action
			if next == 0 || u.Ends < next {
				next = u.Ends
			}
		}
	}
	owners := map[string]bool{}
	for _, c := range clients {
		if !c.Enabled {
			continue
		}
		add(a.ClientBandwidth(c))
		if c.OwnerID != "" && !owners[c.OwnerID] {
			owners[c.OwnerID] = true
			add(a.UserBandwidth(c.OwnerID))
		}
	}
	return over, next
}

// addLimits adds the speeds of the client c to its peer p.
func (s *Snapshot) addLimits(p *SnapshotPeer, a *store.Access, c *store.Client) {
	add := func(l SnapshotLimit) {
		if l.Up == 0 && l.Down == 0 {
			return
		}
		key := fmt.Sprint(l.Shared, l.ID)
		i, ok := s.limits[key]
		if !ok {
			i = len(s.Limits)
			s.Limits = append(s.Limits, l)
			if s.limits == nil {
				s.limits = map[string]int{}
			}
			s.limits[key] = i
		}
		p.Limits = append(p.Limits, i)
	}
	up, down := a.ClientBandwidth(c).Speeds()
	add(SnapshotLimit{ID: c.ID, Up: up, Down: down})
	up, down = a.UserBandwidth(c.OwnerID).Speeds()
	add(SnapshotLimit{ID: c.OwnerID, Shared: true, Up: up, Down: down})
}

// WithoutLimits returns the snapshot for a worker that knows no speed
// limits: an earlier version, which would not say that it has the snapshot.
func (s *Snapshot) WithoutLimits() *Snapshot {
	if len(s.Limits) == 0 {
		return s
	}
	out := *s
	out.Limits = nil
	out.Peers = make([]SnapshotPeer, len(s.Peers))
	for i, p := range s.Peers {
		p.Limits = nil
		out.Peers[i] = p
	}
	return &out
}

// ResetBandwidth lets the count of what a client or a user moved in the
// present periods begin anew, and connects who was cut off because of it.
func (svc *Service) ResetBandwidth(ctx context.Context, subject string) (store.Moved, error) {
	was, err := svc.Store.ResetBandwidth(ctx, subject)
	if err == nil {
		_ = svc.Sync(ctx) // reported by the status
	}
	return was, err
}

// sameBandwidth reports whether the same limits hold as in st. What was
// moved is looked at by watchBandwidth.
func (svc *Service) sameBandwidth(ctx context.Context, st unlockState) (bool, error) {
	p, err := svc.Store.BandwidthRules(ctx)
	return err == nil && p.SameRules(st.bandwidth), err
}

// watchBandwidth looks whose data is used up since the last snapshot, which
// is then made anew, and tells them.
func (svc *Service) watchBandwidth(ctx context.Context) error {
	rctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	clients, as, err := svc.clientAssignments(rctx, true)
	if err != nil || !as.access.Bandwidth.Data {
		return err
	}
	svc.statusMu.RLock()
	snap := svc.applied
	svc.statusMu.RUnlock()
	if over, _ := bandwidthOver(clients, as.access); snap != nil && !maps.Equal(over, snap.unlocked.over) {
		_ = svc.Sync(ctx)
	}
	return svc.noteBandwidth(ctx, clients, as.access)
}

// noteBandwidth tells whose data is used up, or will be soon, once in each
// period.
func (svc *Service) noteBandwidth(ctx context.Context, clients []*store.Client, a *store.Access) error {
	s, err := svc.Settings(ctx)
	if err != nil {
		return err
	}
	// level returns what is new: that the data is used up (100), or that
	// much of it is; 0: nothing.
	level := func(u store.BandwidthUse) (int64, error) {
		if u.Bytes == 0 {
			return 0, nil
		}
		is, warn := int64(0), int64(s.BandwidthWarnPercent)
		if u.Over() {
			is = 100
		} else if warn > 0 && u.Percent() >= warn {
			is = warn
		}
		was := u.Noted()
		if is == was {
			return 0, nil
		}
		first, err := svc.Store.NoteBandwidth(ctx, u, is)
		if err != nil || !first || is < was || was > 0 && !u.Over() {
			return 0, err // also when it is told later now, and was already
		}
		return is, nil
	}
	users := map[string]bool{}
	for _, c := range clients {
		if c.Enabled && !c.Expired(time.Now()) {
			u := a.ClientBandwidth(c)
			is, err := level(u)
			if err != nil {
				return err
			}
			if is == 100 {
				svc.Audit(ctx, nil, "", "client.data_used", c.Name, usedUp(u))
			}
			if is > 0 {
				to, name, lang := svc.clientRecipient(ctx, c)
				svc.mailBandwidth(ctx, to, name, lang, "client", c.Name, is, u)
			}
		}
		if c.OwnerID == "" || users[c.OwnerID] {
			continue
		}
		users[c.OwnerID] = true
		u := a.UserBandwidth(c.OwnerID)
		is, err := level(u)
		if err != nil {
			return err
		}
		if is == 0 {
			continue
		}
		owner, err := svc.Store.GetUser(ctx, c.OwnerID)
		if err != nil {
			continue // deleted meanwhile
		}
		if is == 100 {
			svc.Audit(ctx, nil, "", "user.data_used", owner.Username, usedUp(u))
		}
		if !owner.Disabled {
			svc.mailBandwidth(ctx, owner.Email, greetingName(owner), svc.LangFor(owner, ""), "user", owner.Username, is, u)
		}
	}
	return nil
}

// usedUp describes for the audit log that the data of u is used up.
func usedUp(u store.BandwidthUse) string {
	then := map[string]string{store.ActionCut: "disconnected", store.ActionSlow: fmt.Sprintf("slowed down to %d kbit/s", u.Slow), store.ActionWarn: "not limited"}[u.Action]
	return fmt.Sprintf("the data for this %s is used up (%d bytes): %s until %s", u.Period, u.Bytes, then, time.Unix(u.Ends, 0).UTC().Format(time.RFC3339))
}

// mailBandwidth tells the recipient how much of the data of a client or a
// user (kind) is used: level is 100 when all of it is.
func (svc *Service) mailBandwidth(ctx context.Context, to, name, lang, kind, subject string, level int64, u store.BandwidthUse) {
	if to == "" || !svc.MailConfigured(ctx) {
		return
	}
	what := "soon"
	then := "mail.bandwidth.soon_" + u.Action
	if level == 100 {
		what, then = "over", "mail.bandwidth.over_"+u.Action
	}
	var args []any
	if u.Action == store.ActionSlow {
		args = []any{FormatSpeed(u.Slow)}
	}
	m := svc.compose(lang, to, name, svc.tr(lang, "mail.bandwidth."+kind+"_"+what, subject),
		svc.tr(lang, "mail.bandwidth.used", FormatBytes(u.Moved), FormatBytes(u.Bytes), mailTime(time.Unix(u.Ends, 0))), svc.tr(lang, then, args...))
	if err := svc.enqueue(ctx, m); err != nil {
		svc.Log.Warn("telling about a limit of data failed", "subject", u.Subject, "err", err)
	}
}

// FormatSpeed writes kbit/s as people read it.
func FormatSpeed(kbit int) string {
	switch {
	case kbit >= 1_000_000:
		return fmt.Sprintf("%g Gbit/s", float64(kbit)/1e6)
	case kbit >= 1000:
		return fmt.Sprintf("%g Mbit/s", float64(kbit)/1e3)
	default:
		return fmt.Sprintf("%d kbit/s", kbit)
	}
}

func FormatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

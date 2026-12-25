package core

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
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
		_ = svc.resync(ctx)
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
	// level returns what to tell: that the data is used up (100), or that
	// much of it is; 0: nothing. It is not new when only the email about it
	// could not be sent before. who reads whom to tell: before it is noted, as
	// it then counts as told.
	level := func(u store.BandwidthUse, who func() error) (_ int64, news bool, _ error) {
		if u.Bytes == 0 {
			return 0, false, nil
		}
		is, warn := int64(0), int64(s.BandwidthWarnPercent)
		if u.Over() {
			is = 100
		} else if warn > 0 && u.Percent() >= warn {
			is = warn
		}
		was := u.Noted()
		if svc.untold[u.Subject] != is {
			delete(svc.untold, u.Subject)
		}
		if is == was {
			return svc.untold[u.Subject], false, nil
		}
		if err := who(); errors.Is(err, store.ErrNotFound) {
			return 0, false, nil // deleted meanwhile
		} else if err != nil {
			return 0, false, err
		}
		first, err := svc.Store.NoteBandwidth(ctx, u, is)
		if err != nil || !first || is < was || was > 0 && !u.Over() {
			return 0, false, err // also when it is told later now, and was already
		}
		return is, true, nil
	}
	tell := func(r recipient, kind string, is int64, news bool, u store.BandwidthUse, before bool) {
		err := svc.mailBandwidth(ctx, r, kind, is, u, before)
		if err == nil {
			delete(svc.untold, u.Subject)
			return
		}
		if news {
			svc.Log.Warn("telling about a limit of data failed; trying again", "subject", u.Subject, "err", err)
		}
		if svc.untold == nil {
			svc.untold = map[string]int64{}
		}
		svc.untold[u.Subject] = is
	}
	users := map[string]bool{}
	for _, c := range clients {
		if c.Enabled && !c.Expired(time.Now()) {
			u := a.ClientBandwidth(c)
			var r *recipient
			who := func() error {
				if r != nil {
					return nil
				}
				to, err := svc.clientRecipient(ctx, c)
				if err == nil {
					r = &to
				}
				return err
			}
			is, news, err := level(u, who)
			if err != nil {
				return err
			}
			if is == 100 && news {
				svc.Audit(ctx, nil, "", "client.data_used", c.Name, usedUp(u))
			}
			if is > 0 && who() == nil {
				tell(*r, "client", is, news, u, u.Before(c))
			}
		}
		if c.OwnerID == "" || users[c.OwnerID] {
			continue
		}
		users[c.OwnerID] = true
		u := a.UserBandwidth(c.OwnerID)
		var owner *store.User
		who := func() (err error) {
			if owner == nil {
				owner, err = svc.Store.GetUser(ctx, c.OwnerID)
			}
			return err
		}
		is, news, err := level(u, who)
		if err != nil {
			return err
		}
		if is == 0 || who() != nil {
			continue
		}
		if is == 100 && news {
			svc.Audit(ctx, nil, "", "user.data_used", owner.Username, usedUp(u)+svc.usedBy(ctx, owner.ID, u))
		}
		if !owner.Disabled {
			tell(svc.ownerRecipient(owner, owner.Username), "user", is, news, u, false)
		}
	}
	return nil
}

// usedUp describes for the audit log that the data of u is used up.
func usedUp(u store.BandwidthUse) string {
	then := map[string]string{store.ActionCut: "disconnected", store.ActionSlow: fmt.Sprintf("slowed down to %d kbit/s", u.Slow), store.ActionWarn: "not limited"}[u.Action]
	return fmt.Sprintf("the data for this %s is used up (%d bytes): %s until %s", u.Period, u.Bytes, then, time.Unix(u.Ends, 0).UTC().Format(time.RFC3339))
}

// usedBy names the clients that moved the most of u, the data of the user id,
// for the audit log: those who make clients for others can use it up too.
func (svc *Service) usedBy(ctx context.Context, id string, u store.BandwidthUse) string {
	by, err := svc.Store.UsedBy(ctx, id, u, false, 5)
	if err != nil || len(by) == 0 {
		return ""
	}
	list := make([]string, len(by))
	for i, c := range by {
		list[i] = fmt.Sprintf("%q %d", c.Name, c.Bytes)
	}
	return "; bytes by client: " + strings.Join(list, ", ")
}

// mailBandwidth tells r how much of the data of a client or a user (kind) is
// used: level is 100 when all of it is. With before it does not say how much:
// see store.BandwidthUse.Before.
func (svc *Service) mailBandwidth(ctx context.Context, r recipient, kind string, level int64, u store.BandwidthUse, before bool) error {
	if r.to == "" || svc.Mailer == nil {
		return nil
	}
	if cfg, err := svc.MailConfig(ctx); err != nil || !cfg.Enabled() {
		return err // when it cannot be read, it is told later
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
	limit, ends := FormatBytes(u.Bytes), mailTime(time.Unix(u.Ends, 0))
	used := svc.tr(r.lang, "mail.bandwidth.used", FormatBytes(u.Moved), limit, ends)
	if before {
		used = svc.tr(r.lang, "mail.bandwidth.before", limit, ends)
	}
	m := svc.compose(r.lang, r.to, r.name, svc.tr(r.lang, "mail.bandwidth."+kind+"_"+what, r.about), used, svc.tr(r.lang, then, args...))
	return svc.enqueueAbout(ctx, r, m)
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

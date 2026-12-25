package core

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// Clients of a group with sign-in hours are served only while they are
// unlocked (see store.UnlockClient). A locked client is left out of every
// snapshot, like a disabled one. One that is unlocked is in it with the end
// of its unlock as its expiry, so that a worker drops it in time without
// reaching the main server.
//
// The clients of a disabled account are left out too (see
// store.Access.OwnerOff), and watched for in the same way, as
// are the clients that were disabled when an account was deleted.

const (
	// unlockTick is how often the ends of unlocks are checked: a client
	// stays connected at most this much longer.
	unlockTick = 10 * time.Second
	// unlockRetry is the wait after an attempt that failed.
	unlockRetry = 30 * time.Second
)

// unlockState is what a snapshot was made from.
type unlockState struct {
	used    bool // there are clients that need a sign-in, or may be
	unlocks map[string]store.Unlock
	next    int64 // when the first of them, or of the data limits in over, ends; 0: none does
	// disabled are the accounts that were disabled, and off tells of the
	// clients that were: deleting an account disables its clients.
	disabled map[string]bool
	off      store.ClientsOff
	// bandwidth is what limits whom, and over whose data was used up.
	bandwidth store.BandwidthPolicy
	over      map[string]string
	change    string // see store.LastChange
}

func newUnlockState(clients []*store.Client, a *store.Access, now time.Time) unlockState {
	st := unlockState{used: len(a.SignIn) > 0, unlocks: a.Unlocks, disabled: a.Disabled, bandwidth: a.Bandwidth}
	st.over, st.next = bandwidthOver(clients, a)
	for _, c := range clients {
		st.off.Add(c)
		if a.SignInHours(c) == 0 || a.OwnerOff(c) {
			continue
		}
		if until := a.UnlockedUntil(c, now); until > 0 && (st.next == 0 || until < st.next) {
			st.next = until
		}
	}
	return st
}

// servedUntil returns when a client that is served at time now stops being
// served, at its expiry or at the end of its unlock; 0: never.
func servedUntil(a *store.Access, c *store.Client, now time.Time) int64 {
	if a.SignInHours(c) == 0 {
		return c.ExpiresAt
	}
	until := a.UnlockedUntil(c, now)
	if until == 0 {
		return now.Unix() // locked: not served
	}
	if c.ExpiresAt > 0 {
		return min(until, c.ExpiresAt)
	}
	return until
}

// CheckUnlocks makes the running service look for clients that were locked,
// or whose owner's account was disabled, soon and without waiting for it.
// Everything that ends a user's sessions locks their clients.
func (svc *Service) CheckUnlocks() {
	select {
	case svc.unlockSignal() <- struct{}{}:
	default: // one is waiting already
	}
}

func (svc *Service) unlockSignal() chan struct{} {
	svc.unlockOnce.Do(func() { svc.unlockCheck = make(chan struct{}, 1) })
	return svc.unlockCheck
}

// watchUnlocks locks clients when their unlock ends or was removed, and cuts
// off those of a disabled account, also when another server or a command
// that runs beside this one did it.
func (svc *Service) watchUnlocks(ctx context.Context) {
	t := time.NewTicker(unlockTick)
	defer t.Stop()
	var retry time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-svc.unlockSignal():
		}
		if time.Now().Before(retry) {
			continue
		}
		if err := svc.applyLocks(ctx, time.Now()); err != nil {
			retry = time.Now().Add(unlockRetry)
		}
	}
}

// applyLocks synchronises when an unlock that the applied configuration
// was made from has ended or changed, other accounts are disabled, clients
// were disabled, such as those of an account that was deleted, other limits
// of data and speed hold, or another server applied a change.
func (svc *Service) applyLocks(ctx context.Context, now time.Time) error {
	svc.statusMu.RLock()
	snap := svc.applied
	svc.statusMu.RUnlock()
	if snap == nil {
		return nil
	}
	if st := snap.unlocked; st.next == 0 || now.Unix() < st.next {
		same, err := svc.sameLocks(ctx, st)
		if err != nil {
			svc.Log.Error("checking for locked clients failed", "err", err)
			return err
		}
		if same {
			return nil
		}
	}
	return svc.resync(ctx)
}

// sameLocks reports whether the unlocks, the disabled accounts and clients
// and the limits are still those of st.
func (svc *Service) sameLocks(ctx context.Context, st unlockState) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	change, err := svc.Store.LastChange(ctx)
	if err != nil || change != st.change {
		return false, err
	}
	disabled, err := svc.Store.DisabledUsers(ctx)
	if err != nil || !maps.Equal(disabled, st.disabled) {
		return false, err
	}
	off, err := svc.Store.ClientsOff(ctx)
	if err != nil || off != st.off {
		return false, err
	}
	if same, err := svc.sameBandwidth(ctx, st); err != nil || !same {
		return false, err
	}
	if !st.used {
		return true, nil
	}
	unlocks, err := svc.Store.Unlocks(ctx)
	return err == nil && maps.Equal(unlocks, st.unlocks), err
}

// watchApplied disconnects the clients whose time is up and restores the
// firewall rules when they are gone, whether or not the database answers:
// it needs only what was applied last.
func (svc *Service) watchApplied(ctx context.Context) {
	t := time.NewTicker(unlockTick)
	defer t.Stop()
	rules := time.NewTicker(RulesInterval)
	defer rules.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-rules.C:
			svc.restoreRules(ctx)
		case <-t.C:
			if err := svc.dropEnded(ctx, time.Now()); err != nil {
				svc.Log.Error("disconnecting the clients whose time is up failed", "err", err)
			}
		}
	}
}

// dropEnded removes the clients of the applied snapshot that are no longer
// served at time now from the interface, and changes nothing else.
func (svc *Service) dropEnded(ctx context.Context, now time.Time) error {
	svc.applyMu.Lock()
	defer svc.applyMu.Unlock()
	svc.statusMu.RLock()
	snap := svc.applied
	svc.statusMu.RUnlock()
	if snap == nil || !slices.ContainsFunc(snap.Peers, func(p SnapshotPeer) bool { return p.ExpiresAt > 0 && p.ExpiresAt <= now.Unix() }) {
		return nil
	}
	plan, err := PlanFromSnapshot(snap, svc.Cfg.WireGuard.Implementation, now, svc.Log)
	if err != nil {
		return err
	}
	return svc.applier.KeepPeers(ctx, plan.Device.Peers)
}

// UnlockClient unlocks the client c for its owner, who just proved their
// identity in session, and applies it (see store.UnlockClient).
func (svc *Service) UnlockClient(ctx context.Context, c *store.Client, userID, session string) (until int64, err error) {
	if until, err = svc.Store.UnlockClient(ctx, c, userID, session, time.Now()); err != nil {
		return 0, err
	}
	_ = svc.Sync(ctx)
	return until, nil
}

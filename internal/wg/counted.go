package wg

import (
	"context"
	"errors"
	"maps"
	"sync"
	"time"
)

// maxRemoved bounds how many removed peers are kept until their statistics
// are read. Beyond it the oldest go.
const maxRemoved = 1 << 12

// countedDevice is a Device that keeps the last statistics of the peers it
// removes: with a peer its counters go, and so would what it moved since they
// were read before.
type countedDevice struct {
	Device

	mu      sync.Mutex
	changes uint64 // begun and ended
	busy    int    // changes going on
	added   map[string]time.Time
	removed []PeerStat
}

// Counted returns dev as a device that Stats knows the removed peers of.
func Counted(dev Device) Device { return &countedDevice{Device: dev, added: map[string]time.Time{}} }

// change does do, which leaves only the peers of keep on the interface.
func (d *countedDevice) change(ctx context.Context, keep func(public string) bool, adds []ServerPeer, do func() error) error {
	d.mu.Lock()
	d.changes++
	d.busy++
	d.mu.Unlock()
	before, unread := d.Device.Peers(ctx)
	err := do()
	if err != nil && unread == nil {
		// Some may be gone all the same.
		var after []PeerStat
		if after, unread = d.Device.Peers(ctx); unread == nil {
			left := make(map[string]bool, len(after))
			for _, p := range after {
				left[p.PublicKey] = true
			}
			keep, adds = func(k string) bool { return left[k] }, nil
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.changes++
	d.busy--
	if unread != nil {
		return err
	}
	had := make(map[string]bool, len(before))
	for _, p := range before {
		if had[p.PublicKey] = true; !keep(p.PublicKey) {
			p.Added = d.added[p.PublicKey]
			d.removed = append(d.removed, p)
			delete(d.added, p.PublicKey)
		}
	}
	d.removed = lastOf(d.removed, maxRemoved)
	for _, p := range adds {
		if !had[p.PublicKey] {
			d.added[p.PublicKey] = time.Now()
		}
	}
	maps.DeleteFunc(d.added, func(k string, _ time.Time) bool { return !keep(k) })
	return err
}

// lastOf returns the last n of list, or all of it.
func lastOf(list []PeerStat, n int) []PeerStat { return list[max(len(list)-n, 0):] }

func (d *countedDevice) Sync(ctx context.Context, cfg DeviceConfig) error {
	keep := make(map[string]bool, len(cfg.Peers))
	for _, p := range cfg.Peers {
		keep[p.PublicKey] = true
	}
	return d.change(ctx, func(k string) bool { return keep[k] }, cfg.Peers, func() error { return d.Device.Sync(ctx, cfg) })
}

func (d *countedDevice) RemovePeers(ctx context.Context, keys []string) error {
	drop := make(map[string]bool, len(keys))
	for _, k := range keys {
		drop[k] = true
	}
	return d.change(ctx, func(k string) bool { return !drop[k] }, nil, func() error { return d.Device.RemovePeers(ctx, keys) })
}

func (d *countedDevice) ClearPeers(ctx context.Context) error {
	return d.change(ctx, func(string) bool { return false }, nil, func() error { return d.Device.ClearPeers(ctx) })
}

func (d *countedDevice) Down(ctx context.Context) error {
	return d.change(ctx, func(string) bool { return false }, nil, func() error { return d.Device.Down(ctx) })
}

// statsWait is how long Stats waits for changes of the peers to end.
const statsWait = 30 * time.Second

// errChanging is returned when they do not.
var errChanging = errors.New("wg: the peers were changed while their statistics were read")

// Stats returns the statistics of dev's peers and, if it is Counted, the last
// ones of the peers that were removed since the call before, in that order.
// What a peer moved is in one of them only.
func Stats(ctx context.Context, dev Device) (peers, removed []PeerStat, err error) {
	d, ok := dev.(*countedDevice)
	if !ok {
		peers, err = dev.Peers(ctx)
		return peers, nil, err
	}
	for end := time.Now().Add(statsWait); time.Now().Before(end); {
		d.mu.Lock()
		at, busy := d.changes, d.busy > 0
		d.mu.Unlock()
		if !busy {
			if peers, err = d.Device.Peers(ctx); err != nil {
				return nil, nil, err
			}
			d.mu.Lock()
			if d.changes == at {
				defer d.mu.Unlock()
				for i := range peers {
					peers[i].Added = d.added[peers[i].PublicKey]
				}
				removed, d.removed = d.removed, nil
				return peers, removed, nil
			}
			d.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	return nil, nil, errChanging
}

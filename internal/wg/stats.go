package wg

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// ConnectedWindow is how recent a handshake must be for a peer to count as
// connected. WireGuard re-handshakes every two minutes while traffic flows.
const ConnectedWindow = 3 * time.Minute

// Sample is a point on a peer's throughput chart.
type Sample struct {
	T      int64   `json:"t"`  // unix milliseconds
	RxRate float64 `json:"rx"` // bytes/second received from the peer
	TxRate float64 `json:"tx"` // bytes/second sent to the peer
}

type peerHistory struct {
	last    PeerStat
	lastAt  time.Time
	samples []Sample
}

// Collector polls a Device and keeps current statistics plus a bounded
// in-memory throughput history per peer.
type Collector struct {
	dev      Device
	interval time.Duration
	maxPts   int
	log      *slog.Logger

	mu      sync.RWMutex
	peers   map[string]*peerHistory
	removed []PeerStat // since Take
	updated time.Time
	lastErr error
}

// NewCollector creates a collector keeping `history` of samples.
func NewCollector(dev Device, interval, history time.Duration, log *slog.Logger) *Collector {
	n := int(history / interval)
	if n < 10 {
		n = 10
	}
	return &Collector{dev: dev, interval: interval, maxPts: n, log: log, peers: map[string]*peerHistory{}}
}

// Run polls until ctx is cancelled.
func (c *Collector) Run(ctx context.Context) {
	t := time.NewTicker(c.interval)
	defer t.Stop()
	c.Poll(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.Poll(ctx)
		}
	}
}

// Poll fetches statistics once.
func (c *Collector) Poll(ctx context.Context) {
	stats, removed, err := Stats(ctx, c.dev)
	if err != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.lastErr == nil || c.lastErr.Error() != err.Error() {
			c.log.Warn("reading WireGuard statistics failed", "err", err)
		}
		c.lastErr = err
		return
	}
	c.IngestAll(stats, removed, time.Now())
}

// Ingest records statistics read at time now: from the device, or as a
// worker reported them (a collector made with a nil device).
func (c *Collector) Ingest(stats []PeerStat, now time.Time) { c.IngestAll(stats, nil, now) }

// IngestAll is Ingest that also takes the last statistics of the peers removed
// since the time before.
func (c *Collector) IngestAll(stats, removed []PeerStat, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.removed = lastOf(append(c.removed, removed...), maxRemoved)
	c.lastErr = nil
	seen := make(map[string]bool, len(stats))
	for _, s := range stats {
		seen[s.PublicKey] = true
		h, ok := c.peers[s.PublicKey]
		if !ok {
			c.peers[s.PublicKey] = &peerHistory{last: s, lastAt: now}
			continue
		}
		dt := now.Sub(h.lastAt).Seconds()
		if dt > 0 {
			rx := float64(s.RxBytes-h.last.RxBytes) / dt
			tx := float64(s.TxBytes-h.last.TxBytes) / dt
			if rx < 0 || tx < 0 { // counters reset (peer re-added)
				rx, tx = 0, 0
			}
			h.samples = append(h.samples, Sample{T: now.UnixMilli(), RxRate: rx, TxRate: tx})
			if len(h.samples) > c.maxPts {
				h.samples = h.samples[len(h.samples)-c.maxPts:]
			}
		}
		h.last, h.lastAt = s, now
	}
	for k := range c.peers {
		if !seen[k] {
			delete(c.peers, k)
		}
	}
	c.updated = now
}

// Stat returns the latest statistics for a peer.
func (c *Collector) Stat(pub string) (PeerStat, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	h, ok := c.peers[pub]
	if !ok {
		return PeerStat{}, false
	}
	return h.last, true
}

// Take returns the latest statistics of all peers, and the last ones of those
// removed since it was called before.
func (c *Collector) Take() (peers map[string]PeerStat, removed []PeerStat) {
	c.mu.Lock()
	defer c.mu.Unlock()
	peers = make(map[string]PeerStat, len(c.peers))
	for k, h := range c.peers {
		peers[k] = h.last
	}
	removed, c.removed = c.removed, nil
	return peers, removed
}

// Connected reports whether a peer completed a handshake recently.
func (c *Collector) Connected(pub string) bool {
	s, ok := c.Stat(pub)
	return ok && IsConnected(s, time.Now())
}

// IsConnected reports whether the stat indicates a live peer.
func IsConnected(s PeerStat, now time.Time) bool {
	return !s.LatestHandshake.IsZero() && now.Sub(s.LatestHandshake) < ConnectedWindow
}

// History returns a copy of a peer's throughput samples.
func (c *Collector) History(pub string) []Sample {
	c.mu.RLock()
	defer c.mu.RUnlock()
	h, ok := c.peers[pub]
	if !ok {
		return nil
	}
	return append([]Sample(nil), h.samples...)
}

// All returns the latest statistics of every peer keyed by public key.
func (c *Collector) All() map[string]PeerStat {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make(map[string]PeerStat, len(c.peers))
	for k, h := range c.peers {
		out[k] = h.last
	}
	return out
}

// Healthy reports whether the last poll succeeded.
func (c *Collector) Healthy() (time.Time, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.updated, c.lastErr
}

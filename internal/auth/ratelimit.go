package auth

import (
	"sync"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// RateLimiter is a simple in-memory token bucket keyed by string (for
// example client IP). It is safe for concurrent use.
type RateLimiter struct {
	mu      sync.Mutex
	rate    float64 // tokens per second
	burst   float64
	buckets map[string]*bucket
	lastGC  time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// NewRateLimiter allows `perMinute` events per minute with an equal burst.
func NewRateLimiter(perMinute int) *RateLimiter {
	return NewRateLimiterPer(perMinute, time.Minute)
}

// NewRateLimiterPer allows n events per period with an equal burst.
func NewRateLimiterPer(n int, period time.Duration) *RateLimiter {
	return &RateLimiter{
		rate:    float64(n) / period.Seconds(),
		burst:   float64(n),
		buckets: map[string]*bucket{},
		lastGC:  time.Now(),
	}
}

// Allow consumes a token for key and reports whether the event is allowed.
func (r *RateLimiter) Allow(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	t := time.Now()
	if t.Sub(r.lastGC) > 5*time.Minute {
		// A bucket may only be forgotten once it would have refilled
		// completely; otherwise forgetting it would reset the limit.
		full := time.Duration(r.burst / r.rate * float64(time.Second))
		for k, b := range r.buckets {
			if idle := t.Sub(b.last); idle > 10*time.Minute && idle > full {
				delete(r.buckets, k)
			}
		}
		r.lastGC = t
	}
	b, ok := r.buckets[key]
	if !ok {
		b = &bucket{tokens: r.burst, last: t}
		r.buckets[key] = b
	}
	b.tokens += t.Sub(b.last).Seconds() * r.rate
	if b.tokens > r.burst {
		b.tokens = r.burst
	}
	b.last = t
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// GiveBack undoes an Allow of key whose event did not happen.
func (r *RateLimiter) GiveBack(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if b := r.buckets[key]; b != nil {
		b.tokens = min(b.tokens+1, r.burst)
	}
}

// LockoutDuration returns how long an account is locked after the given
// number of consecutive failures (exponential backoff, at most store.MaxLockout).
func LockoutDuration(failures, threshold int64) time.Duration {
	if failures < threshold {
		return 0
	}
	d := time.Minute << min(failures-threshold, 6)
	return min(d, store.MaxLockout)
}

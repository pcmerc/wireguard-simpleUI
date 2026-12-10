package auth

import (
	"sync"
	"time"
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
	return &RateLimiter{
		rate:    float64(perMinute) / 60,
		burst:   float64(perMinute),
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
		for k, b := range r.buckets {
			if t.Sub(b.last) > 10*time.Minute {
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

// LockoutDuration returns how long an account is locked after the given
// number of consecutive failures (exponential backoff, capped at 1 hour).
func LockoutDuration(failures, threshold int64) time.Duration {
	if failures < threshold {
		return 0
	}
	d := time.Minute << min(failures-threshold, 6)
	return min(d, time.Hour)
}

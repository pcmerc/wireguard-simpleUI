package web

import (
	"fmt"
	"net/http"
	"sync"
	"time"
)

// Anyone can make the server record a failed sign-in, so those records are
// limited: per address and action, and in all. Events over the limits are
// logged but not written to the audit log; one entry says how many were
// left out.
const (
	failureWindow     = time.Minute
	failuresPerSource = 3
	failuresPerWindow = 30
)

type failureLimit struct {
	mu      sync.Mutex
	start   time.Time
	sources map[string]int
	total   int
	dropped int
}

// allow reports whether an event of action from the address key may be
// written. When a new window starts, it also returns how many events the
// last window left out and when that window started.
func (f *failureLimit) allow(now time.Time, action, key string) (ok bool, dropped int, since time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sources == nil || now.Sub(f.start) >= failureWindow || now.Before(f.start) {
		dropped, since = f.dropped, f.start
		f.start, f.sources, f.total, f.dropped = now, map[string]int{}, 0, 0
	}
	k := action + "\x00" + key
	if f.total >= failuresPerWindow || f.sources[k] >= failuresPerSource {
		f.dropped++
		return false, dropped, since
	}
	f.sources[k]++
	f.total++
	return true, dropped, since
}

// auditFailure records a failed or refused sign-in that needs no account:
// like audit, within the limits above.
func (s *Server) auditFailure(r *http.Request, action, target, details string) {
	rc := getRC(r)
	ok, dropped, since := s.failures.allow(time.Now(), action, ipKey(rc.ip))
	if dropped > 0 {
		s.svc.Audit(r.Context(), nil, "", "audit.failures_dropped", "",
			fmt.Sprintf("%d failed sign-ins over the limits were not recorded since %s", dropped, since.UTC().Format(time.RFC3339)))
	}
	if !ok {
		s.log.Info("audit (not recorded: over the limits)", "action", action, "target", target, "ip", rc.ip)
		return
	}
	s.audit(r, action, target, details)
}

package web

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// Anyone can make the server record a failed sign-in, so those records are
// limited. Events that name no account (an unknown user, a refused request,
// a failed SSO sign-in, a reset request for no account) are limited per
// address and action, and in all. Events against an existing account have
// their own allowance, per account and in all, so that the others cannot
// use it up. Events over the limits are logged but not written to the
// audit log; when the window ends, one entry says how many were left out,
// and for which accounts.
const (
	failureWindow            = time.Minute
	failuresPerSource        = 3
	failuresPerWindow        = 30
	failuresPerAccount       = 10
	accountFailuresPerWindow = 60
	summaryAccounts          = 10 // accounts named in a summary
)

// failureSummary is what a window left out.
type failureSummary struct {
	dropped  int
	accounts map[string]int // account -> events left out
	since    time.Time
}

func (s *failureSummary) String() string {
	msg := fmt.Sprintf("%d failed sign-ins over the limits were not recorded since %s", s.dropped, s.since.UTC().Format(time.RFC3339))
	if len(s.accounts) == 0 {
		return msg
	}
	names := make([]string, 0, len(s.accounts))
	for a := range s.accounts {
		names = append(names, a)
	}
	slices.SortFunc(names, func(a, b string) int {
		return cmp.Or(cmp.Compare(s.accounts[b], s.accounts[a]), cmp.Compare(a, b))
	})
	var parts []string
	for _, a := range names[:min(len(names), summaryAccounts)] {
		parts = append(parts, fmt.Sprintf("%s %d", a, s.accounts[a]))
	}
	msg += "; of them against accounts: " + strings.Join(parts, ", ")
	if n := len(names) - summaryAccounts; n > 0 {
		msg += fmt.Sprintf(" and %d more", n)
	}
	return msg
}

type failureLimit struct {
	mu           sync.Mutex
	start        time.Time
	sources      map[string]int
	total        int
	accounts     map[string]int
	accountTotal int
	sum          *failureSummary // what this window left out, if anything
	timer        *time.Timer
	// report, when set, writes the summary of a window when it ends, so it
	// does not wait for the next event.
	report func(*failureSummary)
}

// allow reports whether an event of action from the address key, against
// account ("" for none), may be written. When a new window starts, it also
// returns the summary of the last one, unless report wrote it already.
func (f *failureLimit) allow(now time.Time, action, key, account string) (bool, *failureSummary) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var last *failureSummary
	if f.sources == nil || now.Sub(f.start) >= failureWindow || now.Before(f.start) {
		last = f.take()
		f.start, f.sources, f.total, f.accounts, f.accountTotal = now, map[string]int{}, 0, map[string]int{}, 0
	}
	if account != "" {
		if f.accountTotal < accountFailuresPerWindow && f.accounts[account] < failuresPerAccount {
			f.accounts[account]++
			f.accountTotal++
			return true, last
		}
	} else if k := action + "\x00" + key; f.total < failuresPerWindow && f.sources[k] < failuresPerSource {
		f.sources[k]++
		f.total++
		return true, last
	}
	f.drop(account)
	return false, last
}

// drop counts an event left out, and has report write the summary when the
// window ends.
func (f *failureLimit) drop(account string) {
	if f.sum == nil {
		f.sum = &failureSummary{accounts: map[string]int{}, since: f.start}
		if f.report != nil {
			start := f.start
			f.timer = time.AfterFunc(max(time.Until(start.Add(failureWindow)), 0), func() { f.expire(start) })
		}
	}
	f.sum.dropped++
	if account != "" {
		f.sum.accounts[account]++
	}
}

// expire ends the window that began at start, if it is still the current
// one, and reports what it left out.
func (f *failureLimit) expire(start time.Time) {
	f.mu.Lock()
	if f.sources == nil || !f.start.Equal(start) {
		f.mu.Unlock()
		return
	}
	sum := f.take()
	f.sources = nil // the next event starts a new window
	f.mu.Unlock()
	if sum != nil {
		f.report(sum)
	}
}

// take returns and clears the summary of the current window.
func (f *failureLimit) take() *failureSummary {
	if f.timer != nil {
		f.timer.Stop()
		f.timer = nil
	}
	sum := f.sum
	f.sum = nil
	return sum
}

// auditFailure records a failed or refused sign-in that names no existing
// account: like audit, within the limits above.
func (s *Server) auditFailure(r *http.Request, action, target, details string) {
	rc := getRC(r)
	s.auditLimited(r.Context(), rc.user, rc.ip, action, target, details, "")
}

// auditAccountFailure records a failed sign-in against the existing account
// u, within the allowance of accounts.
func (s *Server) auditAccountFailure(r *http.Request, u *store.User, action, details string) {
	rc := getRC(r)
	s.auditLimited(r.Context(), rc.user, rc.ip, action, u.Username, details, u.Username)
}

func (s *Server) auditLimited(ctx context.Context, actor *store.User, ip, action, target, details, account string) {
	ok, last := s.failures.allow(time.Now(), action, ipKey(ip), account)
	if last != nil {
		s.auditSummary(ctx, last)
	}
	if !ok {
		s.log.Info("audit (not recorded: over the limits)", "action", action, "target", target, "ip", ip)
		return
	}
	s.svc.Audit(ctx, actor, ip, action, target, details)
}

func (s *Server) auditSummary(ctx context.Context, sum *failureSummary) {
	s.svc.Audit(ctx, nil, "", "audit.failures_dropped", "", sum.String())
}

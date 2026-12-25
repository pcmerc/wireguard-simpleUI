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

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// Anyone can make the server record a failed sign-in, so those records are
// limited. Events that name no existing account (an unknown user, a
// refused request, a failed SSO sign-in for no account, a reset request for
// no account) are limited per address and action, and in all. Events
// against an existing account, refused by the rate limit or not, have their
// own allowance, per account and in all, so that the others cannot use it
// up. Sign-ins refused by the rate limit are never written one by one, so
// that refusing one takes as long whether its account exists or not: the
// summary counts them, by account. Events over the limits are logged but
// not written to the audit log;
// when the window ends, or the server stops, a summary says how many were
// left out, and for which accounts: all of them, over several entries if
// needed.
const (
	failureWindow            = time.Minute
	failuresPerSource        = 3
	failuresPerWindow        = 30
	failuresPerAccount       = 10
	accountFailuresPerWindow = 60
	// A summary names every account; it is split over several entries of
	// at most summaryAccounts accounts and summaryBytes bytes of names.
	summaryAccounts = 50
	summaryBytes    = 3000
)

// failureSummary is what a window left out.
type failureSummary struct {
	dropped  int
	limited  int            // of them refused by the rate limit
	accounts map[string]int // account -> events left out
	since    time.Time
}

// Strings returns the audit details of the summary: one entry, or several
// when it names many accounts.
func (s *failureSummary) Strings() []string {
	msg := fmt.Sprintf("%d failed sign-ins over the limits were not recorded since %s", s.dropped, s.since.UTC().Format(time.RFC3339))
	if s.limited > 0 {
		msg += fmt.Sprintf(" (%d of them refused by the rate limit)", s.limited)
	}
	if len(s.accounts) == 0 {
		return []string{msg}
	}
	names := make([]string, 0, len(s.accounts))
	for a := range s.accounts {
		names = append(names, a)
	}
	slices.SortFunc(names, func(a, b string) int {
		return cmp.Or(cmp.Compare(s.accounts[b], s.accounts[a]), cmp.Compare(a, b))
	})
	var parts [][]string
	size := 0
	for _, a := range names {
		part := fmt.Sprintf("%s %d", a, s.accounts[a])
		if n := len(parts); n == 0 || len(parts[n-1]) >= summaryAccounts || size+len(part) > summaryBytes {
			parts = append(parts, nil)
			size = 0
		}
		parts[len(parts)-1] = append(parts[len(parts)-1], part)
		size += len(part) + 2
	}
	out := make([]string, len(parts))
	for i, p := range parts {
		list := strings.Join(p, ", ")
		switch {
		case len(parts) == 1:
			out[i] = msg + "; of them against accounts: " + list
		case i == 0:
			out[i] = fmt.Sprintf("%s; of them against accounts (part 1 of %d): %s", msg, len(parts), list)
		default:
			out[i] = fmt.Sprintf("failed sign-ins not recorded since %s, against accounts (part %d of %d): %s",
				s.since.UTC().Format(time.RFC3339), i+1, len(parts), list)
		}
	}
	return out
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
	closed       bool           // no more timers: the server stopped
	reporting    sync.WaitGroup // summaries that report is writing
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
	last := f.window(now)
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

// limited counts a sign-in refused by the rate limit, against account (""
// for none), without writing it. When a new window starts, it also returns
// the summary of the last one, unless report wrote it already.
func (f *failureLimit) limited(now time.Time, account string) *failureSummary {
	f.mu.Lock()
	defer f.mu.Unlock()
	last := f.window(now)
	f.drop(account)
	f.sum.limited++
	return last
}

// window starts a new window at now if the current one ended, and returns
// the summary of the last one, if any (mu held).
func (f *failureLimit) window(now time.Time) *failureSummary {
	if f.sources != nil && now.Sub(f.start) < failureWindow && !now.Before(f.start) {
		return nil
	}
	last := f.take()
	f.start, f.sources, f.total, f.accounts, f.accountTotal = now, map[string]int{}, 0, map[string]int{}, 0
	return last
}

// drop counts an event left out, and has report write the summary when the
// window ends.
func (f *failureLimit) drop(account string) {
	if f.sum == nil {
		f.sum = &failureSummary{accounts: map[string]int{}, since: f.start}
		if f.report != nil && !f.closed {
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
	if f.closed { // close returned what there was
		f.mu.Unlock()
		return
	}
	sum := f.take()
	f.sources = nil // the next event starts a new window
	if sum != nil {
		f.reporting.Add(1)
	}
	f.mu.Unlock()
	if sum != nil {
		defer f.reporting.Done()
		f.report(sum)
	}
}

// close stops the timer and returns the summary of the open window, if any,
// after any summary that report is writing has been written or given up.
// Later events are still counted, but no timer reports them.
func (f *failureLimit) close() *failureSummary {
	f.mu.Lock()
	f.closed = true
	sum := f.take()
	f.mu.Unlock()
	f.reporting.Wait()
	return sum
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

// countRateLimited counts a sign-in refused by the rate limit in the
// summary, against the existing account named account ("" for none).
func (s *Server) countRateLimited(r *http.Request, account string) {
	rc := getRC(r)
	s.log.Info("audit (counted in the summary: refused by the rate limit)", "action", "login.rate_limited", "ip", rc.ip)
	if last := s.failures.limited(time.Now(), account); last != nil {
		s.auditSummary(r.Context(), last)
	}
}

func (s *Server) auditSummary(ctx context.Context, sum *failureSummary) {
	for _, d := range sum.Strings() {
		s.svc.Audit(ctx, nil, "", "audit.failures_dropped", "", d)
	}
}

// summaryMinTime is the least time Close gives the summary, even when ctx
// has less left or none, such as when stopping the HTTP server used it up.
const summaryMinTime = time.Second

// Close writes the summary of the failed sign-ins left out of the audit log
// in the current window, and how many confirmations were, which would otherwise be lost when the server
// stops. Call it after the HTTP server stopped and before the store closes.
// It first waits for a summary the window's timer is writing, until ctx's
// deadline or for summaryMinTime when that is later, then gives its own
// summary what is left of ctx, or summaryMinTime when that is more: it
// returns within the later of ctx's deadline and summaryMinTime, plus at
// most summaryMinTime.
func (s *Server) Close(ctx context.Context) {
	ctx = core.BoundAudit(ctx)
	wait, cancel := atLeast(ctx, summaryMinTime)
	defer cancel()
	// A summary the timer is writing ends with Close's time, not its own.
	if s.endReports != nil {
		stop := context.AfterFunc(wait, s.endReports)
		defer stop()
	}
	sum := s.failures.close()
	left := append(s.asked.close(), s.unchecked.close()...)
	if sum == nil && len(left) == 0 {
		return
	}
	own, cancelOwn := atLeast(ctx, summaryMinTime)
	defer cancelOwn()
	if sum != nil {
		s.auditSummary(own, sum)
	}
	s.auditLeftOut(own, left)
}

// atLeast returns ctx, or, when it has less than d left or has ended, a
// context with ctx's values that ends d from now.
func atLeast(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if dl, ok := ctx.Deadline(); ctx.Err() != nil || ok && time.Until(dl) < d {
		return context.WithTimeout(context.WithoutCancel(ctx), d)
	}
	return ctx, func() {}
}

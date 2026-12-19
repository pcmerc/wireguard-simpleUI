package web

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

func TestFailureLimit(t *testing.T) {
	var f failureLimit
	t0 := time.Unix(1_000_000, 0)
	allowed := 0
	for range 10 {
		if ok, _ := f.allow(t0, "login.failed", "a", ""); ok {
			allowed++
		}
	}
	if allowed != failuresPerSource {
		t.Fatalf("one source: %d allowed", allowed)
	}
	// Another action of the same source has its own allowance.
	if ok, _ := f.allow(t0, "login.rate_limited", "a", ""); !ok {
		t.Fatal("another action refused")
	}
	// Many sources share the total.
	for i := range 100 {
		if ok, _ := f.allow(t0, "login.failed", string(rune('b'+i)), ""); ok {
			allowed++
		}
	}
	if allowed+1 != failuresPerWindow {
		t.Fatalf("total: %d allowed", allowed+1)
	}
	// Events against accounts have their own allowance, per account and
	// in all, whatever the source.
	accountAllowed := 0
	for i := range 2 * failuresPerAccount {
		if ok, _ := f.allow(t0, "login.failed", string(rune('b'+i)), "admin"); ok {
			accountAllowed++
		}
	}
	if accountAllowed != failuresPerAccount {
		t.Fatalf("one account: %d allowed", accountAllowed)
	}
	for i := range 2 * accountFailuresPerWindow {
		if ok, _ := f.allow(t0, "login.failed", "a", fmt.Sprintf("user%03d", i)); ok {
			accountAllowed++
		}
	}
	if accountAllowed != accountFailuresPerWindow {
		t.Fatalf("all accounts: %d allowed", accountAllowed)
	}
	// The next window starts afresh and reports what the last one left out.
	ok, sum := f.allow(t0.Add(failureWindow), "login.failed", "a", "")
	anonymous := 10 - failuresPerSource + 100 - (failuresPerWindow - failuresPerSource - 1)
	accounts := failuresPerAccount + 2*accountFailuresPerWindow - (accountFailuresPerWindow - failuresPerAccount)
	if !ok || sum == nil || sum.dropped != anonymous+accounts || !sum.since.Equal(t0) || sum.accounts["admin"] != failuresPerAccount {
		t.Fatalf("next window: ok=%v summary=%+v", ok, sum)
	}
	msg := sum.String()
	if !strings.Contains(msg, fmt.Sprintf("%d failed sign-ins", anonymous+accounts)) ||
		!strings.Contains(msg, "accounts: admin 10, user050 1,") || !strings.Contains(msg, " and 61 more") {
		t.Fatalf("summary: %s", msg)
	}
	if _, sum := f.allow(t0.Add(failureWindow), "login.failed", "b", ""); sum != nil {
		t.Fatalf("reported twice: %+v", sum)
	}
	// A clock that goes back starts a new window too.
	if ok, _ := f.allow(t0, "login.failed", "a", ""); !ok {
		t.Fatal("clock went back: refused")
	}
}

// The summary of a window is written when it ends, not when the next
// event comes.
func TestFailureLimitReportsAtWindowEnd(t *testing.T) {
	got := make(chan *failureSummary, 2)
	f := failureLimit{report: func(s *failureSummary) { got <- s }}
	start := time.Now().Add(-failureWindow + 100*time.Millisecond)
	for range failuresPerSource + 2 {
		f.allow(start, "login.failed", "a", "")
	}
	select {
	case s := <-got:
		if s.dropped != 2 {
			t.Fatalf("summary: %+v", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no summary at the end of the window")
	}
	if ok, sum := f.allow(time.Now(), "login.failed", "a", ""); !ok || sum != nil {
		t.Fatalf("after the summary: ok=%v %+v", ok, sum)
	}
	select {
	case s := <-got:
		t.Fatalf("reported twice: %+v", s)
	case <-time.After(200 * time.Millisecond):
	}
}

// rawPost sends a form POST straight to the handler from remote address ip,
// with a valid double-submit CSRF token.
func (e *env) rawPost(ip, path string, form url.Values) int {
	e.t.Helper()
	tok := secure.RandomToken(32)
	form.Set("csrf_token", tok)
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: e.srv.cookieName("wgsui_csrf"), Value: tok})
	req.RemoteAddr = ip
	w := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(w, req)
	return w.Code
}

func (e *env) auditCount(action, target string) int {
	e.t.Helper()
	all, _, err := e.svc.Store.ListAudit(context.Background(), "", 1_000_000, 0)
	if err != nil {
		e.t.Fatal(err)
	}
	n := 0
	for _, a := range all {
		if a.Action == action && (target == "" || a.Target == target) {
			n++
		}
	}
	return n
}

// Password reset requests for no account, from ever new addresses and
// identifiers, are recorded within the limits of failed sign-ins.
func TestForgotRequestsLimitedInAuditLog(t *testing.T) {
	e := newEnv(t)
	e.enableMail()
	const n = 200
	for i := range n {
		ip := fmt.Sprintf("[2001:db8:%x:%x::1]:4444", i/65536, i%65536)
		if code := e.rawPost(ip, "/login/forgot", url.Values{"identifier": {fmt.Sprintf("x%06d", i)}}); code != http.StatusOK {
			t.Fatalf("request %d: %d", i, code)
		}
	}
	// The requests are handled in the background.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && e.auditCount("password.reset_requested", "") < failuresPerWindow {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	if got := e.auditCount("password.reset_requested", ""); got != failuresPerWindow {
		t.Fatalf("%d requests wrote %d rows", n, got)
	}
}

// Junk usernames from many addresses do not keep failed sign-ins against a
// real account out of the audit log.
func TestAccountFailuresRecordedDespiteFlood(t *testing.T) {
	e := newEnv(t)
	for i := range 11 {
		for j := range 3 {
			e.rawPost(fmt.Sprintf("198.51.100.%d:1000", i+1), "/login", url.Values{"username": {fmt.Sprintf("junk%d-%d", i, j)}, "password": {"x"}})
		}
	}
	if n := e.auditCount("login.failed", ""); n != failuresPerWindow {
		t.Fatalf("flood recorded %d", n)
	}
	for range 6 {
		e.rawPost("203.0.113.7:1000", "/login", url.Values{"username": {"admin"}, "password": {"guess-Passw0rd-1"}})
	}
	u, err := e.svc.Store.GetUserByUsername(context.Background(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	if u.FailedLogins < 5 || u.LockedUntil == 0 {
		t.Fatalf("the guesses did not reach the account: %d failures", u.FailedLogins)
	}
	if got := e.auditCount("login.failed", "admin"); got != 6 {
		t.Fatalf("%d of 6 failed sign-ins against admin recorded", got)
	}
}

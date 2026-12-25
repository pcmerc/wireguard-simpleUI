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
	"unicode/utf8"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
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
	// 71 accounts: two entries name them all.
	msgs := sum.Strings()
	if len(msgs) != 2 || !strings.Contains(msgs[0], fmt.Sprintf("%d failed sign-ins", anonymous+accounts)) ||
		!strings.Contains(msgs[0], "(part 1 of 2): admin 10, user050 1,") || !strings.Contains(msgs[1], "(part 2 of 2): ") ||
		!strings.HasSuffix(msgs[1], "user119 1") {
		t.Fatalf("summary: %q", msgs)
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

// Known accounts cannot push another out of the summary: it names every
// account, over several entries of bounded size.
func TestSummaryNamesEveryAccount(t *testing.T) {
	var f failureLimit
	t0 := time.Unix(1_000_000, 0)
	for d := range 16 {
		for i := range 11 {
			f.allow(t0, "login.failed", fmt.Sprintf("198.51.100.%d", i), fmt.Sprintf("staff%02d", d))
		}
	}
	for i := range 9 {
		f.allow(t0, "login.failed", fmt.Sprintf("203.0.113.%d", i), "alice")
	}
	long := strings.Repeat("x", 120)
	for i := range 200 {
		f.allow(t0, "login.failed", "a", fmt.Sprintf("%s%03d", long, i))
	}
	_, sum := f.allow(t0.Add(failureWindow), "login.failed", "a", "")
	named := map[string]bool{}
	for _, msg := range sum.Strings() {
		_, list, _ := strings.Cut(msg, "): ")
		if len(list) > summaryBytes {
			t.Fatalf("entry of %d bytes", len(list))
		}
		parts := strings.Split(list, ", ")
		if len(parts) > summaryAccounts {
			t.Fatalf("entry names %d accounts", len(parts))
		}
		for _, p := range parts {
			name, _, _ := strings.Cut(p, " ")
			named[name] = true
		}
	}
	if len(named) != len(sum.accounts) || !named["alice"] {
		t.Fatalf("%d of %d accounts named, alice: %t", len(named), len(sum.accounts), named["alice"])
	}
}

// The summary is written at Close also when the context it is given has no
// time left, such as when a slow request used up the shutdown's.
func TestFailureSummaryWrittenWithSpentDeadline(t *testing.T) {
	e := newEnv(t)
	for i := range failuresPerSource + 2 {
		e.rawPost("198.51.100.7:1000", "/login", url.Values{"username": {fmt.Sprintf("junk%d", i)}, "password": {"x"}})
	}
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	e.srv.Close(ctx)
	if n := e.auditCount("audit.failures_dropped", ""); n != 1 {
		t.Fatalf("%d summaries after Close with a spent deadline, want 1", n)
	}
}

// What the open window left out is written when the server stops, and no
// timer fires afterwards.
func TestFailureSummaryWrittenOnClose(t *testing.T) {
	e := newEnv(t)
	for i := range failuresPerSource + 2 {
		e.rawPost("198.51.100.7:1000", "/login", url.Values{"username": {fmt.Sprintf("junk%d", i)}, "password": {"x"}})
	}
	if n := e.auditCount("audit.failures_dropped", ""); n != 0 {
		t.Fatalf("%d summaries before the window ended", n)
	}
	e.srv.Close(context.Background())
	if n := e.auditCount("audit.failures_dropped", ""); n != 1 {
		t.Fatalf("%d summaries after Close", n)
	}
	e.rawPost("198.51.100.7:1000", "/login", url.Values{"username": {"junk"}, "password": {"x"}})
	e.srv.failures.mu.Lock()
	timer := e.srv.failures.timer
	e.srv.failures.mu.Unlock()
	if timer != nil {
		t.Fatal("a timer was started after Close")
	}
}

// Refused sign-ins against an existing account use the allowance of
// accounts, so names that do not exist cannot use it up, and the summary
// names the account.
func TestRateLimitedAttributedToAccount(t *testing.T) {
	e := newEnv(t)
	for i := range 11 {
		for j := range 3 {
			e.rawPost(fmt.Sprintf("198.51.100.%d:1000", i+1), "/login", url.Values{"username": {fmt.Sprintf("junk%d-%d", i, j)}, "password": {"x"}})
		}
	}
	for i := range 15 {
		e.rawPost(fmt.Sprintf("203.0.113.%d:1000", i+1), "/login", url.Values{"username": {"admin"}, "password": {"guess-Passw0rd-1"}})
	}
	// The first ones fail, the rest are refused by the rate limit; ten
	// are recorded, the summary counts the others.
	if n := e.auditCount("login.failed", "admin") + e.auditCount("login.rate_limited", "admin"); n != failuresPerAccount {
		t.Fatalf("%d entries against admin, want %d", n, failuresPerAccount)
	}
	e.srv.failures.mu.Lock()
	dropped := e.srv.failures.sum.accounts["admin"]
	e.srv.failures.mu.Unlock()
	if dropped != 15-failuresPerAccount {
		t.Fatalf("summary counts %d against admin", dropped)
	}
}

// rawPost sends a form POST straight to the handler from remote address ip,
// with a valid double-submit CSRF token.
func (e *env) rawPost(ip, path string, form url.Values) int {
	e.t.Helper()
	req, w := e.rawRequest(ip, path, form)
	e.srv.Handler().ServeHTTP(w, req)
	return w.Code
}

// rawRequest is the request of rawPost, and what its answer goes to.
func (e *env) rawRequest(ip, path string, form url.Values) (*http.Request, *httptest.ResponseRecorder) {
	tok := secure.RandomToken(32)
	form.Set("csrf_token", tok)
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: e.srv.cookieName("wgsui_csrf"), Value: tok})
	req.RemoteAddr = ip
	return req, httptest.NewRecorder()
}

func (e *env) auditCount(action, target string) int {
	e.t.Helper()
	all, _, err := e.svc.Store.ListAudit(context.Background(), store.AuditFilter{}, 1_000_000, 0)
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

// Sign-ins refused by the rate limit write nothing, whether the account
// exists or not; the summary counts them, against the account if it
// exists.
func TestRateLimitedCountedNotWritten(t *testing.T) {
	e := newEnv(t)
	e.srv.loginUser = auth.NewRateLimiter(2) // another one only after 30 seconds
	for _, name := range []string{"admin", "nobody"} {
		for i := range 4 {
			e.rawPost(fmt.Sprintf("203.0.113.%d:1000", i+1), "/login", url.Values{"username": {name}, "password": {"guess-Passw0rd-1"}})
		}
	}
	if n := e.auditCount("login.rate_limited", ""); n != 0 {
		t.Fatalf("%d rate-limited sign-ins written", n)
	}
	e.srv.failures.mu.Lock()
	limited, admin, nobody := e.srv.failures.sum.limited, e.srv.failures.sum.accounts["admin"], e.srv.failures.sum.accounts["nobody"]
	e.srv.failures.mu.Unlock()
	if limited != 4 || admin != 2 || nobody != 0 {
		t.Fatalf("summary: %d refused by the rate limit, %d against admin, %d against nobody", limited, admin, nobody)
	}
	e.srv.Close(context.Background())
	all, _, err := e.svc.Store.ListAudit(context.Background(), store.AuditFilter{}, 1000, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range all {
		if a.Action == "audit.failures_dropped" && strings.Contains(a.Details, "4 of them refused by the rate limit") {
			found = true
		}
	}
	if !found {
		t.Fatal("the summary does not count the sign-ins refused by the rate limit")
	}
}

// close waits for a summary that the timer is writing, so it is not lost
// when the store closes next.
func TestFailureLimitCloseWaitsForReport(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	f := failureLimit{report: func(*failureSummary) {
		close(started)
		<-release
	}}
	// A window that ended already: its timer fires at once.
	past := time.Now().Add(-2 * failureWindow)
	for range failuresPerSource + 1 {
		f.allow(past, "login.failed", "a", "")
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the summary was not reported")
	}
	done := make(chan *failureSummary)
	go func() { done <- f.close() }()
	select {
	case <-done:
		t.Fatal("close returned while the summary was being written")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case sum := <-done:
		if sum != nil {
			t.Fatal("close returned the summary the timer wrote")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("close did not return")
	}
}

// Failed sign-ins and reset requests with names that are cut mid-character
// or hold a NUL are still recorded: PostgreSQL and MySQL refuse such text.
func TestMalformedNamesRecorded(t *testing.T) {
	e := newEnv(t)
	e.enableMail()
	cut := strings.Repeat("a", 127) + "é"  // cut at 128 bytes
	reset := strings.Repeat("b", 99) + "é" // cut at 100 bytes
	for i, name := range []string{"plain-unknown", cut, "nobody\x00", "bad\xffname"} {
		e.rawPost("192.0.2."+string(rune('1'+i))+":1000", "/login", url.Values{"username": {name}, "password": {"x"}})
	}
	e.rawPost("192.0.2.9:1000", "/login/forgot", url.Values{"identifier": {reset}})
	got := map[string]bool{}
	deadline := time.Now().Add(5 * time.Second) // the reset request is processed in the background
	for len(got) < 5 && time.Now().Before(deadline) {
		all, _, err := e.svc.Store.ListAudit(t.Context(), store.AuditFilter{}, 1000, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range all {
			if !utf8.ValidString(a.Target) || strings.ContainsRune(a.Target, 0) || len(a.Target) > 128 {
				t.Fatalf("entry target %q", a.Target)
			}
			switch {
			case a.Action == "login.failed" && a.Target == "plain-unknown":
				got["plain"] = true
			case a.Action == "login.failed" && a.Target == strings.Repeat("a", 127):
				got["cut"] = true
			case a.Action == "login.failed" && strings.HasPrefix(a.Target, "nobody"):
				got["nul"] = true
			case a.Action == "login.failed" && strings.HasPrefix(a.Target, "bad"):
				got["invalid"] = true
			case a.Action == "password.reset_requested" && a.Target == strings.Repeat("b", 99):
				got["reset"] = true
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	for _, k := range []string{"plain", "cut", "nul", "invalid", "reset"} {
		if !got[k] {
			t.Errorf("the %s failed sign-in or reset request left no audit entry", k)
		}
	}
}

// Close bounds a summary that the window's timer is writing by its own
// deadline: a stalled database does not hold the shutdown up for the
// timer's 10 s.
func TestCloseBoundsTimerSummary(t *testing.T) {
	e := newEnv(t)
	release := storetest.StallAudit(t, e.svc.Store)
	at := time.Now().Add(-failureWindow + 200*time.Millisecond)
	for range failuresPerSource + 2 { // the timer reports what was left out at the window's end
		e.srv.failures.allow(at, "login.failed", "192.0.2.1", "")
	}
	time.Sleep(500 * time.Millisecond) // the timer fired; its insert waits
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	t0 := time.Now()
	e.srv.Close(ctx)
	took := time.Since(t0)
	release()
	if took > 3*time.Second {
		t.Errorf("Close with a 1 s context took %v while the timer's summary waited", took.Round(100*time.Millisecond))
	}
}

// Close's own summary gets summaryMinTime after it waited for the one the
// window's timer was writing, also when that wait used up its time: the
// database may answer again by then.
func TestCloseOwnSummaryAfterTimerWait(t *testing.T) {
	for _, left := range []time.Duration{-time.Second, 1500 * time.Millisecond} {
		e := newEnv(t)
		release := storetest.StallAudit(t, e.svc.Store)
		at := time.Now().Add(-failureWindow + 200*time.Millisecond)
		for range failuresPerSource + 2 { // the timer's window
			e.srv.failures.allow(at, "login.failed", "192.0.2.1", "")
		}
		time.Sleep(500 * time.Millisecond) // the timer fired; its insert waits
		now := time.Now()
		for range failuresPerSource + 4 { // the window open when Close runs
			e.srv.failures.allow(now, "login.failed", "192.0.2.2", "")
		}
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(left))
		wait := max(left, summaryMinTime)
		go func() { time.Sleep(wait + 100*time.Millisecond); release() }()
		t0 := time.Now()
		e.srv.Close(ctx)
		took := time.Since(t0)
		cancel()
		release()
		if took > wait+summaryMinTime+time.Second {
			t.Errorf("deadline %v: Close took %v", left, took.Round(10*time.Millisecond))
		}
		n := 0
		all, _, err := e.svc.Store.ListAudit(context.Background(), store.AuditFilter{Query: "audit.failures_dropped"}, 100, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range all {
			if strings.Contains(a.Details, "4 failed sign-ins") && strings.Contains(a.Details, now.UTC().Format(time.RFC3339)) {
				n++
			}
		}
		if n != 1 {
			t.Errorf("deadline %v: Close's own summary written %d times, want 1 (Close took %v)", left, n, took.Round(10*time.Millisecond))
		}
	}
}

// A sign-in name is trimmed again after it is cut: MySQL compares names
// ignoring trailing spaces, so the name cut from "admin", spaces and more
// would find the account under a rate-limit key of its own.
func TestLoginNameTrimmedAfterCut(t *testing.T) {
	e := newEnv(t)
	e.srv.loginUser = auth.NewRateLimiter(2)
	name := "admin" + strings.Repeat(" ", 126) + "xyz" // cut at 128 bytes: "admin" and spaces
	for i := range 2 {
		e.rawPost(fmt.Sprintf("192.0.2.%d:1000", i+1), "/login", url.Values{"username": {name}, "password": {"x"}})
	}
	if e.srv.loginUser.Allow("admin") {
		t.Error("attempts with the cut name did not count for the account's own name")
	}
	e.srv.resetIdent = auth.NewRateLimiter(1)
	e.enableMail()
	e.rawPost("192.0.2.9:1000", "/login/forgot", url.Values{"identifier": {"admin" + strings.Repeat(" ", 250) + "xyz"}})
	if e.srv.resetIdent.Allow("admin") {
		t.Error("a reset request with the cut name did not count for the account's own name")
	}
}

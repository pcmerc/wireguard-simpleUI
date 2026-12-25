package web

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// Many sign-ins at the same moment, from addresses of one network, keep neither
// others from signing in nor accounts that are signed in from working, and one
// that was refused for that is no wrong password.
func TestManySignInsAtOnce(t *testing.T) {
	e := newEnv(t)
	e.svc.Cfg.Auth.LockoutThreshold = 1
	// Not what this is about.
	e.srv.loginNet, e.srv.loginUser = auth.NewRateLimiter(10000), auth.NewRateLimiter(10000)
	const accounts, each = 60, 2
	bob := e.user("bob", rbac.RoleUser)
	for i := range accounts {
		u := &store.User{Username: fmt.Sprint("known", i), Role: rbac.RoleUser, PasswordHash: bob.PasswordHash, ClientQuota: -1}
		if err := e.svc.Store.CreateUser(t.Context(), u); err != nil {
			t.Fatal(err)
		}
		e.users[u.Username] = u
	}
	owner := e.login("admin")
	codes := make([]int, accounts*each)
	bodies := make([]string, accounts*each)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range codes {
		name := fmt.Sprint([]string{"known", "nobody"}[i%2], i/2)
		wg.Go(func() {
			<-start
			req, w := e.rawRequest(fmt.Sprintf("[2001:db8:77:%x::1]:4000", i), "/login", url.Values{"username": {name}, "password": {"wrong"}})
			e.srv.Handler().ServeHTTP(w, req)
			codes[i], bodies[i] = w.Code, w.Body.String()
		})
	}
	close(start)
	answer := make(chan int)
	go func() {
		req, w := e.rawRequest("203.0.113.9:4000", "/login", url.Values{"username": {"bob"}, "password": {testPassword}})
		e.srv.Handler().ServeHTTP(w, req)
		answer <- w.Code
	}()
	if r := owner.post("/reauth", url.Values{"password": {testPassword}}); r.StatusCode != http.StatusSeeOther || strings.Contains(r.Header.Get("Location"), "err") {
		t.Errorf("an account that is signed in: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if code := <-answer; code != http.StatusSeeOther {
		t.Errorf("from another network: %d", code)
	}
	wg.Wait()
	busy := map[string]int{}
	for i, code := range codes {
		name := fmt.Sprint("known", i/2)
		switch code {
		case http.StatusUnauthorized:
			if i%2 == 0 && e.fresh(name).FailedLogins != 1 {
				t.Errorf("%s: a wrong password was not counted", name)
			}
		case http.StatusServiceUnavailable:
			busy[[]string{"known", "nobody"}[i%2]]++
			if i%2 == 0 && (e.fresh(name).FailedLogins != 0 || e.auditCount("login.failed", name) != 0) {
				t.Errorf("%s: counted without a check", name)
			}
			if !strings.Contains(bodies[i], e.srv.i18n.T("en", "login.err_rate_limited")) {
				t.Errorf("%d: no reason", i)
			}
		default:
			t.Errorf("%d: %d", i, code)
		}
	}
	if busy["known"] == 0 || busy["nobody"] == 0 {
		t.Errorf("refused: %v", busy)
	}
	t.Logf("refused: %v", busy)
}

// Sign-ins that send a session along do not go before those that have none.
func TestSignInsWithASession(t *testing.T) {
	e := newEnv(t)
	e.srv.loginNet = auth.NewRateLimiter(10000)
	e.user("bob", rbac.RoleUser)
	e.user("eve", rbac.RoleUser)
	at, err := url.Parse(e.ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	var session *http.Cookie
	for _, c := range e.login("eve").c.Jar.Cookies(at) {
		if c.Name == "wgsui_session" {
			session = c
		}
	}
	if session == nil {
		t.Fatal("no session")
	}
	var checked atomic.Int64
	full := make(chan struct{})
	var once sync.Once
	var wg sync.WaitGroup
	for i := range 80 {
		wg.Go(func() {
			req, w := e.rawRequest(fmt.Sprintf("[2001:db8:77:%x::1]:4000", i), "/login", url.Values{"username": {fmt.Sprint("nobody", i)}, "password": {"wrong"}})
			req.AddCookie(session)
			e.srv.Handler().ServeHTTP(w, req)
			switch w.Code {
			case http.StatusUnauthorized:
				checked.Add(1)
			case http.StatusServiceUnavailable: // as many wait as can
				once.Do(func() { close(full) })
			default:
				t.Errorf("%d: %d", i, w.Code)
			}
		})
	}
	<-full
	before := checked.Load()
	req, w := e.rawRequest("203.0.113.9:4000", "/login", url.Values{"username": {"bob"}, "password": {testPassword}})
	e.srv.Handler().ServeHTTP(w, req)
	if n := checked.Load() - before; w.Code != http.StatusSeeOther || n > 20 {
		t.Errorf("%d, after %d others", w.Code, n)
	}
	wg.Wait()
}

// Addresses of one IPv6 network are limited together too, others are not.
func TestSignInsOfANetwork(t *testing.T) {
	e := newEnv(t)
	limit := e.svc.Cfg.Auth.LoginRateLimit
	try := func(ip string) bool { return e.srv.maySignIn(ip) }
	for i := range networkSignIns * limit {
		if !try(fmt.Sprintf("2001:db8:77:%x::1", i)) {
			t.Fatalf("refused after %d", i)
		}
	}
	for ip, want := range map[string]bool{
		"2001:db8:77:ffff::1": false, "2001:db8:78::1": true, "198.51.100.7": true, "::ffff:198.51.100.8": true, "unknown": true,
	} {
		if try(ip) != want {
			t.Errorf("%s: %t", ip, !want)
		}
	}
	// One that is refused by itself takes nothing from the others.
	e = newEnv(t)
	for range 20 * networkSignIns * limit {
		try("2001:db8:77::1")
	}
	if !try("2001:db8:77:1::1") {
		t.Error("one address uses up what its network has")
	}
	for i := range 256 * 2 {
		if !try(fmt.Sprintf("198.51.100.%d", i%256)) {
			t.Fatalf("IPv4 refused after %d", i)
		}
	}
}

func TestNetworkKey(t *testing.T) {
	for ip, want := range map[string]string{
		"203.0.113.9": "203.0.113.0/24", "::ffff:203.0.113.9": "203.0.113.0/24", "2001:db8:1:2::3": "2001:db8:1::/48",
		"fe80::1%eth0": "fe80::/48", "": "", "x": "x",
	} {
		if got := networkKey(ip); got != want {
			t.Errorf("%s: %s, want %s", ip, got, want)
		}
	}
}

package web

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

// halfClosedLogin sends a sign-in over a raw connection, closes the
// connection's sending side after the request, as net/http then cancels a
// request's context, and returns the status the server still sends.
func (e *env) halfClosedLogin(t *testing.T, username, password string) int {
	t.Helper()
	tok := secure.RandomToken(32)
	body := url.Values{"username": {username}, "password": {password}, "csrf_token": {tok}}.Encode()
	conn, err := net.Dial("tcp", e.ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST /login HTTP/1.1\r\nHost: %s\r\nContent-Type: application/x-www-form-urlencoded\r\nCookie: %s=%s\r\nContent-Length: %d\r\n\r\n%s",
		e.ts.Listener.Addr(), e.srv.cookieName("wgsui_csrf"), tok, len(body), body)
	time.Sleep(20 * time.Millisecond)
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("no response: %v", err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// A client that closes its side of the connection after sending a sign-in
// still has its failures counted towards the lockout and audited, and the
// answer does not tell a right password from a wrong one.
func TestHalfClosedSignInCounted(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.user("victim", "admin")
	e.user("other", "admin")
	threshold := int(e.svc.Cfg.Auth.LockoutThreshold)
	guesses := threshold + 1 // within the per-username and per-address limits
	for i := range guesses {
		if code := e.halfClosedLogin(t, "victim", fmt.Sprintf("wrong-Passw0rd-%d", i)); code != http.StatusUnauthorized {
			t.Fatalf("wrong password: %d", code)
		}
	}
	u, err := e.svc.Store.GetUserByUsername(ctx, "victim")
	if err != nil {
		t.Fatal(err)
	}
	// Guesses after the lockout are refused without being counted.
	if int(u.FailedLogins) != threshold || u.LockedUntil <= time.Now().Unix() {
		t.Fatalf("after %d wrong guesses: %d failures counted, locked until %d", guesses, u.FailedLogins, u.LockedUntil)
	}
	if n := e.auditCount("login.failed", "victim"); n < guesses {
		t.Fatalf("%d of %d failures audited", n, guesses)
	}
	if code := e.halfClosedLogin(t, "victim", testPassword); code != http.StatusUnauthorized {
		t.Fatalf("right password of the locked account: %d", code)
	}
	// A right password still signs in.
	if code := e.halfClosedLogin(t, "other", testPassword); code != http.StatusSeeOther {
		t.Fatalf("right password: %d", code)
	}
}

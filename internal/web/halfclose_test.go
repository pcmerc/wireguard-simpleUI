package web

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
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

// halfClosedGet sends a GET of path with the cookies of b over a raw
// connection, closes the connection's sending side delay after the
// request, and returns the status and body the server still sends.
func (e *env) halfClosedGet(t *testing.T, b *browser, path string, delay time.Duration) (int, string) {
	t.Helper()
	u, _ := url.Parse(e.ts.URL)
	var cookies []string
	for _, c := range b.c.Jar.Cookies(u) {
		cookies = append(cookies, c.Name+"="+c.Value)
	}
	conn, err := net.Dial("tcp", e.ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nCookie: %s\r\n\r\n", path, e.ts.Listener.Addr(), strings.Join(cookies, "; "))
	time.Sleep(delay)
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0, "" // closed without an answer
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// A client that closes its side of the connection after asking for a
// client's configuration or QR code gets it only if the download is in the
// audit log.
func TestHalfClosedDownloadAudited(t *testing.T) {
	e := newEnv(t)
	b := e.login("admin")
	c := e.client("laptop", "", "")
	for _, tc := range []struct{ path, action, mark string }{
		{"/clients/" + c.ID + "/config", "client.config_downloaded", "[Interface]"},
		{"/clients/" + c.ID + "/qr.png", "client.qr_viewed", "\x89PNG"},
	} {
		// Close at times around the moment the download is sent.
		sent, tries := 0, 300
		for i := range tries {
			code, body := e.halfClosedGet(t, b, tc.path, time.Duration(i%30)*100*time.Microsecond)
			if code == http.StatusOK && strings.HasPrefix(body, tc.mark) {
				sent++
			}
		}
		if n := e.auditCount(tc.action, ""); n < sent {
			t.Fatalf("%s: sent %d times, audited %d", tc.path, sent, n)
		}
		t.Logf("%s: sent %d of %d", tc.path, sent, tries)
	}
}

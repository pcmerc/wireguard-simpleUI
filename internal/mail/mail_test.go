package mail

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestValidate(t *testing.T) {
	ok := Config{Host: "smtp.example.com", From: "vpn@example.com"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	if ok.Security != SecurityStartTLS || ok.Port != 587 || ok.Timeout == 0 {
		t.Fatalf("defaults not applied: %+v", ok)
	}
	tls := Config{Host: "smtp.example.com", From: "vpn@example.com", Security: SecurityTLS}
	if err := tls.Validate(); err != nil || tls.Port != 465 {
		t.Fatalf("tls defaults: %v %d", err, tls.Port)
	}
	empty := Config{}
	if err := empty.Validate(); err != nil || empty.Enabled() {
		t.Fatalf("empty config must be valid and disabled: %v", err)
	}
	bad := []Config{
		{Host: "smtp.example.com", From: "vpn@example.com", Security: "ssl"},
		{Host: "smtp.example.com\r\nX: y", From: "vpn@example.com"},
		{Host: "smtp.example.com", From: "VPN <vpn@example.com>"},
		{Host: "smtp.example.com", From: "not-an-address"},
		{Host: "smtp.example.com", From: "vpn@example.com", Port: 70000},
		{Host: "smtp.example.com", From: "vpn@example.com", Security: SecurityNone},
		{Host: "smtp.example.com", From: "vpn@example.com", FromName: "a\nBcc: x@evil.test"},
		{Host: "smtp.example.com", From: "vpn@example.com", Password: "a\r\nb"},
		{Host: "smtp.example.com"},
		{From: "vpn@example.com"},
	}
	for i, c := range bad {
		if err := c.Validate(); err == nil {
			t.Errorf("case %d: expected error for %+v", i, c)
		}
	}
	for _, h := range []string{"localhost", "127.0.0.1", "::1"} {
		c := Config{Host: h, From: "vpn@example.com", Security: SecurityNone}
		if err := c.Validate(); err != nil {
			t.Errorf("security none to %s should be allowed: %v", h, err)
		}
	}
}

func TestBuildHeaders(t *testing.T) {
	cfg := Config{From: "vpn@example.com", FromName: "VPN Ä"}
	msg, err := Build(cfg, Message{To: "alice@example.com", ToName: "Alice", Subject: "Grüße", Body: "line1\nline2 é\n.\nend"}, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	s := string(msg)
	head, body, ok := strings.Cut(s, "\r\n\r\n")
	if !ok {
		t.Fatal("no header/body separator")
	}
	for _, want := range []string{
		"To: \"Alice\" <alice@example.com>",
		"Subject: =?utf-8?q?Gr=C3=BC=C3=9Fe?=",
		"Content-Transfer-Encoding: quoted-printable",
		"Auto-Submitted: auto-generated",
		"Message-ID: <",
	} {
		if !strings.Contains(head, want) {
			t.Errorf("missing %q in headers:\n%s", want, head)
		}
	}
	if !strings.HasPrefix(head, "From: =?utf-8?") {
		t.Errorf("display name must be encoded: %s", head)
	}
	if strings.Contains(body, "\n") && !strings.Contains(body, "\r\n") {
		t.Error("body must use CRLF line endings")
	}
	if !strings.Contains(body, "line2 =C3=A9") {
		t.Errorf("body not quoted-printable: %q", body)
	}

	// Header injection attempts are rejected.
	for _, m := range []Message{
		{To: "alice@example.com", Subject: "hi\r\nBcc: eve@evil.test"},
		{To: "alice@example.com\r\nBcc: eve@evil.test", Subject: "hi"},
		{To: "Alice <alice@example.com>", Subject: "hi"},
		{To: "alice@example.com", ToName: "x\nBcc: eve@evil.test", Subject: "hi"},
	} {
		if _, err := Build(cfg, m, time.Now()); err == nil {
			t.Errorf("expected header injection to be rejected: %+v", m)
		}
	}
}

func TestRedact(t *testing.T) {
	if got := redact("alice@example.com"); got != "a***@example.com" {
		t.Fatal(got)
	}
	if got := redact("bogus"); got != "***" {
		t.Fatal(got)
	}
}

// ---- fake SMTP server ----

type fakeServer struct {
	ln        net.Listener
	tls       *tls.Config
	implicit  bool // implicit TLS
	startTLS  bool // advertise STARTTLS
	authMechs string
	user      string
	pass      string

	mu   sync.Mutex
	got  []string // DATA payloads
	auth []string // authenticated users
	tlsd []bool   // whether DATA arrived over TLS
}

func newFakeServer(t *testing.T, tlsCfg *tls.Config, implicit, startTLS bool) *fakeServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeServer{ln: ln, tls: tlsCfg, implicit: implicit, startTLS: startTLS, authMechs: "PLAIN LOGIN", user: "u", pass: "p"}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(c)
		}
	}()
	return s
}

func (s *fakeServer) port() int { return s.ln.Addr().(*net.TCPAddr).Port }

func (s *fakeServer) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	isTLS := false
	if s.implicit {
		tc := tls.Server(c, s.tls)
		if tc.Handshake() != nil {
			return
		}
		c, isTLS = tc, true
	}
	r := bufio.NewReader(c)
	w := func(line string) { _, _ = c.Write([]byte(line + "\r\n")) }
	w("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		cmd := strings.ToUpper(strings.Fields(line + " x")[0])
		switch cmd {
		case "EHLO", "HELO":
			w("250-fake")
			if s.startTLS && !isTLS {
				w("250-STARTTLS")
			}
			w("250 AUTH " + s.authMechs)
		case "STARTTLS":
			w("220 go ahead")
			tc := tls.Server(c, s.tls)
			if tc.Handshake() != nil {
				return
			}
			c, isTLS = tc, true
			r = bufio.NewReader(c)
		case "AUTH":
			f := strings.Fields(line)
			ok := false
			switch strings.ToUpper(f[1]) {
			case "PLAIN":
				raw, _ := base64.StdEncoding.DecodeString(f[2])
				parts := strings.Split(string(raw), "\x00")
				ok = len(parts) == 3 && parts[1] == s.user && parts[2] == s.pass
			case "LOGIN":
				w("334 " + base64.StdEncoding.EncodeToString([]byte("Username:")))
				u, _ := r.ReadString('\n')
				w("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
				p, _ := r.ReadString('\n')
				du, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(u))
				dp, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(p))
				ok = string(du) == s.user && string(dp) == s.pass
			}
			if ok {
				s.mu.Lock()
				s.auth = append(s.auth, s.user)
				s.mu.Unlock()
				w("235 ok")
			} else {
				w("535 bad credentials")
			}
		case "MAIL", "RCPT", "RSET", "NOOP":
			w("250 ok")
		case "DATA":
			w("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			s.mu.Lock()
			s.got = append(s.got, b.String())
			s.tlsd = append(s.tlsd, isTLS)
			s.mu.Unlock()
			w("250 queued")
		case "QUIT":
			w("221 bye")
			return
		default:
			w("500 unknown")
		}
	}
}

// testPKI returns a server TLS config for 127.0.0.1 and a pool trusting it.
func testPKI(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fake smtp"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, pool
}

func TestSendStartTLS(t *testing.T) {
	srvTLS, pool := testPKI(t)
	s := newFakeServer(t, srvTLS, false, true)
	cfg := Config{Host: "127.0.0.1", Port: s.port(), From: "vpn@example.com", Username: "u", Password: "p", RootCAs: pool, Timeout: 5 * time.Second}
	if err := (SMTP{}).Send(context.Background(), cfg, Message{To: "alice@example.com", Subject: "hello", Body: "hi\n.\nthere"}); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.got) != 1 || !s.tlsd[0] || len(s.auth) != 1 {
		t.Fatalf("got=%d tls=%v auth=%v", len(s.got), s.tlsd, s.auth)
	}
	if !strings.Contains(s.got[0], "\r\n..\r\n") {
		t.Errorf("a line with a single dot must be dot-stuffed: %q", s.got[0])
	}
}

func TestSendImplicitTLSWithLogin(t *testing.T) {
	srvTLS, pool := testPKI(t)
	s := newFakeServer(t, srvTLS, true, false)
	s.authMechs = "LOGIN"
	cfg := Config{Host: "127.0.0.1", Port: s.port(), From: "vpn@example.com", Username: "u", Password: "p", Security: SecurityTLS, RootCAs: pool, Timeout: 5 * time.Second}
	if err := (SMTP{}).Send(context.Background(), cfg, Message{To: "alice@example.com", Subject: "hello", Body: "hi"}); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.got) != 1 || !s.tlsd[0] || len(s.auth) != 1 {
		t.Fatalf("got=%d tls=%v auth=%v", len(s.got), s.tlsd, s.auth)
	}
}

func TestSendRefusesWithoutSTARTTLS(t *testing.T) {
	srvTLS, pool := testPKI(t)
	s := newFakeServer(t, srvTLS, false, false) // STARTTLS not offered
	cfg := Config{Host: "127.0.0.1", Port: s.port(), From: "vpn@example.com", Username: "u", Password: "p", RootCAs: pool, Timeout: 5 * time.Second}
	err := (SMTP{}).Send(context.Background(), cfg, Message{To: "alice@example.com", Subject: "x", Body: "x"})
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("expected STARTTLS downgrade to be refused, got %v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.auth) != 0 || len(s.got) != 0 {
		t.Fatal("credentials or message sent over plain text")
	}
}

func TestSendVerifiesCertificate(t *testing.T) {
	srvTLS, _ := testPKI(t)
	s := newFakeServer(t, srvTLS, true, false)
	// Not trusting the fake CA: the handshake must fail.
	cfg := Config{Host: "127.0.0.1", Port: s.port(), From: "vpn@example.com", Security: SecurityTLS, Timeout: 5 * time.Second}
	err := (SMTP{}).Send(context.Background(), cfg, Message{To: "alice@example.com", Subject: "x", Body: "x"})
	var verr *tls.CertificateVerificationError
	if !errors.As(err, &verr) {
		t.Fatalf("expected a certificate verification error, got %v", err)
	}
}

func TestSendRejectsBadCredentials(t *testing.T) {
	srvTLS, pool := testPKI(t)
	s := newFakeServer(t, srvTLS, false, true)
	cfg := Config{Host: "127.0.0.1", Port: s.port(), From: "vpn@example.com", Username: "u", Password: "wrong", RootCAs: pool, Timeout: 5 * time.Second}
	if err := (SMTP{}).Send(context.Background(), cfg, Message{To: "alice@example.com", Subject: "x", Body: "x"}); err == nil {
		t.Fatal("expected authentication failure")
	}
}

func TestMailerQueue(t *testing.T) {
	rec := &Recorder{}
	enabled := Config{Host: "smtp.example.com", From: "vpn@example.com"}
	cfg := enabled
	var mu sync.Mutex
	m := NewMailer(func(context.Context) (Config, error) { mu.Lock(); defer mu.Unlock(); return cfg, nil }, rec, nil)
	m.retries = []time.Duration{10 * time.Millisecond, 100 * time.Millisecond, 200 * time.Millisecond}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	if !m.Enqueue(ctx, Message{To: "a@example.com", Subject: "one"}) {
		t.Fatal("enqueue failed")
	}
	waitFor(t, func() bool { return len(rec.Messages()) == 1 })

	// A failing send is retried.
	rec.mu.Lock()
	rec.Err = errors.New("temporary")
	rec.mu.Unlock()
	m.Enqueue(ctx, Message{To: "b@example.com", Subject: "two"})
	time.Sleep(20 * time.Millisecond)
	rec.mu.Lock()
	rec.Err = nil
	rec.mu.Unlock()
	waitFor(t, func() bool { return len(rec.Messages()) == 2 })

	// Nothing is queued while email is disabled.
	mu.Lock()
	cfg = Config{}
	mu.Unlock()
	if m.Enqueue(ctx, Message{To: "c@example.com"}) {
		t.Fatal("enqueue must fail when email is disabled")
	}
	if err := m.SendNow(ctx, Message{To: "c@example.com"}); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("SendNow: %v", err)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met in time")
}

// A mail server cannot fill the memory with its answers, and the error does
// not repeat all of a long one.
func TestSendLimitsAnswers(t *testing.T) {
	for name, tc := range map[string]struct {
		greeting string
		repeat   int // of the greeting's last byte
		want     string
	}{
		"endless":    {"220 a", 64 << 20, "too long"},
		"many lines": {"554-no\r\n", 1, `554 "no`},
		"long":       {"554 " + strings.Repeat("ü", 50000) + "\r\n", 1, "ü [cut]"},
	} {
		t.Run(name, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			sent := make(chan int, 1)
			go func() {
				c, err := l.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				if name == "many lines" {
					_, _ = c.Write([]byte(strings.Repeat(tc.greeting, 1000) + "554 no\r\n"))
					return
				}
				n, _ := c.Write([]byte(tc.greeting))
				for b := bytes.Repeat([]byte{'a'}, 1<<20); n < tc.repeat; {
					m, err := c.Write(b)
					n += m
					if err != nil {
						break
					}
				}
				sent <- n
			}()
			host, port, _ := net.SplitHostPort(l.Addr().String())
			p, _ := strconv.Atoi(port)
			err = SMTP{}.Send(context.Background(), Config{Host: host, Port: p, From: "vpn@example.com", Security: SecurityStartTLS},
				Message{To: "a@example.com", Subject: "x", Body: "y"})
			if err == nil || len(err.Error()) > maxError+10 || !utf8.ValidString(err.Error()) || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error: %.700v", err)
			}
			if name == "endless" && <-sent == tc.repeat {
				t.Error("read all of it")
			}
		})
	}
}

// A server that says nothing does not hold up whoever stops waiting.
func TestSendStops(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	host, port, _ := net.SplitHostPort(l.Addr().String())
	n, _ := strconv.Atoi(port)
	for _, security := range []string{SecurityStartTLS, SecurityTLS} {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		start := time.Now()
		err := SMTP{}.Send(ctx, Config{Host: host, Port: n, Security: security, From: "vpn@example.com", Timeout: time.Minute}, Message{To: "a@example.com", Subject: "x", Body: "x"})
		cancel()
		if err == nil || time.Since(start) > 10*time.Second {
			t.Errorf("%s: %v after %s", security, err, time.Since(start))
		}
	}
}

// A mail server's answer often repeats the address, which is not for the log.
func TestAddressNotInLog(t *testing.T) {
	var log bytes.Buffer
	const to = "jo.doe@example.com"
	rec := &Recorder{Err: errors.New("550 5.1.1 <" + to + ">: no such mailbox")}
	m := NewMailer(func(context.Context) (Config, error) {
		return Config{Host: "mail.example.com", From: "vpn@example.com"}, nil
	}, rec, slog.New(slog.NewTextHandler(&log, nil)))
	if err := m.deliver(t.Context(), Message{To: to, Subject: "x"}); err == nil || !strings.Contains(err.Error(), to) {
		t.Errorf("%v", err)
	}
	if s := log.String(); strings.Contains(s, "jo.doe") || !strings.Contains(s, "550 5.1.1 <j***@example.com>") {
		t.Error(s)
	}
}

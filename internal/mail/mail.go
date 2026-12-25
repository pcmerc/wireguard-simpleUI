// Package mail sends plain-text email over SMTP.
//
// Security properties:
//   - The server certificate is always verified (there is no option to skip
//     verification; a private CA can be supplied instead).
//   - With security "starttls" the connection is upgraded before
//     authenticating; a server that does not offer STARTTLS is rejected
//     rather than silently falling back to plain text.
//   - Unencrypted SMTP ("none") is only allowed to a loopback address.
//   - Header values are validated and encoded, so user supplied text (client
//     names, display names) cannot inject headers or extra recipients.
package mail

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/netip"
	"net/smtp"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pcmerc/wireguard-simpleui/internal/secure"
)

// Connection security modes.
const (
	SecurityStartTLS = "starttls" // plain connection upgraded with STARTTLS (port 587)
	SecurityTLS      = "tls"      // implicit TLS (port 465)
	SecurityNone     = "none"     // no encryption; loopback relays only
)

// Config describes how to reach the SMTP server.
type Config struct {
	Host     string
	Port     int
	Username string
	Password string
	From     string // envelope and header sender address
	FromName string
	Security string
	// RootCAs verifies the server certificate; nil uses the system pool.
	RootCAs *x509.CertPool
	// Timeout bounds the whole SMTP conversation (default 30s).
	Timeout time.Duration
}

// Enabled reports whether enough is configured to send mail.
func (c Config) Enabled() bool { return c.Host != "" && c.From != "" }

// DefaultPort returns the conventional port for a security mode.
func DefaultPort(security string) int {
	switch security {
	case SecurityTLS:
		return 465
	case SecurityNone:
		return 25
	default:
		return 587
	}
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*$`)

// ValidHost reports whether h is a hostname or IP address.
func ValidHost(h string) bool {
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	return len(h) <= 253 && hostRe.MatchString(h)
}

// IsLoopback reports whether host refers to the local machine.
func IsLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Unmap().IsLoopback()
}

// ValidAddress reports whether s is a bare email address (no display name).
func ValidAddress(s string) bool {
	if s == "" || len(s) > 254 || strings.ContainsAny(s, "\r\n") {
		return false
	}
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s && a.Name == ""
}

// Validate checks c and fills defaults. Only enabled configurations are
// checked for completeness.
func (c *Config) Validate() error {
	var errs []error
	add := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }
	c.Host = strings.TrimSpace(c.Host)
	c.From = strings.TrimSpace(c.From)
	switch c.Security {
	case "":
		c.Security = SecurityStartTLS
	case SecurityStartTLS, SecurityTLS, SecurityNone:
	default:
		add("SMTP security must be starttls, tls or none")
	}
	if c.Host != "" && !ValidHost(c.Host) {
		add("SMTP host must be a hostname or IP address")
	}
	if c.Port == 0 {
		c.Port = DefaultPort(c.Security)
	}
	if c.Port < 1 || c.Port > 65535 {
		add("SMTP port must be between 1 and 65535")
	}
	if c.From != "" && !ValidAddress(c.From) {
		add("SMTP sender must be a plain email address")
	}
	if strings.ContainsAny(c.FromName, "\r\n") || utf8.RuneCountInString(c.FromName) > 128 {
		add("SMTP sender name is invalid")
	}
	if strings.ContainsAny(c.Username, "\r\n") || strings.ContainsAny(c.Password, "\r\n") {
		add("SMTP credentials must not contain line breaks")
	}
	if len(c.Username) > 256 {
		add("SMTP username is too long (at most 256 bytes)")
	}
	if c.Security == SecurityNone && c.Host != "" && !IsLoopback(c.Host) {
		add("unencrypted SMTP (security none) is only allowed to localhost; use starttls or tls")
	}
	if (c.Host == "") != (c.From == "") {
		add("SMTP host and sender address must both be set (or both be empty to disable email)")
	}
	if c.Timeout <= 0 {
		c.Timeout = 30 * time.Second
	}
	return errors.Join(errs...)
}

// Message is a plain-text email to a single recipient.
type Message struct {
	To      string
	ToName  string
	Subject string
	Body    string
}

// ErrNotConfigured is returned when email is disabled.
var ErrNotConfigured = errors.New("mail: SMTP is not configured")

// Build renders the RFC 5322 message.
func Build(cfg Config, m Message, now time.Time) ([]byte, error) {
	if !ValidAddress(cfg.From) {
		return nil, errors.New("mail: invalid sender address")
	}
	if !ValidAddress(m.To) {
		return nil, errors.New("mail: invalid recipient address")
	}
	for _, v := range []string{m.Subject, m.ToName, cfg.FromName} {
		if strings.ContainsAny(v, "\r\n") || !utf8.ValidString(v) {
			return nil, errors.New("mail: header values must be single-line UTF-8")
		}
	}
	if !utf8.ValidString(m.Body) {
		return nil, errors.New("mail: body must be UTF-8")
	}
	sender := sendable(cfg.From)
	from := (&mail.Address{Name: cfg.FromName, Address: sender}).String()
	to := (&mail.Address{Name: m.ToName, Address: sendable(m.To)}).String()
	_, domain, _ := strings.Cut(sender, "@")

	var b bytes.Buffer
	h := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	h("From", from)
	h("To", to)
	h("Subject", mime.QEncoding.Encode("utf-8", m.Subject))
	h("Date", now.UTC().Format(time.RFC1123Z))
	h("Message-ID", "<"+secure.RandomToken(18)+"@"+domain+">")
	h("MIME-Version", "1.0")
	h("Content-Type", "text/plain; charset=utf-8")
	h("Content-Transfer-Encoding", "quoted-printable")
	h("Auto-Submitted", "auto-generated")
	h("X-Auto-Response-Suppress", "All")
	b.WriteString("\r\n")
	body := strings.ReplaceAll(strings.ReplaceAll(m.Body, "\r\n", "\n"), "\r", "\n")
	qp := quotedprintable.NewWriter(&b)
	if _, err := qp.Write([]byte(strings.ReplaceAll(body, "\n", "\r\n"))); err != nil {
		return nil, err
	}
	if err := qp.Close(); err != nil {
		return nil, err
	}
	b.WriteString("\r\n")
	return b.Bytes(), nil
}

// Sender delivers a message.
type Sender interface {
	Send(ctx context.Context, cfg Config, m Message) error
}

// SMTP sends mail with an SMTP client.
type SMTP struct{}

// Send delivers m through the server in cfg.
func (SMTP) Send(ctx context.Context, cfg Config, m Message) error {
	return shorten(send(ctx, cfg, m))
}

const (
	// maxAnswers bounds what a server sends in one conversation, with what
	// TLS needs: its answers are kept in memory until they end.
	maxAnswers = 256 << 10
	// maxError bounds the text of an error, which can be an answer.
	maxError = 500
)

// limitedConn is a connection that ends when the other side sent n bytes.
type limitedConn struct {
	net.Conn
	n int
}

func (c *limitedConn) Read(b []byte) (int, error) {
	if c.n <= 0 {
		return 0, errors.New("the server's answers are too long")
	}
	n, err := c.Conn.Read(b[:min(len(b), c.n)])
	c.n -= n
	return n, err
}

// shortError is an error whose text was cut.
type shortError struct {
	text string
	err  error
}

func (e *shortError) Error() string { return e.text }
func (e *shortError) Unwrap() error { return e.err }

func shorten(err error) error {
	if err == nil || len(err.Error()) <= maxError {
		return err
	}
	return &shortError{strings.ToValidUTF8(err.Error()[:maxError], "") + " [cut]", err}
}

func send(ctx context.Context, cfg Config, m Message) error {
	if !cfg.Enabled() {
		return ErrNotConfigured
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	msg, err := Build(cfg, m, time.Now())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	d := net.Dialer{Timeout: min(cfg.Timeout, 15*time.Second)}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("mail: connect %s: %w", addr, err)
	}
	defer raw.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	// Abort a stalled conversation when the context ends.
	stop := context.AfterFunc(ctx, func() { _ = raw.SetDeadline(time.Now()) })
	defer stop()
	var conn net.Conn = &limitedConn{raw, maxAnswers} // below TLS, which net/smtp looks for

	tlsCfg := &tls.Config{ServerName: cfg.Host, MinVersion: tls.VersionTLS12, RootCAs: cfg.RootCAs}
	if cfg.Security == SecurityTLS {
		tc := tls.Client(conn, tlsCfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			return fmt.Errorf("mail: TLS handshake with %s: %w", addr, err)
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		return fmt.Errorf("mail: %w", err)
	}
	defer c.Close()
	if err := c.Hello(heloName()); err != nil {
		return fmt.Errorf("mail: HELO: %w", err)
	}
	if cfg.Security == SecurityStartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("mail: server does not offer STARTTLS; refusing to send in plain text")
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("mail: STARTTLS: %w", err)
		}
	}
	if cfg.Username != "" {
		ok, params := c.Extension("AUTH")
		if !ok {
			return errors.New("mail: server does not support authentication")
		}
		var a smtp.Auth
		mechs := strings.Fields(strings.ToUpper(params))
		switch {
		case containsStr(mechs, "PLAIN"):
			a = smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)
		case containsStr(mechs, "LOGIN"):
			a = &loginAuth{user: cfg.Username, pass: cfg.Password, host: cfg.Host}
		default:
			return fmt.Errorf("mail: no supported authentication mechanism (server offers %q)", params)
		}
		if err := c.Auth(a); err != nil {
			return fmt.Errorf("mail: authentication failed: %w", err)
		}
	}
	if err := c.Mail(sendable(cfg.From)); err != nil {
		return fmt.Errorf("mail: MAIL FROM: %w", err)
	}
	if err := c.Rcpt(sendable(m.To)); err != nil {
		return fmt.Errorf("mail: RCPT TO: %w", err)
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("mail: DATA: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		return fmt.Errorf("mail: write: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("mail: send: %w", err)
	}
	_ = c.Quit()
	return nil
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func heloName() string {
	h, err := os.Hostname()
	if err != nil || !ValidHost(h) {
		return "localhost"
	}
	return h
}

// loginAuth implements the LOGIN mechanism (used by some providers that do
// not offer PLAIN). Like smtp.PlainAuth it refuses to send credentials over
// an unencrypted connection to a remote host.
type loginAuth struct {
	user, pass, host string
	step             int
}

func (a *loginAuth) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if !server.TLS && !IsLoopback(server.Name) {
		return "", nil, errors.New("unencrypted connection")
	}
	if server.Name != a.host {
		return "", nil, errors.New("wrong host name")
	}
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	a.step++
	switch a.step {
	case 1:
		return []byte(a.user), nil
	case 2:
		return []byte(a.pass), nil
	}
	return nil, errors.New("unexpected LOGIN challenge")
}

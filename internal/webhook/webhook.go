// Package webhook sends short messages to web services: as signed JSON, or
// as Slack and Microsoft Teams expect them.
//
// The address comes from an administrator, but the request is made by the
// server, from inside its network. So it goes only to public addresses,
// checked when the connection is made and not when the name is entered: a
// name can be made to point elsewhere later. Redirects are not followed, no
// proxy is used, and nothing of the answer but its status is shown.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Formats of the messages.
const (
	FormatJSON  = "json"
	FormatSlack = "slack"
	FormatTeams = "teams"
)

// Formats are the valid formats.
var Formats = []string{FormatJSON, FormatSlack, FormatTeams}

const (
	// MaxURL is the longest address accepted.
	MaxURL       = 2048
	secretPrefix = "whsec_"
	secretBytes  = 32
	timeout      = 15 * time.Second
)

// Message is what a webhook says. The receiver of FormatJSON gets all of
// it, those of the others the text.
type Message struct {
	ID     string    `json:"id"` // the same when it is sent again
	Type   string    `json:"type"`
	Time   time.Time `json:"timestamp"`
	Server string    `json:"server,omitempty"` // the address of this server's web UI
	Text   string    `json:"text"`
	Data   any       `json:"data,omitempty"`
}

var (
	// ErrURL is returned for an address that is not valid. It does not say
	// more: the address is a secret.
	ErrURL = errors.New("the webhook address is not a valid https:// address")
	// ErrNotAllowed is returned for an address that is not Allowed.
	ErrNotAllowed = errors.New("the address is not a public one")
)

// ParseURL checks the address of a webhook: https, with a host and no user
// name. An IP address must be one that is Allowed; what a name stands for
// is checked when a message is sent.
func ParseURL(raw string, private bool) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if len(raw) > MaxURL {
		return nil, ErrURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.Opaque != "" || u.User != nil {
		return nil, ErrURL
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return nil, ErrURL
		}
	}
	if a, err := netip.ParseAddr(u.Hostname()); err == nil && !Allowed(a, private) {
		return nil, ErrNotAllowed
	}
	u.Fragment, u.RawFragment = "", ""
	return u, nil
}

// NewSecret returns a new secret to sign messages with.
func NewSecret() string {
	b := make([]byte, secretBytes)
	_, _ = rand.Read(b) // never fails
	return secretPrefix + base64.StdEncoding.EncodeToString(b)
}

// Sign returns the signature of a message by the Standard Webhooks
// specification (standardwebhooks.com).
func Sign(secret, id string, at time.Time, body []byte) (string, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, secretPrefix))
	if err != nil || len(key) < 24 {
		return "", errors.New("webhook: invalid secret")
	}
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "%s.%d.", id, at.Unix())
	m.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(m.Sum(nil)), nil
}

// Body returns the body of m in format.
func Body(format string, m Message) ([]byte, error) {
	switch format {
	case FormatJSON:
		return json.Marshal(m)
	case FormatSlack:
		// Escaped, a name cannot become a link or a mention.
		text := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(m.Text)
		return json.Marshal(map[string]string{"text": text})
	case FormatTeams:
		// Text runs are plain text, where a text block takes Markdown.
		type obj = map[string]any
		var lines []any
		for _, l := range strings.Split(m.Text, "\n") {
			lines = append(lines, obj{"type": "RichTextBlock", "inlines": []any{obj{"type": "TextRun", "text": l}}})
		}
		return json.Marshal(obj{"type": "message", "attachments": []any{obj{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content":     obj{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": lines},
		}}})
	}
	return nil, fmt.Errorf("webhook: unknown format %q", format)
}

// special are addresses that are neither public nor private networks.
var special = prefixes("0.0.0.0/8", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
	"100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16", "64:ff9b:1::/48", "fec0::/10",
	"fd00:ec2::/32") // the metadata service of AWS

var (
	shared = prefixes("100.64.0.0/10")
	nat64  = netip.MustParsePrefix("64:ff9b::/96")
)

func prefixes(list ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func in(list []netip.Prefix, a netip.Addr) bool {
	for _, p := range list {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Allowed reports whether a webhook may go to the address a: a public one,
// or with private also one of a private network. This host itself, its link
// (where clouds have their metadata service) and multicast are never.
func Allowed(a netip.Addr, private bool) bool {
	a = a.Unmap()
	if a.Zone() != "" {
		return false
	}
	if nat64.Contains(a) { // an IPv4 address behind a translator
		b := a.As16()
		return Allowed(netip.AddrFrom4([4]byte(b[12:])), private)
	}
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || in(special, a) {
		return false
	}
	if a.IsPrivate() || in(shared, a) {
		return private
	}
	return true
}

// Sender sends webhooks.
type Sender struct {
	client *http.Client
}

// NewSender returns a Sender. With private it also sends to private
// networks.
func NewSender(private bool) *Sender {
	return newSender(func(a netip.Addr) bool { return Allowed(a, private) }, nil)
}

// NewTestSender returns a Sender for tests: it sends to any address, also
// of this host, and trusts what tc does.
func NewTestSender(tc *tls.Config) *Sender {
	return newSender(func(netip.Addr) bool { return true }, tc)
}

func newSender(allowed func(netip.Addr) bool, tc *tls.Config) *Sender {
	d := &net.Dialer{
		Timeout: timeout,
		// Called with the address that is about to be connected to, after
		// the name was resolved.
		ControlContext: func(_ context.Context, network, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !strings.HasPrefix(network, "tcp") || !allowed(ap.Addr()) {
				return ErrNotAllowed
			}
			return nil
		},
	}
	if tc == nil {
		tc = &tls.Config{}
	}
	tc.MinVersion = tls.VersionTLS12
	return &Sender{client: &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: nil, DialContext: d.DialContext, TLSClientConfig: tc, ForceAttemptHTTP2: true, DisableKeepAlives: true,
			TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout, MaxResponseHeaderBytes: 64 << 10,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// Send posts m to the address raw in format; with FormatJSON it is signed
// with secret. An error never contains the address, which is a secret of
// its own with Slack and Teams.
func (s *Sender) Send(ctx context.Context, raw, format, secret string, m Message) error {
	u, err := ParseURL(raw, true)
	if err != nil {
		return err
	}
	body, err := Body(format, m)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return ErrURL
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "wireguard-simpleUI")
	if format == FormatJSON {
		now := time.Now()
		sig, err := Sign(secret, m.ID, now, body)
		if err != nil {
			return err
		}
		req.Header.Set("Webhook-Id", m.ID)
		req.Header.Set("Webhook-Timestamp", strconv.FormatInt(now.Unix(), 10))
		req.Header.Set("Webhook-Signature", sig)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return reason(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the service answered with status %d", resp.StatusCode)
	}
	return nil
}

// reason returns the cause of a failed request, without the address that
// url.Error repeats.
func reason(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var dns *net.DNSError
	switch {
	case errors.Is(err, ErrNotAllowed):
		return ErrNotAllowed
	case errors.Is(err, context.DeadlineExceeded) || isTimeout(err):
		return errors.New("the service did not answer in time")
	case errors.As(err, &dns):
		return errors.New("the name of the service cannot be resolved")
	}
	return err
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

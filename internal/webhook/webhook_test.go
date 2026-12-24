package webhook

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestAllowed(t *testing.T) {
	for _, x := range []struct {
		addr            string
		public, private bool
	}{
		{"1.1.1.1", true, true}, {"2606:4700:4700::1111", true, true}, {"::ffff:1.1.1.1", true, true}, {"64:ff9b::101:101", true, true},
		{"10.0.0.1", false, true}, {"172.16.5.4", false, true}, {"192.168.1.1", false, true}, {"100.64.0.1", false, true}, {"fd12::1", false, true},
		{"::ffff:10.0.0.1", false, true}, {"64:ff9b::a00:1", false, true},
		{"127.0.0.1", false, false}, {"127.8.9.1", false, false}, {"::1", false, false}, {"::ffff:127.0.0.1", false, false}, {"64:ff9b::7f00:1", false, false},
		{"0.0.0.0", false, false}, {"0.1.2.3", false, false}, {"::", false, false}, {"169.254.169.254", false, false}, {"::ffff:169.254.169.254", false, false},
		{"64:ff9b::a9fe:a9fe", false, false}, {"fd00:ec2::254", false, false}, {"fe80::1", false, false}, {"fe80::1%eth0", false, false}, {"1.1.1.1%x", false, false},
		{"224.0.0.1", false, false}, {"ff02::1", false, false}, {"255.255.255.255", false, false}, {"2002:7f00:1::", false, false}, {"2001:0:1::", false, false},
		{"198.18.0.1", false, false}, {"192.0.0.192", false, false}, {"fec0::1", false, false},
		{"::127.0.0.1", false, false}, {"4000::1", false, false}, {"100::1", false, false}, {"64:ff9b:1::1", false, false}, {"5f00::1", false, false},
		{"100.100.100.200", false, false}, {"168.63.129.16", false, false},
		{"fd20:ce::254", false, false}, {"fd00:c1::a9fe:a9fe", false, false}, {"fd00:42::42", false, false}, {"fd20:ce::1", false, true},
	} {
		a, err := netip.ParseAddr(x.addr)
		if err != nil {
			continue // "1.1.1.1%x"
		}
		if Allowed(a, false) != x.public || Allowed(a, true) != x.private {
			t.Errorf("%s: public %t, private %t", x.addr, Allowed(a, false), Allowed(a, true))
		}
	}
	if Allowed(netip.Addr{}, true) {
		t.Error("the zero address")
	}
}

func TestParseURL(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://hooks.slack.com/services/T0/B0/x": true, " https://example.com:8443/a?b=c#frag ": true, "https://192.168.1.4/x": true,
		"http://example.com/": false, "https://": false, "https:///x": false, "https:example.com": false, "ftp://example.com": false, "": false,
		"https://user@example.com/": false, "https://u:p@example.com/": false, "https://example.com:0/": false, "https://example.com:99999/": false,
		"https://127.0.0.1/": false, "https://[::1]/": false, "https://169.254.169.254/latest": false, "https://ex ample.com/": false, "https://example.com/" + strings.Repeat("a", MaxURL): false,
		"https://secret.example/%zz": false, "https://" + strings.Repeat("a.", 127) + "a/": true, "https://" + strings.Repeat("a.", 127) + "a:443/": false,
	} {
		u, err := ParseURL(raw, true)
		if (err == nil) != ok {
			t.Errorf("%.60q: %v", raw, err)
		}
		if err != nil && strings.Contains(err.Error(), "secret") {
			t.Errorf("the error has the address: %v", err)
		}
		if err == nil && u.Fragment != "" {
			t.Errorf("%s keeps the fragment", raw)
		}
	}
}

func TestParseURLPrivate(t *testing.T) {
	if _, err := ParseURL("https://192.168.1.4/x", false); err == nil {
		t.Error("a private address")
	}
}

// TestSign uses the example of the specification.
func TestSign(t *testing.T) {
	at := time.Unix(1614265330, 0)
	got, err := Sign("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", "msg_p5jXN8AQM9LWM0D4loKWxJek", at, []byte(`{"test": 2432232314}`))
	if err != nil || got != "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=" {
		t.Error(got, err)
	}
	for _, s := range []string{"", "whsec_", "whsec_AAAA", "whsec_!"} {
		if _, err := Sign(s, "x", at, nil); err == nil {
			t.Errorf("signed with %q", s)
		}
	}
	a, b := NewSecret(), NewSecret()
	if a == b || len(a) != len(secretPrefix)+44 {
		t.Error(a, b)
	}
}

// server is a webhook receiver on this host, and a sender that may reach it.
func server(t *testing.T, h http.HandlerFunc) (*httptest.Server, *Sender) {
	t.Helper()
	ts := httptest.NewTLSServer(h)
	t.Cleanup(ts.Close)
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	s := newSender(func(netip.Addr) bool { return true }, &tls.Config{RootCAs: pool, ServerName: "example.com"})
	return ts, s
}

// on is the address of ts under a name that ParseURL accepts.
func on(ts *httptest.Server, path string) string {
	return strings.Replace(ts.URL, "127.0.0.1", "localhost", 1) + path
}

func TestSend(t *testing.T) {
	var body string
	var head http.Header
	status, followed := http.StatusOK, false
	ts, s := server(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/followed" {
			followed = true
			return
		}
		b, _ := io.ReadAll(r.Body)
		body, head = string(b), r.Header
		if status == http.StatusFound || status == http.StatusTemporaryRedirect {
			w.Header().Set("Location", "/followed")
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "internal details")
	})
	ctx := context.Background()
	m := Message{ID: "abc", Type: "alert.raised", Time: time.Unix(1_800_000_000, 0).UTC(), Server: "https://vpn.example.com", Text: "<!channel> [x](https://evil.example) *&*\nsecond line", Data: map[string]string{"kind": "test"}}
	secret := NewSecret()
	if err := s.Send(ctx, on(ts, "/x?token=1"), FormatJSON, secret, m); err != nil {
		t.Fatal(err)
	}
	var got Message
	if err := json.Unmarshal([]byte(body), &got); err != nil || got.ID != "abc" || got.Text != m.Text || !got.Time.Equal(m.Time) {
		t.Error(body, err)
	}
	var sec int64
	if err := json.Unmarshal([]byte(head.Get("Webhook-Timestamp")), &sec); err != nil {
		t.Error(err)
	}
	if want, _ := Sign(secret, "abc", time.Unix(sec, 0), []byte(body)); head.Get("Webhook-Signature") != want || head.Get("Webhook-Id") != "abc" {
		t.Error(head)
	}
	if err := s.Send(ctx, on(ts, "/"), FormatSlack, "", m); err != nil || !strings.Contains(body, `!channel`) || strings.Contains(body, `<!channel>`) || strings.Contains(body, `\u003c`) || head.Get("Webhook-Signature") != "" {
		t.Error(body, err)
	}
	if err := s.Send(ctx, on(ts, "/"), FormatTeams, "", m); err != nil || !strings.Contains(body, `"RichTextBlock"`) || strings.Contains(body, `"TextBlock"`) || !strings.Contains(body, `"second line"`) {
		t.Error(body, err)
	}
	if err := s.Send(ctx, on(ts, "/"), "xml", "", m); err == nil {
		t.Error("unknown format sent")
	}
	if err := s.Send(ctx, on(ts, "/"), FormatJSON, "", m); err == nil {
		t.Error("sent unsigned")
	}
	for _, status = range []int{302, 307, 400, 404, 500} {
		err := s.Send(ctx, on(ts, "/secret-token"), FormatSlack, "", m)
		if err == nil || strings.Contains(err.Error(), "secret-token") || strings.Contains(err.Error(), "internal") {
			t.Errorf("%d: %v", status, err)
		}
	}
	if followed {
		t.Error("followed a redirect")
	}
}

// Names that lead to this host or a private network are refused when the
// connection is made, whatever a proxy setting says, and no error tells the
// address.
func TestSendRefusesInternal(t *testing.T) {
	reached := false
	ts, _ := server(t, func(http.ResponseWriter, *http.Request) { reached = true })
	t.Setenv("HTTPS_PROXY", ts.URL)
	for _, private := range []bool{false, true} {
		err := NewSender(private).Send(context.Background(), on(ts, "/secret-token"), FormatSlack, "", Message{Text: "x"})
		if err == nil || !strings.Contains(err.Error(), "not a public") || strings.Contains(err.Error(), "secret") {
			t.Errorf("private %t: %v", private, err)
		}
	}
	if reached {
		t.Error("reached this host")
	}
	err := NewSender(false).Send(context.Background(), "https://secret-token.invalid/x", FormatSlack, "", Message{Text: "x"})
	if err == nil || strings.Contains(err.Error(), "secret-token") {
		t.Error(err)
	}
}

// What a service answers is not repeated, but for its status.
func TestSendErrors(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ts, s := server(t, func(w http.ResponseWriter, _ *http.Request) {
		c, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = c.Write([]byte("HTTP/1.1 secret=hunter2 x\r\n\r\n"))
		_ = c.Close()
	})
	closed := "https://" + ln.Addr().String() + "/"
	_ = ln.Close()
	any := newSender(func(netip.Addr) bool { return true }, nil)
	for _, x := range []struct {
		s         *Sender
		url, want string
	}{
		{s, on(ts, "/"), "did not answer as a web service"},
		{any, on(ts, "/"), "certificate of the service is not valid"},
	} {
		if err := x.s.Send(context.Background(), x.url, FormatSlack, "", Message{Text: "x"}); err == nil || !strings.Contains(err.Error(), x.want) || strings.Contains(err.Error(), "hunter2") || strings.Contains(err.Error(), "example.com") {
			t.Errorf("%v, want %s", err, x.want)
		}
	}
	if err := reason(&url.Error{Op: "Post", URL: closed, Err: &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}}); err.Error() != "the service refused the connection" {
		t.Error(err)
	}
}

// A certificate that does not match is refused.
func TestSendVerifiesCertificate(t *testing.T) {
	ts, _ := server(t, func(http.ResponseWriter, *http.Request) { t.Error("reached") })
	ts.Config.ErrorLog = nil
	s := newSender(func(netip.Addr) bool { return true }, nil)
	if err := s.Send(context.Background(), on(ts, "/"), FormatSlack, "", Message{Text: "x"}); err == nil {
		t.Error("sent to an unverified server")
	}
}

// The addresses of this host are known, whatever they are.
func TestOwn(t *testing.T) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range addrs {
		p := netip.MustParsePrefix(i.String())
		if !own(p.Addr()) || (p.Addr().Is4() && !own(netip.AddrFrom16(p.Addr().As16()))) {
			t.Errorf("%s is not known as one of this host", p.Addr())
		}
	}
	if len(addrs) == 0 || own(netip.MustParseAddr("192.0.2.1")) {
		t.Errorf("%d addresses; another host's counts as one", len(addrs))
	}
	mine := func(a netip.Addr) bool { return a == netip.MustParseAddr("9.9.9.9") }
	for addr, want := range map[string][2]bool{"9.9.9.9": {false, true}, "8.8.8.8": {true, true}, "10.0.0.1": {false, true}, "127.0.0.1": {false, false}} {
		for i, private := range []bool{false, true} {
			if got := mayGo(netip.MustParseAddr(addr), private, mine); got != want[i] {
				t.Errorf("%s, private %t: %t", addr, private, got)
			}
		}
	}
}

// This host's own address is refused in each of its forms.
func TestOwnAddressForms(t *testing.T) {
	own := func(a netip.Addr) bool { return a.Unmap() == netip.MustParseAddr("9.9.9.9") }
	for _, s := range []string{"9.9.9.9", "::ffff:9.9.9.9", "64:ff9b::9.9.9.9"} {
		if mayGo(netip.MustParseAddr(s), false, own) {
			t.Errorf("%s is allowed", s)
		}
		if !mayGo(netip.MustParseAddr(s), true, own) {
			t.Errorf("%s is refused although private addresses are allowed", s)
		}
	}
	for _, s := range []string{"9.9.9.10", "::ffff:9.9.9.10", "64:ff9b::9.9.9.10"} {
		if !mayGo(netip.MustParseAddr(s), false, own) {
			t.Errorf("%s is refused", s)
		}
	}
}

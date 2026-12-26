package mail

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
)

func TestHideAddresses(t *testing.T) {
	for in, want := range map[string]string{
		"":                     "",
		"@":                    "@",
		"a@b":                  "a***@b",
		"jo.doe@example.com":   "j***@example.com",
		"JO+vpn@example.com.":  "J***@example.com.",
		"ölaf@bücher.example":  "ö***@bücher.example",
		"o'neil@localhost":     "o***@localhost",
		"jo@[192.0.2.1]":       "j***@[192.0.2.1]",
		"j***@example.com":     "j***@example.com",
		"a@x.example,b@y.test": "a***@x.example,b***@y.test",
		"two@at@signs.example": "t***@at***@signs.example",
		`login "jo doe"@example.com or "x" and "a\"b"@y`:              `login "***"@example.com or "x" and "a\"***"@y`,
		`550 "5.1.1 <jo.doe@xn--bcher-kva.example>: no such mailbox"`: `550 "5.1.1 <j***@xn--bcher-kva.example>: no such mailbox"`,
		"Duplicate entry 'jo.doe@example.com' for key 'email'":        "Duplicate entry '***@example.com' for key 'email'",
		"no account for jo.doe@example.com (jo.doe@example.com)":      "no account for j***@example.com (j***@example.com)",
		"/users/jo.doe@example.com/edit":                              "/users/j***@example.com/edit",
		"postgres://wgsui:secret@db.example/wgsui":                    "postgres://wgsui:s***@db.example/wgsui",
		"listen unix @abstract/name: 3 @ 4":                           "listen unix @abstract/name: 3 @ 4",
		"fe80::1%eth0":                                                "fe80::1%eth0",
	} {
		if got := HideAddresses(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// Whatever is logged, and however, has no address; the rest is as it was.
func TestHideInLog(t *testing.T) {
	const to = "jo.doe@example.com"
	var log bytes.Buffer
	l := slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{ReplaceAttr: HideInLog}))
	l.With("user", to).WithGroup("g").Info("about "+to, "err", fmt.Errorf("sending: %w", errors.New("550 <"+to+">")),
		"list", []string{"x", to}, slog.Group("in", "to", to), "msg2", struct{ To string }{to})
	if s := log.String(); strings.Contains(s, "jo.doe") || strings.Count(s, "***@example.com") != 6 {
		t.Error(s)
	}
	log.Reset()
	l.Info("x", "n", 5, "ip", netip.MustParseAddr("fe80::1%eth0"), "none", nil, "err", error(nil), "ok", true, "list", []string{"a", "b"}, "stack", "chi@v5.2.1/mux.go")
	var plain bytes.Buffer
	slog.New(slog.NewTextHandler(&plain, nil)).Info("x", "n", 5, "ip", netip.MustParseAddr("fe80::1%eth0"), "none", nil, "err", error(nil), "ok", true, "list", []string{"a", "b"}, "stack", "chi@v5.2.1/mux.go")
	rest := func(b bytes.Buffer) string { _, s, _ := strings.Cut(b.String(), " "); return s }
	if rest(log) != rest(plain) || log.Len() == 0 {
		t.Errorf("%s, not %s", rest(log), rest(plain))
	}
}

// The server is given an international address in A-labels, and repeats that.
// An address can have slashes.
func TestInternationalAddressNotInLog(t *testing.T) {
	var log bytes.Buffer
	for _, to := range []string{"jo.doe@bücher.example", "/g=jo.doe/@example.com"} {
		rec := &Recorder{Err: errors.New("550 5.1.1 <" + sendable(to) + ">: no such mailbox")}
		m := NewMailer(func(context.Context) (Config, error) {
			return Config{Host: "mail.example.com", From: "vpn@example.com"}, nil
		}, rec, slog.New(slog.NewTextHandler(&log, nil)))
		if err := m.deliver(t.Context(), Message{To: to, Subject: "x"}); err == nil {
			t.Error("no error")
		}
	}
	if s := log.String(); strings.Contains(s, "jo.doe") {
		t.Error(s)
	}
}

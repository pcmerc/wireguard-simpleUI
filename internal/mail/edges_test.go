package mail

import (
	"context"
	"errors"
	"net/smtp"
	"strings"
	"testing"
	"time"
)

// A message is only built from what fits in its headers, and only sent when
// email is set up.
func TestBuildRefuses(t *testing.T) {
	cfg := Config{Host: "localhost", From: "vpn@example.com", Security: SecurityNone}
	good := Message{To: "a@example.com", Subject: "s", Body: "b"}
	for what, change := range map[string]func(*Config, *Message){
		"from": func(c *Config, _ *Message) { c.From = "x" }, "to": func(_ *Config, m *Message) { m.To = "A <a@example.com>" },
		"two": func(_ *Config, m *Message) { m.To = "a@example.com, b@example.com" }, "long": func(_ *Config, m *Message) { m.To = strings.Repeat("a", 250) + "@example.com" },
		"subject": func(_ *Config, m *Message) { m.Subject = "a\r\nBcc: b@example.com" }, "name": func(_ *Config, m *Message) { m.ToName = "a\nb" },
		"utf-8": func(_ *Config, m *Message) { m.Subject = "\xff" }, "body": func(_ *Config, m *Message) { m.Body = "\xff" },
		"from name": func(c *Config, _ *Message) { c.FromName = "a\rb" },
	} {
		c, m := cfg, good
		change(&c, &m)
		if _, err := Build(c, m, time.Now()); err == nil {
			t.Errorf("%s: built", what)
		}
	}
	if err := send(t.Context(), Config{Host: "localhost"}, good); !errors.Is(err, ErrNotConfigured) {
		t.Error(err)
	}
	for what, c := range map[string]Config{
		"port": {Host: "localhost", From: "a@example.com", Port: -1}, "user": {Username: "a\nb"}, "long user": {Username: strings.Repeat("x", 257)},
		"password": {Password: "a\r\nb"}, "name": {FromName: strings.Repeat("x", 129)}, "clear": {Host: "mail.example.com", From: "a@example.com", Security: SecurityNone},
	} {
		if c.Validate() == nil {
			t.Errorf("%s: accepted", what)
		}
	}
}

// A password goes to its own server only, and to another host only encrypted.
func TestLoginOnlyToItsServer(t *testing.T) {
	a := &loginAuth{user: "u", pass: "p", host: "mail.example.com"}
	for _, c := range []struct {
		s  smtp.ServerInfo
		ok bool
	}{{smtp.ServerInfo{Name: "mail.example.com", TLS: true}, true}, {smtp.ServerInfo{Name: "mail.example.com"}, false}, {smtp.ServerInfo{Name: "other.example.com", TLS: true}, false}} {
		if _, _, err := a.Start(&c.s); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
	if _, _, err := (&loginAuth{host: "localhost"}).Start(&smtp.ServerInfo{Name: "localhost"}); err != nil {
		t.Error(err)
	}
}

// failFirst fails for the first n messages.
type failFirst struct {
	n    int
	sent int
}

func (f *failFirst) Send(context.Context, Config, Message) error {
	if f.n--; f.n >= 0 {
		return errors.New("421 try again later")
	}
	f.sent++
	return nil
}

// An email that could not be sent at first is sent once, not again at every
// later try.
func TestRetryEndsWithSuccess(t *testing.T) {
	for fails, want := range map[int]int{0: 1, 2: 1, 3: 0} {
		f := &failFirst{n: fails}
		m := NewMailer(func(context.Context) (Config, error) {
			return Config{Host: "mail.example.com", From: "vpn@example.com"}, nil
		}, f, nil)
		m.retries = []time.Duration{0, 0, 0}
		m.retry(t.Context(), t.Context(), Message{To: "a@example.com"})
		if f.sent != want {
			t.Errorf("after %d failures: sent %d times", fails, f.sent)
		}
	}
}

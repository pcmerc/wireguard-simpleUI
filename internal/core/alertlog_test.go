package core

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// smtpRefusing is a mail server that knows no mailbox and says so with the
// address, as mail servers do.
func smtpRefusing(t *testing.T) (port int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				fmt.Fprint(c, "220 mail.example.test\r\n")
				for in := bufio.NewScanner(c); in.Scan(); {
					switch line := in.Text(); {
					case strings.HasPrefix(line, "RCPT TO:"):
						fmt.Fprintf(c, "550 5.1.1 %s: Recipient address rejected: User unknown\r\n", strings.Fields(line)[1][len("TO:"):])
					case line == "QUIT":
						fmt.Fprint(c, "221 bye\r\n")
						return
					default:
						fmt.Fprint(c, "250 ok\r\n")
					}
				}
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// The log hides the address of an alert channel, also when the mail server
// repeats it.
func TestAlertAddressNotInLog(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := alertService(t)
	var log bytes.Buffer
	svc.Log = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{ReplaceAttr: mail.HideInLog}))
	port := smtpRefusing(t)
	svc.Mailer = mail.NewMailer(func(context.Context) (mail.Config, error) {
		return mail.Config{Host: "127.0.0.1", Port: port, Security: mail.SecurityNone, From: "vpn@example.com"}, nil
	}, mail.SMTP{}, svc.Log)
	mkChannel(t, svc, ChannelInput{Format: store.AlertEmail, Target: "jo.doe@example.com"})
	if _, err := svc.Store.RaiseAlert(ctx, &store.Alert{Kind: AlertNotApplied, Subject: "a", Name: "a", RaisedAt: time.Now().Unix()}); err != nil {
		t.Fatal(err)
	}
	if err := svc.deliverAlerts(ctx); err != nil {
		t.Fatal(err)
	}
	if s := log.String(); !strings.Contains(s, "550") || strings.Contains(s, "jo.doe") {
		t.Error(s)
	}
}

// Nobody is told that access ends soon that has ended: a client is cut off
// while the account of its owner is disabled.
func TestNoExpiryWarningForCutOff(t *testing.T) {
	ctx := context.Background()
	svc, rec := mailService(t)
	u := &store.User{Username: "u", Role: "user", PasswordHash: "x"}
	if err := svc.Store.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	c := &store.Client{Name: "phone", PublicKey: "pub", Enabled: true, OwnerID: u.ID, Email: "own@example.test", Addresses: []string{"10.8.0.9/32"}, ExpiresAt: time.Now().Add(24 * time.Hour).Unix()}
	if err := svc.Store.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	setDisabled(t, svc, u, true)
	svc.expiryWarnings(ctx)
	time.Sleep(200 * time.Millisecond)
	if m := rec.Messages(); len(m) != 0 {
		t.Errorf("%s: %s", m[0].To, m[0].Subject)
	}
}

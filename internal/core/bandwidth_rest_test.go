package core

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/i18n"
	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
	assets "github.com/pcmerc/wireguard-simpleui/web"
)

// mainWithMail is a server that applies its snapshots, and sends email.
func mainWithMail(t *testing.T) (*Service, *mail.Recorder) {
	t.Helper()
	svc := mainService(t)
	bundle, err := i18n.Load(assets.FS, "locales")
	if err != nil {
		t.Fatal(err)
	}
	rec := &mail.Recorder{}
	svc.I18n, svc.Cfg.BaseURL = bundle, "https://vpn.example.test"
	svc.Mailer = mail.NewMailer(svc.MailConfig, rec, slog.New(slog.DiscardHandler))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go svc.Mailer.Run(ctx)
	if _, _, err := svc.UpdateSettings(ctx, func(s *Settings) error {
		return svc.SetSMTP(s, SMTPSettings{Host: "localhost", Security: mail.SecurityNone, From: "vpn@example.test"}, "", false)
	}); err != nil {
		t.Fatal(err)
	}
	return svc, rec
}

// Data that is nearly used up is told as that, and as used up only once it
// is, to the user and in the audit log.
func TestDataNearlyUsedUp(t *testing.T) {
	svc, rec := mainWithMail(t)
	_, _, laptop := handedClient(t, svc)
	storetest.Exec(t, svc.Store, `UPDATE app_users SET email = 'alice@example.test', email_verified = TRUE WHERE username = 'alice'`)
	limitGroup(t, svc, "", store.Bandwidth{}, dataLimit(1000, store.ActionCut, 0))
	limitClient(t, svc, laptop, dataLimit(1000, store.ActionWarn, 0))
	move(t, svc, laptop, 850)
	got := waitMessages(t, rec, 2)
	for i, what := range []string{"client", "user"} {
		if about := []string{"laptop", "alice"}[i]; !strings.Contains(got[i].Subject, about) || !strings.Contains(got[i].Subject, "nearly used up") || !strings.Contains(got[i].Body, "850 B") {
			t.Errorf("%s: %s\n%s", what, got[i].Subject, got[i].Body)
		}
		if log := auditOf(t, svc, what+".data_used"); len(log) != 0 {
			t.Errorf("%s: logged as used up: %q", what, log)
		}
	}
	if snap := svc.applied; snap == nil || len(snap.unlocked.over) != 0 {
		t.Error("limited before the data is used up")
	}
	move(t, svc, laptop, 150)
	got = waitMessages(t, rec, 4)[2:]
	for i, what := range []string{"client", "user"} {
		if strings.Contains(got[i].Subject, "nearly") || !strings.Contains(got[i].Subject, "used up") {
			t.Errorf("%s: %s", what, got[i].Subject)
		}
		if log := auditOf(t, svc, what+".data_used"); len(log) != 1 {
			t.Errorf("%s: logged %q", what, log)
		}
	}
	if log := auditOf(t, svc, "user.data_used"); !strings.Contains(log[0], `; bytes by client: "laptop" 1000`) {
		t.Errorf("logged %q", log)
	}
	snap := svc.applied
	if err := svc.watchBandwidth(t.Context()); err != nil || svc.applied != snap {
		t.Errorf("a new snapshot, though nothing changed (%v)", err)
	}
}

// Whoever has no address, and a server that has no email, are not tried again
// and again.
func TestDataUsedUpWithoutEmail(t *testing.T) {
	ctx := context.Background()
	for name, off := range map[string]bool{"no address": false, "no email": true} {
		t.Run(name, func(t *testing.T) {
			svc, rec := mainWithMail(t)
			_, _, laptop := handedClient(t, svc)
			if off {
				storetest.Exec(t, svc.Store, `UPDATE app_users SET email = 'alice@example.test', email_verified = TRUE WHERE username = 'alice'`)
				if _, _, err := svc.UpdateSettings(ctx, func(s *Settings) error { return svc.SetSMTP(s, SMTPSettings{}, "", false) }); err != nil {
					t.Fatal(err)
				}
				if cfg, err := svc.MailConfig(ctx); err != nil || cfg.Enabled() {
					t.Fatal("there is email", err)
				}
			}
			var log bytes.Buffer
			svc.Log = slog.New(slog.NewTextHandler(&log, nil))
			limitGroup(t, svc, "", store.Bandwidth{}, dataLimit(1000, store.ActionCut, 0))
			limitClient(t, svc, laptop, dataLimit(1000, store.ActionWarn, 0))
			move(t, svc, laptop, 1000)
			if len(svc.untold) != 0 || strings.Contains(log.String(), "trying again") {
				t.Errorf("tried again: %v\n%s", svc.untold, log.String())
			}
			waitMessages(t, rec, 0)
		})
	}
}

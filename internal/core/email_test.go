package core

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/i18n"
	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/store/storetest"
	assets "github.com/pcmerc/wireguard-simpleui/web"
)

func mailService(t *testing.T) (*Service, *mail.Recorder) {
	t.Helper()
	box, err := secure.NewBox(secure.RandomBytes(secure.MasterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.BaseURL = "https://vpn.example.test"
	bundle, err := i18n.Load(assets.FS, "locales")
	if err != nil {
		t.Fatal(err)
	}
	rec := &mail.Recorder{}
	svc := &Service{Cfg: cfg, Store: storetest.Open(t), Box: box, Log: slog.New(slog.DiscardHandler), I18n: bundle}
	svc.Mailer = mail.NewMailer(svc.MailConfig, rec, svc.Log)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go svc.Mailer.Run(ctx)
	if _, _, err := svc.UpdateSettings(ctx, func(st *Settings) error {
		return svc.SetSMTP(st, SMTPSettings{Host: "localhost", Security: mail.SecurityNone, From: "vpn@example.test"}, "", false)
	}); err != nil {
		t.Fatal(err)
	}
	return svc, rec
}

func waitMessages(t *testing.T, rec *mail.Recorder, n int) []mail.Message {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(rec.Messages()) < n && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // catch extra messages too
	msgs := rec.Messages()
	if len(msgs) != n {
		t.Fatalf("got %d emails, want %d", len(msgs), n)
	}
	return msgs
}

func TestExpiryWarnings(t *testing.T) {
	svc, rec := mailService(t)
	ctx := context.Background()
	owner := &store.User{Username: "owner", Role: "user", Email: "owner@example.test", Language: "de"}
	if err := svc.Store.CreateUser(ctx, owner); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	soon := now.Add(24 * time.Hour).Unix()
	for i, c := range []*store.Client{
		{Name: "owned", OwnerID: owner.ID, Email: "client@example.test", Enabled: true, ExpiresAt: soon},
		{Name: "unowned", Email: "unowned@example.test", Enabled: true, ExpiresAt: soon},
		{Name: "later", Email: "later@example.test", Enabled: true, ExpiresAt: now.Add(30 * 24 * time.Hour).Unix()},
		{Name: "expired", Email: "expired@example.test", Enabled: true, ExpiresAt: now.Add(-time.Hour).Unix()},
		{Name: "disabled", Email: "disabled@example.test", ExpiresAt: soon},
		{Name: "noaddr", Enabled: true, ExpiresAt: soon},
	} {
		c.PublicKey = "pk" + string(rune('a'+i))
		if err := svc.Store.CreateClient(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	svc.expiryWarnings(ctx)
	svc.expiryWarnings(ctx) // each expiry is announced once
	msgs := waitMessages(t, rec, 2)
	got := map[string]mail.Message{}
	for _, m := range msgs {
		got[m.To] = m
	}
	m, ok := got["owner@example.test"]
	if !ok || !strings.Contains(m.Subject, "owned") {
		t.Fatalf("owner not warned: %+v", msgs)
	}
	if !strings.Contains(m.Body, "Hallo") {
		t.Errorf("owner's language not used:\n%s", m.Body)
	}
	if _, ok := got["unowned@example.test"]; !ok {
		t.Fatalf("client address not warned: %+v", msgs)
	}
}

func TestSecurityNoticeAndMask(t *testing.T) {
	svc, rec := mailService(t)
	ctx := context.Background()
	u := &store.User{Username: "alice", Role: "user", Email: "alice@example.test"}
	svc.NotifySecurity(ctx, u, NoticeEmailChanged, "192.0.2.1", MaskEmail("new-address@example.org"))
	m := waitMessages(t, rec, 1)[0]
	if m.To != "alice@example.test" || !strings.Contains(m.Body, "n***@example.org") || strings.Contains(m.Body, "new-address") {
		t.Fatalf("unexpected notice:\n%s", m.Body)
	}
	if !strings.Contains(m.Body, "192.0.2.1") || !strings.Contains(m.Body, "https://vpn.example.test") {
		t.Fatalf("details missing:\n%s", m.Body)
	}
	for in, want := range map[string]string{"a@b.c": "a***@b.c", "nope": "***", "@x.y": "***"} {
		if got := MaskEmail(in); got != want {
			t.Errorf("MaskEmail(%q) = %q, want %q", in, got, want)
		}
	}
}

// Notices that anyone can cause do not use up those of what the owner, or a
// thief who is signed in, does.
func TestNoticesOfLockouts(t *testing.T) {
	svc, rec := mailService(t)
	ctx := context.Background()
	sent := 0
	for _, tc := range []struct {
		confirmed       bool
		locked, changed int
	}{
		{false, unconfirmedLockedPerDay, unconfirmedNoticesPerDay},
		{true, 40, noticesPerHour}, // of the first, the caller sends one an hour
	} {
		u := &store.User{ID: fmt.Sprint(tc.confirmed), Username: "bob", Role: "user", Email: "bob@example.test", EmailVerified: tc.confirmed}
		for event, want := range map[string]int{NoticeLocked: tc.locked, NoticePasswordChanged: tc.changed} {
			for range 40 {
				svc.NotifySecurity(ctx, u, event, "192.0.2.1")
			}
			sent += want
			waitMessages(t, rec, sent)
		}
	}
}

func TestAccountLinksUseBaseURLOnly(t *testing.T) {
	svc, rec := mailService(t)
	ctx := context.Background()
	u := &store.User{Username: "bob", Role: "user", Email: "bob@example.test", PasswordHash: "x"}
	if err := svc.Store.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if !svc.RequestPasswordReset(ctx, u, "en") {
		t.Fatal("reset not sent")
	}
	if svc.RequestPasswordReset(ctx, u, "en") {
		t.Fatal("cooldown not applied")
	}
	m := waitMessages(t, rec, 1)[0]
	if !strings.Contains(m.Body, "https://vpn.example.test/account/") {
		t.Fatalf("link not built from base_url:\n%s", m.Body)
	}
	svc.Cfg.BaseURL = ""
	if svc.MailReady(ctx) {
		t.Fatal("mail ready without base_url")
	}
}

// When the email with a link cannot be queued, only that link is revoked:
// the client's other links keep working.
func TestSendClientLinkFailureRevokesOnlyItsLink(t *testing.T) {
	svc, rec := mailService(t)
	ctx := context.Background()
	// A mailer that delivers nothing: once its queue is full, nothing more
	// can be queued.
	svc.Mailer = mail.NewMailer(svc.MailConfig, rec, svc.Log)
	for svc.Mailer.Enqueue(ctx, mail.Message{To: "filler@example.test"}) {
	}
	by := &store.User{Username: "admin", Role: "admin"}
	if err := svc.Store.CreateUser(ctx, by); err != nil {
		t.Fatal(err)
	}
	c := &store.Client{Name: "laptop", PublicKey: "pk", Email: "laptop@example.test", Enabled: true}
	if err := svc.Store.CreateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	link, err := svc.CreateOneTimeLink(ctx, c, false, by, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.SendClientLink(ctx, c, false, by, "", "en"); err == nil {
		t.Fatal("the link was sent")
	}
	now := time.Now().Unix()
	if _, err := svc.Store.GetOneTimeLink(ctx, secure.HashToken(link.Token), now); err != nil {
		t.Errorf("the client's other link was revoked: %v", err)
	}
	if n, err := svc.Store.CountActiveOneTimeLinks(ctx, c.ID, now); err != nil || n != 1 {
		t.Errorf("%d links, want only the earlier one (%v)", n, err)
	}
	entries, _, err := svc.Store.ListAudit(ctx, store.AuditFilter{}, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	revoked := 0
	for _, e := range entries {
		if e.Action == "client.links_revoked" && strings.Contains(e.Details, "only that link") {
			revoked++
		}
	}
	if revoked != 1 {
		t.Errorf("%d client.links_revoked entries, want 1", revoked)
	}
}

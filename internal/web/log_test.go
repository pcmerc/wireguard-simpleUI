package web

import (
	"bytes"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// The log hides the address of someone whom single sign-on refuses; the
// audit log, which administrators read, has it.
func TestRefusedSSOAddressNotInLog(t *testing.T) {
	e := newEnv(t)
	p := newOIDCProvider(t, e, config.ProviderConfig{AllowedDomains: []string{"other.example"}})
	var log bytes.Buffer
	e.srv.log = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{ReplaceAttr: mail.HideInLog}))
	if p.signIn() {
		t.Fatal("signed in")
	}
	entries, _, err := e.svc.Store.ListAudit(t.Context(), store.AuditFilter{Actions: []string{"login.sso_failed"}}, 1, 0)
	if err != nil || len(entries) != 1 || !strings.Contains(entries[0].Details, "jo@corp.example") {
		t.Errorf("%v %+v", err, entries)
	}
	if s := log.String(); !strings.Contains(s, "SSO login rejected") || strings.Contains(s, "jo@") {
		t.Error(s)
	}
}

// Nor has the log the address in the target of an audit entry, which it
// repeats: one that someone asks a link for, or that of the test email.
func TestAuditedAddressNotInLog(t *testing.T) {
	e := newEnv(t)
	e.enableMail()
	admin := e.login("admin")
	e.setEmail(e.users["admin"], "jo.admin@example.test")
	var log lockedBuffer
	e.svc.Log = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{ReplaceAttr: mail.HideInLog}))
	b := e.anon()
	b.get("/login")
	b.post("/login", url.Values{"username": {"jo.doe@example.test"}, "password": {"wrong"}})
	b.post("/login/forgot", url.Values{"identifier": {"jo.doe@example.test"}})
	admin.post("/settings/mail/test", nil)
	for _, action := range []string{"login.failed", "password.reset_requested", "settings.smtp_test"} {
		var entries []*store.AuditEntry
		var err error
		for range 100 { // one is written in the background
			if entries, _, err = e.svc.Store.ListAudit(t.Context(), store.AuditFilter{Actions: []string{action}}, 1, 0); len(entries) > 0 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err != nil || len(entries) != 1 || !strings.Contains(entries[0].Target, "@example.test") {
			t.Errorf("%s: %v %+v", action, err, entries)
		}
	}
	for range 500 { // it is logged after it is stored
		if strings.Count(log.String(), "msg=audit") >= 3 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := strings.Count(log.String(), "***@example.test"); n != 3 {
		t.Errorf("%d addresses in the log:\n%s", n, log.String())
	}
	for l := range strings.Lines(log.String()) {
		if strings.Contains(l, "jo.") {
			t.Error(l)
		}
	}
}

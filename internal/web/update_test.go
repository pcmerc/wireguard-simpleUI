package web

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// Only administrators are told about a newer version, and only when they
// want to be.
func TestUpdateNotice(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.svc.Version = "0.13.0"
	e.group("staff")
	e.user("op", rbac.RoleOperator, "staff")
	admin, op := e.login("admin"), e.login("op")
	if err := e.svc.Store.SaveRelease(ctx, store.Release{Version: "0.14.0", At: 1700000000}); err != nil {
		t.Fatal(err)
	}
	const notice, link = "Version 0.14.0 is available. This server runs 0.13.0.", `href="https://github.com/pcmerc/wireguard-simpleUI/releases/tag/v0.14.0" rel="noopener noreferrer"`
	shown := func(b *browser, path string) bool {
		t.Helper()
		body := b.get(path).Body
		if strings.Contains(body, notice) != strings.Contains(body, link) {
			t.Errorf("%s: without a link", path)
		}
		return strings.Contains(body, notice)
	}
	if shown(admin, "/") || shown(admin, "/settings") {
		t.Error("shown although nobody looks for new versions")
	}
	const off = "New versions are not looked up."
	if !strings.Contains(admin.get("/alerts/channels/new").Body, off) {
		t.Error("the channel form does not say that there are no messages")
	}
	form := settingsForm(t, admin)
	form.Set("update_check", "on")
	if r := admin.saveSettings("/settings", form); r.StatusCode != http.StatusOK && r.StatusCode != http.StatusSeeOther {
		t.Fatal(r.StatusCode, r.Body)
	}
	if set, err := e.svc.Settings(ctx); err != nil || !set.UpdateCheck {
		t.Fatal("not saved", err)
	}
	if d := lastAudit(t, e, "settings.updated").Details; !strings.Contains(d, "update_check: false -> true") {
		t.Error(d)
	}
	if !shown(admin, "/") || !shown(admin, "/settings") || shown(op, "/") {
		t.Error("not shown to administrators only")
	}
	if strings.Contains(admin.get("/alerts/channels/new").Body, off) {
		t.Error("the channel form says that there are no messages")
	}
	// It is no problem that is open.
	if _, err := e.svc.Store.RaiseAlert(ctx, &store.Alert{Kind: core.AlertUpdate, Subject: "0.14.0", Name: "0.14.0", RaisedAt: 1700000000}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(admin.get("/").Body, "Open problems") {
		t.Error("counted as a problem")
	}
	if body := admin.get("/alerts").Body; !strings.Contains(body, "New version available") || !strings.Contains(body, "<b>0.14.0</b>") {
		t.Error("not listed")
	}
	e.svc.Version = "0.14.0"
	if shown(admin, "/") || !strings.Contains(admin.get("/settings").Body, "Version 0.14.0 is the latest.") {
		t.Error("still shown once it is installed")
	}
	e.svc.Version = "dev"
	if shown(admin, "/") || !strings.Contains(admin.get("/settings").Body, "was not built from a release") {
		t.Error("shown by a build without a version")
	}
}

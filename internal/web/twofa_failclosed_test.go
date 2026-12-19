package web

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
)

// Settings that cannot be read require a second factor of everyone, rather
// than of no one: a database error or a cut value must not switch
// mandatory 2FA off.
func TestUnreadableSettingsRequire2FA(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.user("vic", rbac.RoleViewer)
	dave := e.user("dave", rbac.RoleUser)
	sealed, err := e.svc.Box.SealString("JBSWY3DPEHPK3PXP", totpAAD(dave.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Store.SetTOTP(ctx, dave.ID, sealed, true); err != nil {
		t.Fatal(err)
	}
	vic := e.login("vic")
	if r := vic.get("/profile"); r.StatusCode != 200 {
		t.Fatalf("before: %d", r.StatusCode)
	}
	d := e.sessionWithoutProof("dave")

	// As a MySQL server without a strict sql_mode used to leave it.
	if err := e.svc.Store.SetSetting(ctx, "settings", `{"require_2fa_roles":["admin"],"allowed_ips":["0.0.0.0/0"`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Settings(ctx); err == nil {
		t.Fatal("settings still load")
	}
	if r := vic.get("/profile"); r.StatusCode != 303 || r.Header.Get("Location") != "/profile/2fa" {
		t.Fatalf("viewer without 2FA: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	r := d.post("/profile/2fa/disable", url.Values{"password": {testPassword}, "code": {"000000"}})
	if !strings.Contains(r.Header.Get("Location"), "flash.err_2fa_required") {
		t.Fatalf("disable: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if u, _ := e.svc.Store.GetUser(ctx, dave.ID); !u.TOTPEnabled {
		t.Fatal("2FA disabled")
	}
}

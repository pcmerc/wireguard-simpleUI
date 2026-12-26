package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
)

// Without the token, a request for the metrics is answered with nothing of
// them.
func TestMetricsRefusedWithNothing(t *testing.T) {
	e := newEnv(t)
	e.client("phone", "", "")
	for _, p := range []string{"/metrics", "/api/v1/metrics"} {
		if r := e.anon().get(p); r.StatusCode != http.StatusUnauthorized || strings.TrimSpace(r.Body) != "unauthorized" {
			t.Errorf("%s: %d %.200q", p, r.StatusCode, r.Body)
		}
	}
}

// With a session alone, without a recent sign-in, nobody turns on a second
// factor for the account, nor gets new recovery codes or turns it off.
func TestSecondFactorNeedsProof(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u := e.user("dave", rbac.RoleUser)
	secret := auth.NewTOTPSecret()
	sealed, err := e.svc.Box.SealString(secret, totpAAD(u.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Store.SetPendingTOTP(ctx, u.ID, sealed); err != nil {
		t.Fatal(err)
	}
	state := func() string {
		t.Helper()
		got, err := e.svc.Store.GetUser(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		n, err := e.svc.Store.CountRecoveryCodes(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join([]string{got.TOTPSecret, map[bool]string{true: "on", false: "off"}[got.TOTPEnabled], string(rune('0' + n))}, " ")
	}
	before := state()
	b := e.sessionWithoutProof("dave")
	for _, p := range []string{"/profile/2fa/setup", "/profile/2fa/enable"} {
		r := b.post(p, url.Values{"code": {auth.TOTPCode(secret, time.Now())}})
		if !strings.HasPrefix(r.Header.Get("Location"), "/reauth") {
			t.Errorf("%s: %d %s", p, r.StatusCode, r.Header.Get("Location"))
		}
		if now := state(); now != before {
			t.Errorf("%s: %s, was %s", p, now, before)
		}
	}
	if r := e.login("dave").post("/profile/2fa/enable", url.Values{"code": {auth.TOTPCode(secret, time.Now())}}); r.StatusCode != http.StatusOK {
		t.Fatal(r.StatusCode)
	}
	b = e.sessionWithoutProof("dave")
	before = state()
	for _, p := range []string{"/profile/2fa/recovery", "/profile/2fa/disable"} {
		for _, v := range []url.Values{nil, {"password": {"wrong"}}, {"code": {"000000"}}} {
			if r := b.post(p, v); r.StatusCode != http.StatusSeeOther {
				t.Errorf("%s: %d", p, r.StatusCode)
			}
			if now := state(); now != before {
				t.Errorf("%s: %s, was %s", p, now, before)
			}
		}
	}
}

// Where "Forgot password?" is not offered, asking for it all the same gets
// nothing: no page, no link and no email.
func TestForgotTurnedOff(t *testing.T) {
	e := newEnv(t)
	rec := e.enableMail()
	ctx := context.Background()
	dave := e.user("dave", rbac.RoleUser)
	e.setEmail(dave, "dave@example.test")
	selfService := func(on bool) {
		t.Helper()
		if _, _, err := e.svc.UpdateSettings(ctx, func(st *core.Settings) error { st.SelfServiceReset = on; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	try := func(what string) {
		t.Helper()
		b := e.anon()
		b.get("/login")
		if r := b.get("/login/forgot"); r.StatusCode != http.StatusNotFound {
			t.Errorf("%s: GET %d", what, r.StatusCode)
		}
		if r := b.post("/login/forgot", url.Values{"identifier": {"dave"}}); r.StatusCode != http.StatusNotFound {
			t.Errorf("%s: POST %d", what, r.StatusCode)
		}
	}
	selfService(false)
	try("turned off")
	selfService(true)
	e.srv.cfg.Auth.LocalLogin = false
	try("without sign-in by password")
	e.srv.cfg.Auth.LocalLogin = true
	time.Sleep(100 * time.Millisecond) // sent in the background
	if at, err := e.svc.Store.LatestAccountToken(ctx, dave.ID); err != nil || at != 0 {
		t.Errorf("a link was made: %d %v", at, err)
	}
	b := e.anon()
	b.get("/login")
	if r := b.post("/login/forgot", url.Values{"identifier": {"dave"}}); r.StatusCode != http.StatusOK {
		t.Fatal(r.StatusCode)
	}
	if m := waitMail(t, rec, 1); len(m) != 1 || m[0].To != "dave@example.test" {
		t.Errorf("%+v", m)
	}
}

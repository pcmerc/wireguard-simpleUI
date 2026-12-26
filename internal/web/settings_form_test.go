package web

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

// "Generate random values" fills in its fields and leaves the others as they
// were entered. Nothing is stored before the form is saved.
func TestRandomAmneziaKeepsForm(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	b := e.login("admin")
	e.svc.Cfg.WireGuard.Implementation = "amneziawg"
	stored, err := e.svc.Settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	value := func(body, name string) string {
		m := regexp.MustCompile(`name="` + name + `" value="([^"]*)"`).FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("no field %s", name)
		}
		return m[1]
	}
	send := func(version, days string) result {
		v := settingsForm(t, b)
		v.Set("version", version)
		v.Set("endpoint", "new.example.com")
		v.Set("listen_port", "51999")
		v.Set("client_isolation", "on")
		v.Set("history_days", days)
		v.Set("awg_jc", "1")
		return b.post("/settings/amnezia/randomize", v)
	}

	r := send(settingsVersion(stored), "17")
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Body, "parameters generated") {
		t.Fatalf("status %d", r.StatusCode)
	}
	for name, want := range map[string]string{"endpoint": "new.example.com", "listen_port": "51999", "history_days": "17", "version": settingsVersion(stored)} {
		if got := value(r.Body, name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if !strings.Contains(r.Body, `name="client_isolation" checked`) {
		t.Error("the box that was ticked is not")
	}
	if value(r.Body, "awg_jc") == "1" || value(r.Body, "awg_h1") == "0" {
		t.Error("no random values")
	}

	// What cannot be saved is said at once, and 0 days would delete the history.
	if r = send(settingsVersion(stored), ""); r.StatusCode != http.StatusUnprocessableEntity || value(r.Body, "history_days") == "0" || value(r.Body, "endpoint") != "new.example.com" {
		t.Errorf("without days: status %d, days %q, endpoint %q", r.StatusCode, value(r.Body, "history_days"), value(r.Body, "endpoint"))
	}
	if now, _ := e.svc.Settings(ctx); settingsVersion(now) != settingsVersion(stored) || now.Amnezia != (wg.Amnezia{}) {
		t.Error("the settings changed")
	}

	// Somebody else saved meanwhile: the form would undo that.
	if _, _, err := e.svc.UpdateSettings(ctx, func(s *core.Settings) error {
		s.Endpoint, s.UnusedDays = "vpn.example.com", 40
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if r = send(settingsVersion(stored), "17"); r.StatusCode != http.StatusUnprocessableEntity || value(r.Body, "endpoint") != "vpn.example.com" || value(r.Body, "unused_days") != "40" {
		t.Errorf("after a change by somebody else: status %d, endpoint %q", r.StatusCode, value(r.Body, "endpoint"))
	}
	e.user("oscar", "operator")
	if r := e.login("oscar").post("/settings/amnezia/randomize", settingsForm(t, b)); r.StatusCode != http.StatusForbidden {
		t.Errorf("an operator: status %d", r.StatusCode)
	}
}

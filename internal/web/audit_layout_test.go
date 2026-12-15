package web

import (
	"net/http"
	"strings"
	"testing"
)

// The audit log uses the full window width and labels each cell, so its
// entries can stack on narrow screens. Other pages keep the content width.
func TestAuditLogLayout(t *testing.T) {
	e := newEnv(t)
	admin := e.login("admin")
	r := admin.get("/audit")
	if r.StatusCode != http.StatusOK {
		t.Fatalf("audit: %d", r.StatusCode)
	}
	for _, want := range []string{
		`<main class="content content-wide">`,
		`class="table audit-table"`,
		`class="a-actor" data-label="Actor"`,
		`class="a-target" data-label="Target"`,
		`data-label="Details"`,
		`class="a-ip" data-label="IP"`,
	} {
		if !strings.Contains(r.Body, want) {
			t.Errorf("audit page lacks %q", want)
		}
	}
	// No column is hidden any more; narrow screens stack the cells instead.
	if strings.Contains(r.Body, `class="hide-md small muted"`) {
		t.Error("details column still hidden on medium screens")
	}
	if r := admin.get("/clients"); strings.Contains(r.Body, "content-wide") {
		t.Error("clients page is full width")
	}
}

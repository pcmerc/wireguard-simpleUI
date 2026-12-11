package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// An empty configured token must not accept an empty bearer token, even if
// config validation was bypassed. (Over HTTP the trailing space of
// "Bearer " is trimmed, so the check is called directly.)
func TestMetricsEmptyTokenRefused(t *testing.T) {
	e := newEnv(t)
	e.svc.Cfg.Metrics.Token = ""
	e.svc.Cfg.Metrics.AllowUnauthenticated = false
	r := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	r.Header["Authorization"] = []string{"Bearer "}
	w := httptest.NewRecorder()
	if e.srv.metricsAuthorized(w, r) || w.Code != http.StatusUnauthorized {
		t.Fatalf("empty bearer token accepted (%d)", w.Code)
	}
}

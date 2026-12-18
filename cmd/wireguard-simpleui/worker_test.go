package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/cluster"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
)

func TestWorkerHealth(t *testing.T) {
	h := workerHealth(&cluster.Worker{})
	for path, want := range map[string]int{"/healthz": http.StatusServiceUnavailable, "/": http.StatusNotFound, "/v1/config": http.StatusNotFound} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != want {
			t.Errorf("%s: %d, want %d", path, rec.Code, want)
		}
	}
	cfg := config.Default()
	cfg.Listen = "0.0.0.0:8080"
	if got := healthAddr(cfg); got != "127.0.0.1:8080" {
		t.Fatalf("health address %q", got)
	}
}

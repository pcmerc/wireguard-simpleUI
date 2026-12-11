package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRedirectHTTPS(t *testing.T) {
	cases := []struct{ base, host, want string }{
		{"https://vpn.example.com", "attacker.example", "https://vpn.example.com/clients?x=1"},
		{"https://vpn.example.com:8443", "vpn.example.com", "https://vpn.example.com:8443/clients?x=1"},
		{"", "vpn.example.com:80", "https://vpn.example.com/clients?x=1"},
		{"http://vpn.example.com", "vpn.example.com", "https://vpn.example.com/clients?x=1"},
	}
	for _, c := range cases {
		r := httptest.NewRequest(http.MethodGet, "http://"+c.host+"/clients?x=1", nil)
		r.Host = c.host
		w := httptest.NewRecorder()
		redirectHTTPS(c.base).ServeHTTP(w, r)
		if got := w.Header().Get("Location"); w.Code != http.StatusMovedPermanently || got != c.want {
			t.Errorf("base %q host %q: %d %q, want %q", c.base, c.host, w.Code, got, c.want)
		}
	}
}

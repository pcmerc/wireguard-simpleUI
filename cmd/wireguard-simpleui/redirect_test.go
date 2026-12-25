package main

import (
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/pcmerc/wireguard-simpleui/internal/config"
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
	// Not a path: it would become part of the host name.
	r := httptest.NewRequest(http.MethodGet, "http://vpn.example.com/", nil)
	r.URL = &url.URL{Scheme: "foo", Opaque: ".evil.example"}
	w := httptest.NewRecorder()
	if redirectHTTPS("").ServeHTTP(w, r); w.Code != http.StatusBadRequest {
		t.Errorf("%d %q", w.Code, w.Header().Get("Location"))
	}
}

// The health check reaches the server at the address where it listens, and
// with certificates from Let's Encrypt too, which it has none for.
func TestProbe(t *testing.T) {
	refused := errors.New("no server name")
	get, err := withLocalCertificate(func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, refused })
	if err != nil {
		t.Fatal(err)
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
		}
	})
	for _, addr := range []string{"127.0.0.1", "127.0.0.2"} {
		for _, mode := range []string{"none", "acme"} {
			ln, err := net.Listen("tcp", net.JoinHostPort(addr, "0"))
			if err != nil {
				t.Skip(err)
			}
			srv := &http.Server{Handler: ok, TLSConfig: &tls.Config{GetCertificate: get}, ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelInfo)}
			if mode == "none" {
				go srv.Serve(ln) //nolint:errcheck
			} else {
				go srv.ServeTLS(ln, "", "") //nolint:errcheck
				// One that names a server gets the certificate for it.
				if _, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{ServerName: "vpn.example.com", InsecureSkipVerify: true}); err == nil {
					t.Error("the certificate of the health check for another server")
				}
			}
			cfg := &config.Config{Listen: ln.Addr().String()}
			cfg.TLS.Mode = mode
			if err := probe(cfg); err != nil {
				t.Errorf("%s, %s: %v", addr, mode, err)
			}
			srv.Close()
			if probe(cfg) == nil {
				t.Errorf("%s, %s: healthy without a server", addr, mode)
			}
		}
	}
}

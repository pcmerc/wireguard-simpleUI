package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The one-time link shown after creating one must never be built from the
// request's Host header.
func TestOneTimeLinkIgnoresHostHeader(t *testing.T) {
	e := newEnv(t)
	c := e.client("otl-host", "", "")
	a := e.login("admin")
	create := func() string {
		form := url.Values{"csrf_token": {a.csrf()}}
		req, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/clients/"+c.ID+"/otl", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		// The client leaves out jar cookies when Host differs from the URL.
		for _, ck := range a.c.Jar.Cookies(req.URL) {
			req.AddCookie(ck)
		}
		req.Host = "attacker.example"
		r := a.do(req)
		if r.StatusCode != http.StatusOK || !strings.Contains(r.Body, `id="otl-link"`) {
			t.Fatalf("create link: %d", r.StatusCode)
		}
		if strings.Contains(r.Body, "attacker.example") {
			t.Fatal("link uses the request's Host header")
		}
		return r.Body
	}

	// Without base_url: a path the browser completes with its own origin.
	body := create()
	if !strings.Contains(body, `value="/l/`) || !strings.Contains(body, "data-origin-link") {
		t.Fatal("expected a path completed by the browser")
	}

	// With base_url: the configured address. (http keeps the test's cookies
	// usable: an https base_url makes them Secure.)
	e.svc.Cfg.BaseURL = "http://vpn.example.test"
	body = create()
	if !strings.Contains(body, `value="http://vpn.example.test/l/`) || strings.Contains(body, "data-origin-link") {
		t.Fatal("expected a link built from base_url")
	}
}

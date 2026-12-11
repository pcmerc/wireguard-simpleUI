package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSafeNext(t *testing.T) {
	allowed := []string{"/", "/clients", "/clients/abc?flash=x", "/users/1#top", "/%2F/x", "/..//x", "/?x=//evil.com"}
	for _, next := range allowed {
		if got := safeNext(next); got != next {
			t.Errorf("safeNext(%q) = %q, want it unchanged", next, got)
		}
	}
	refused := []string{
		"", "clients", "https://evil.com", "//evil.com", "/\\evil.com", "\\\\evil.com", " //evil.com",
		"/a/../\\evil.com", "/./\\/evil.com", "/x\\y", "/\t/evil.com", "/\n/evil.com", "/\x00/evil.com",
		"/\x7f", "javascript:alert(1)", "/" + strings.Repeat("a", 512),
	}
	for _, next := range refused {
		if got := safeNext(next); got != "/" {
			t.Errorf("safeNext(%q) = %q, want /", next, got)
		}
	}
	// Whatever safeNext lets through, the Location header http.Redirect
	// builds from it must stay on this site.
	for _, next := range append(allowed, refused...) {
		w := httptest.NewRecorder()
		http.Redirect(w, httptest.NewRequest(http.MethodGet, "/lang", nil), safeNext(next), http.StatusSeeOther)
		loc := w.Header().Get("Location")
		if !strings.HasPrefix(loc, "/") || strings.HasPrefix(loc, "//") || strings.Contains(loc, "\\") {
			t.Errorf("next %q gives Location %q", next, loc)
		}
	}
}

func TestLangRedirectStaysOnSite(t *testing.T) {
	e := newEnv(t)
	r := e.anon().get("/lang?l=en&next=/a/..%2F%5Cevil.com")
	if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/" {
		t.Fatalf("got %d %q, want a redirect to /", r.StatusCode, r.Header.Get("Location"))
	}
}

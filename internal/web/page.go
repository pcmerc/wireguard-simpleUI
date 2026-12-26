package web

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"
	"unicode"

	"github.com/pcmerc/wireguard-simpleui/internal/i18n"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// Page is the data passed to every template.
type Page struct {
	Title     string // translation key
	Active    string // navigation section
	Flash     string // translation key
	FlashKind string // success, error, info
	Errors    []string
	Data      any
	Partial   string // render only this template (htmx)
	// AuthCentered centers the brand and heading on the sign-in card.
	AuthCentered bool
	// Wide lets the page use the full window width instead of the usual
	// content width, for wide tables such as the audit log.
	Wide bool

	s   *Server
	r   *http.Request
	rc  *reqCtx
	Ver string
	// Code: the user confirms a change with an authenticator app code, if
	// not with their password (see totpAccepted).
	Code bool
	// Version of the application.
	AppVersion string
}

// Posted reports whether the page is the answer to a form.
func (p *Page) Posted() bool { return p.r.Method == http.MethodPost }

func (p *Page) init(s *Server, r *http.Request) {
	p.s, p.r, p.rc = s, r, getRC(r)
	p.Ver = s.assetVer
	p.AppVersion = Version
	p.Code = p.rc.user != nil && s.totpAccepted(r, p.rc.user)
	_ = s.lang(r)
	if p.Flash == "" {
		// Flash keys arrive via the query string; only known flash.* keys
		// are honoured, so links cannot inject arbitrary text.
		if f := r.URL.Query().Get("flash"); strings.HasPrefix(f, "flash.") && s.i18n.T(i18n.Fallback, f) != f {
			p.Flash, p.FlashKind = f, flashKind(f)
		}
	}
}

// flashKind returns how the message with the key is shown.
func flashKind(key string) string {
	if strings.HasPrefix(key, "flash.err_") || strings.HasPrefix(key, "error.") {
		return "error"
	}
	return "success"
}

// lang returns the language of the pages that answer r.
func (s *Server) lang(r *http.Request) string {
	rc := getRC(r)
	if rc.lang == "" {
		pref := ""
		if rc.user != nil {
			pref = rc.user.Language
		}
		rc.lang = s.i18n.Resolve(pref, r)
	}
	return rc.lang
}

// tr translates key into the language of r. It is for what a page shows: the
// audit log is in one language.
func (s *Server) tr(r *http.Request, key string, args ...any) string {
	return s.i18n.T(s.lang(r), key, args...)
}

// T translates a key.
func (p *Page) T(key string, args ...any) string { return p.s.i18n.T(p.rc.lang, key, args...) }

// Lang returns the active language code.
func (p *Page) Lang() string { return p.rc.lang }

// Dir returns the text direction.
func (p *Page) Dir() string { return "ltr" }

// Languages lists available languages.
func (p *Page) Languages() []i18n.Language { return p.s.i18n.Languages() }

// CSRF returns the form token: that of the cookie, and for whom the page is.
func (p *Page) CSRF() string {
	if p.rc.user == nil {
		return p.rc.csrf
	}
	return p.rc.csrf + "." + p.rc.csrfOf()
}

// User returns the signed-in user (nil when anonymous).
func (p *Page) User() *store.User {
	if p.rc.session == nil || p.rc.session.MFAPending {
		return nil
	}
	return p.rc.user
}

// Can reports whether the signed-in user has a permission.
func (p *Page) Can(perm string) bool {
	if p.User() == nil {
		return false
	}
	return p.rc.subject.Can(rbac.Permission(perm))
}

// Distributed reports whether this server manages worker locations.
func (p *Page) Distributed() bool { return p.s.svc.Distributed() }

// Role returns the role the user has in this request.
func (p *Page) Role() string { return p.rc.subject.Role }

// Away reports whether the user has fewer rights than their role gives, as
// they are not in a network they may work from, and Address where they are.
func (p *Page) Away() bool      { return p.User() != nil && p.rc.away }
func (p *Page) Address() string { return p.rc.ip }

// Path returns the request path.
func (p *Page) Path() string { return p.r.URL.Path }

// LangLink returns the address that changes the language to l and then shows
// this page.
func (p *Page) LangLink(l string) string {
	if logPath(p.r) != p.r.URL.Path { // it has a secret: see inLang
		link := strings.SplitN(path.Clean(p.r.URL.Path), "/", 4)
		return "/" + link[1] + "/" + url.PathEscape(link[2]) + "?lang=" + url.QueryEscape(l)
	}
	return "/lang?l=" + url.QueryEscape(l) + "&next=" + url.QueryEscape(p.s.pageOf(p.r))
}

// pageOf returns the path of the page that r belongs to: its own, or, for a
// change with an address of its own, the nearest one above that can be opened.
func (s *Server) pageOf(r *http.Request) string {
	at := r.URL.Path
	_, route := s.mux.Handler(r)
	method, route, ok := strings.Cut(route, " ")
	if !changes(r) || !ok || method == http.MethodGet {
		return at
	}
	for ; at != "/"; at, route = path.Dir(at), path.Dir(route) {
		if _, page := s.mux.Handler(&http.Request{Method: http.MethodGet, Host: r.Host, URL: &url.URL{Path: at}}); page == http.MethodGet+" "+route {
			break
		}
	}
	return at
}

// ActiveIs reports whether the navigation section matches.
func (p *Page) ActiveIs(s string) bool { return p.Active == s }

// Avatar returns a Gravatar URL for email, or "" when disabled/no email.
func (p *Page) Avatar(email string) string {
	st := p.s.settings(p.r)
	email = strings.ToLower(strings.TrimSpace(email))
	if st == nil || !st.Gravatar || email == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(email))
	return "https://www.gravatar.com/avatar/" + hex.EncodeToString(sum[:]) + "?s=80&d=identicon&r=g"
}

// Initials returns up to two initials for avatar placeholders.
func (p *Page) Initials(name string) string {
	var out []rune
	for _, w := range strings.Fields(name) {
		for _, r := range w {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				out = append(out, unicode.ToUpper(r))
				break
			}
		}
		if len(out) == 2 {
			break
		}
	}
	if len(out) == 0 {
		return "?"
	}
	return string(out)
}

// Hue returns a stable colour class index (0-7) for a string.
func (p *Page) Hue(s string) int {
	h := 0
	for _, r := range s {
		h = (h*31 + int(r)) & 0xffff
	}
	return h % 8
}

// ISO formats a unix timestamp as RFC 3339 (UTC) for <time datetime>.
func (p *Page) ISO(unix int64) string {
	if unix == 0 {
		return ""
	}
	return time.Unix(unix, 0).UTC().Format(time.RFC3339)
}

// When formats a unix timestamp for display (UTC; app.js localizes it).
func (p *Page) When(unix int64) string {
	if unix == 0 {
		return ""
	}
	return time.Unix(unix, 0).UTC().Format("2006-01-02 15:04 UTC")
}

// WhenT formats a time.
func (p *Page) WhenT(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return p.When(t.Unix())
}

// Ago renders a relative time ("3 min ago").
func (p *Page) Ago(t time.Time) string {
	if t.IsZero() {
		return p.T("time.never")
	}
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return p.T("time.seconds_ago", int(d.Seconds()))
	case d < time.Hour:
		return p.T("time.minutes_ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return p.T("time.hours_ago", int(d.Hours()))
	}
	return p.T("time.days_ago", int(d.Hours()/24))
}

// AgoUnix is Ago for unix timestamps.
func (p *Page) AgoUnix(u int64) string {
	if u == 0 {
		return p.T("time.never")
	}
	return p.Ago(time.Unix(u, 0))
}

// Took renders a duration in seconds ("2 h 5 min").
func (p *Page) Took(seconds int64) string {
	d := time.Duration(seconds) * time.Second
	switch {
	case d < time.Minute:
		return p.T("time.below_minute")
	case d < time.Hour:
		return p.T("time.minutes", int(d.Minutes()))
	case d < 48*time.Hour:
		return p.T("time.hours_minutes", int(d.Hours()), int(d.Minutes())%60)
	}
	return p.T("time.days_hours", int(d.Hours()/24), int(d.Hours())%24)
}

// Query returns a query parameter.
func (p *Page) Query(k string) string { return p.r.URL.Query().Get(k) }

// LoginURL builds a provider start URL.
func (p *Page) LoginURL(id string) string {
	return "/auth/" + url.PathEscape(id) + "/start?next=" + url.QueryEscape(safeNext(p.r.URL.Query().Get("next")))
}

func urlQueryEscape(s string) string { return url.QueryEscape(s) }

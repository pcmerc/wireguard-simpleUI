// Package web implements the HTTP interface: server-rendered pages (Go
// templates + htmx), authentication flows, metrics and one-time links.
package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/config"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/i18n"
	"github.com/pcmerc/wireguard-simpleui/internal/metrics"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
	assets "github.com/pcmerc/wireguard-simpleui/web"
)

// Version is set at build time.
var Version = "dev"

// Server is the HTTP application.
type Server struct {
	svc       *core.Service
	mux       *http.ServeMux // the routes, once Handler was called
	cfg       *config.Config
	log       *slog.Logger
	i18n      *i18n.Bundle
	pages     map[string]*template.Template
	static    fs.FS
	assetVer  string
	providers map[string]*auth.Provider
	provList  []*auth.Provider
	// passkeys runs the WebAuthn ceremonies; nil when base_url does not
	// allow passkeys (see auth.NewPasskeys).
	passkeys *auth.Passkeys

	loginIP   *auth.RateLimiter
	loginNet  *auth.RateLimiter // sign-ins of a whole IPv6 network (maySignIn)
	loginUser *auth.RateLimiter
	failures  failureLimit
	// reports bounds the summaries the failure window's timer writes; Close
	// ends it at its own deadline.
	reports    context.Context
	endReports context.CancelFunc
	mfa        *auth.RateLimiter
	mfaSignIn  *auth.RateLimiter // second-factor attempts per account, at sign-in
	mfaUser    *auth.RateLimiter // attempts of a signed-in account to confirm its identity
	mfaSession *auth.RateLimiter // those of each of its sessions
	signIns    auth.KeyLock      // the password being checked, per name
	unnamed    sync.Once         // the warning of mayWorkFrom
	otl        *auth.RateLimiter

	resetIP    *auth.RateLimiter // forgot-password requests per IP
	resetIdent *auth.RateLimiter // forgot-password requests per username/email
	accountIP  *auth.RateLimiter // invitation/reset link pages per IP
	// ssoCallback limits the answers to single sign-ons per IP, and
	// ssoAnswered knows those that were answered.
	ssoCallback *auth.RateLimiter
	ssoAnswered answeredSSO
	mailSend    *auth.RateLimiter // emails triggered by a signed-in user
	linkDaily   *auth.RateLimiter // client link emails per user, per day
	linkGlobal  *auth.RateLimiter // client link emails of all users, per day
	backupDL    *auth.RateLimiter // backup downloads per user, per hour
	auditDL     *auth.RateLimiter // audit log exports per user, per hour
	writes      *auth.RateLimiter // changes per user who is no administrator, per hour
	ownWrites   *auth.RateLimiter // the same for changes of one's own account, per session
	secrets     *auth.RateLimiter // configurations shown to a user who is no administrator, per hour
	addresses   *auth.RateLimiter // changes of one's own email address, per day

	stepUp stepUps // recent identity confirmations per session
	// asked counts how often sessions were asked to confirm whose they
	// are, unchecked how often a confirmation was refused unchecked.
	asked, unchecked repeats
	now              func() time.Time // clock (replaced in tests)

	metricsSrc     *metrics.Source
	metricsHandler http.Handler
}

// New builds the server.
func New(svc *core.Service, log *slog.Logger) (*Server, error) {
	bundle := svc.I18n
	if bundle == nil {
		var err error
		if bundle, err = i18n.Load(assets.FS, "locales"); err != nil {
			return nil, err
		}
		svc.I18n = bundle
	}
	static, err := fs.Sub(assets.FS, "static")
	if err != nil {
		return nil, err
	}
	s := &Server{
		svc:        svc,
		cfg:        svc.Cfg,
		log:        log,
		i18n:       bundle,
		static:     static,
		providers:  map[string]*auth.Provider{},
		loginIP:    auth.NewRateLimiter(svc.Cfg.Auth.LoginRateLimit),
		loginNet:   auth.NewRateLimiter(networkSignIns * svc.Cfg.Auth.LoginRateLimit),
		loginUser:  auth.NewRateLimiter(svc.Cfg.Auth.LoginRateLimit),
		mfa:        auth.NewRateLimiter(6),
		mfaSignIn:  auth.NewRateLimiterPer(mfaAttemptsPerHour, time.Hour),
		mfaUser:    auth.NewRateLimiterPer(confirmsPerHour, time.Hour),
		mfaSession: auth.NewRateLimiterPer(mfaAttemptsPerHour, time.Hour),
		otl:        auth.NewRateLimiter(20),

		resetIP:    auth.NewRateLimiter(5),
		resetIdent: auth.NewRateLimiter(3),
		accountIP:  auth.NewRateLimiter(20),
		// At least loginIP's, which the start of a single sign-on counts for.
		ssoCallback: auth.NewRateLimiter(max(20, svc.Cfg.Auth.LoginRateLimit)),
		mailSend:    auth.NewRateLimiter(10),
		linkDaily:   auth.NewRateLimiterPer(linkEmailsPerDay, 24*time.Hour),
		linkGlobal:  auth.NewRateLimiterPer(linkEmailsPerDayAll, 24*time.Hour),
		backupDL:    auth.NewRateLimiterPer(backupsPerHour, time.Hour),
		auditDL:     auth.NewRateLimiterPer(auditExportsPerHour, time.Hour),
		writes:      auth.NewRateLimiterPer(writesPerHour, time.Hour),
		ownWrites:   auth.NewRateLimiterPer(ownWritesPerHour, time.Hour),
		secrets:     auth.NewRateLimiterPer(secretsPerHour, time.Hour),
		addresses:   auth.NewRateLimiterPer(addressChangesPerDay, 24*time.Hour),
		now:         time.Now,
	}
	s.reports, s.endReports = context.WithCancel(core.BoundAudit(context.Background()))
	s.failures.report = func(sum *failureSummary) {
		ctx, cancel := context.WithTimeout(s.reports, 10*time.Second)
		defer cancel()
		s.auditSummary(ctx, sum)
	}
	s.assetVer, err = hashFS(static)
	if err != nil {
		return nil, err
	}
	if pk, err := auth.NewPasskeys(svc.Cfg.BaseURL, "wireguard-simpleUI"); err != nil {
		log.Info("passkeys are off", "reason", err.Error())
	} else {
		s.passkeys = pk
	}
	if err := s.setPasskeySite(context.Background()); err != nil {
		return nil, err
	}
	for _, p := range auth.NewProviders(svc.Cfg.Auth.Providers, svc.Cfg.BaseURL) {
		s.providers[p.Cfg.ID] = p
		s.provList = append(s.provList, p)
	}
	if err := s.loadTemplates(); err != nil {
		return nil, err
	}
	s.metricsSrc = &metrics.Source{Store: svc.Store, Stats: svc.PeerStats, Interface: svc.Device.Name()}
	reg := prometheus.NewRegistry()
	reg.MustRegister(&metrics.Collector{Src: s.metricsSrc})
	reg.MustRegister(collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	s.metricsHandler = promhttp.HandlerFor(reg, promhttp.HandlerOpts{})
	s.mux = http.NewServeMux()
	s.routes(s.mux)
	return s, nil
}

func hashFS(fsys fs.FS) (string, error) {
	h := sha256.New()
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		h.Write([]byte(p))
		h.Write(b)
		return nil
	})
	return hex.EncodeToString(h.Sum(nil))[:12], err
}

func (s *Server) loadTemplates() error {
	funcs := template.FuncMap{
		"bytes":    core.FormatBytes,
		"join":     strings.Join,
		"prefixes": wg.Strings,
		"add":      func(a, b int) int { return a + b },
		"sub":      func(a, b int) int { return a - b },
		"contains": func(list []string, v string) bool { return containsStr(list, v) },
		"roles":    func() []string { return rbac.Roles },
		"safeURL":  func(s string) template.URL { return template.URL(s) }, // only used for data: URIs we generate
		"lines":    func(list []string) string { return strings.Join(list, "\n") },
		"list":     func(v ...string) []string { return v },
		"ints":     func(v ...int) []int { return v },
		"av": func(p *Page, email, name string) map[string]any {
			return map[string]any{"P": p, "Email": email, "Name": name}
		},
		"sessions": func(p *Page, rows []sessionRow, action string) map[string]any {
			return map[string]any{"P": p, "Rows": rows, "Action": action}
		},
		"bandwidth": func(p *Page, prefix string, b store.Bandwidth) bandwidthForm { return bandwidthForm{p, prefix, b} },
		"own":       func(p *Page, o store.OwnBandwidth) map[string]any { return map[string]any{"P": p, "Own": o} },
		"access":    func(p *Page, a any) map[string]any { return map[string]any{"P": p, "A": a} },
		"gated": func(p *Page, rows []clientRow) map[string]any {
			return map[string]any{"P": p, "Rows": rows, "From": ""}
		},
		"some": someNames,
		"conns": func(p *Page, rows []connectionRow, client, location bool) map[string]any {
			return map[string]any{"P": p, "Rows": rows, "Client": client, "Location": location}
		},
		"unlock": func(p *Page, r clientRow, from string) map[string]any {
			return map[string]any{"P": p, "R": r, "From": from}
		},
		"alertRow": func(p *Page, x any) map[string]any { return map[string]any{"P": p, "X": x} },
		"locBadge": func(p *Page, l locationRow) map[string]any {
			return map[string]any{"P": p, "L": l}
		},
		"badge": func(p *Page, r clientRow) map[string]any {
			return map[string]any{"P": p, "Connected": r.Connected, "Expired": r.Expired, "Enabled": r.Enabled, "OwnerOff": r.OwnerOff, "NoData": r.CutUntil > 0, "Locked": r.Locked}
		},
		"seq": func(n int) []int {
			out := make([]int, n)
			for i := range out {
				out[i] = i + 1
			}
			return out
		},
	}
	shared := []string{"templates/layout.html", "templates/partials.html"}
	entries, err := fs.ReadDir(assets.FS, "templates")
	if err != nil {
		return err
	}
	s.pages = map[string]*template.Template{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || containsStr([]string{"layout.html", "partials.html"}, name) || path.Ext(name) != ".html" {
			continue
		}
		t, err := template.New(name).Funcs(funcs).ParseFS(assets.FS, append(shared, "templates/"+name)...)
		if err != nil {
			return fmt.Errorf("web: parse %s: %w", name, err)
		}
		s.pages[strings.TrimSuffix(name, ".html")] = t
	}
	return nil
}

// Handler returns the root HTTP handler.
func (s *Server) Handler() http.Handler {
	cop := http.NewCrossOriginProtection()
	var h http.Handler = s.mux
	h = s.csrfMiddleware(h)
	h = cop.Handler(h)
	h = s.securityHeaders(h)
	h = s.requestContext(h)
	h = s.recoverer(h)
	h = s.lockWatch(h)
	return h
}

func (s *Server) routes(mux *http.ServeMux) {
	// Static assets and health.
	mux.Handle("GET /static/", s.staticHandler())
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/static/img/logo.svg", http.StatusMovedPermanently)
	})

	// Metrics (bearer token).
	mux.HandleFunc("GET /metrics", s.handleMetrics)
	mux.HandleFunc("GET /api/v1/metrics", s.handleMetricsJSON)

	// Authentication.
	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("POST /login", s.handleLogin)
	mux.HandleFunc("GET /login/2fa", s.handleMFAPage)
	mux.HandleFunc("POST /login/2fa", s.handleMFA)
	mux.HandleFunc("POST /login/passkey/begin", s.handlePasskeySignInBegin)
	mux.HandleFunc("POST /login/passkey", s.handlePasskeySignIn)
	mux.HandleFunc("POST /login/2fa/passkey/begin", s.handlePasskeySecondBegin)
	mux.HandleFunc("POST /login/2fa/passkey", s.handlePasskeySecond)
	mux.HandleFunc("POST /logout", s.handleLogout)
	mux.HandleFunc("GET /auth/{provider}/start", s.handleSSOStart)
	mux.HandleFunc("GET /auth/{provider}/callback", s.handleSSOCallback)
	mux.HandleFunc("GET /lang", s.handleLang)
	mux.HandleFunc("GET /login/forgot", s.handleForgotPage)
	mux.HandleFunc("POST /login/forgot", s.handleForgot)
	mux.HandleFunc("GET /account/{token}", s.inLang(s.handleAccountPage))
	mux.HandleFunc("POST /account/{token}", s.handleAccountSet)

	// One-time links (public, token protected).
	mux.HandleFunc("GET /l/{token}", s.inLang(s.handleOTLPage))
	mux.HandleFunc("POST /l/{token}/download", s.handleOTLDownload)
	mux.HandleFunc("POST /l/{token}/qr", s.handleOTLQR)
	mux.HandleFunc("POST /l/{token}/setup", s.handleOTLSetup)

	// Dashboard.
	mux.Handle("GET /{$}", s.perm(rbac.ClientsView, s.handleDashboard))
	mux.Handle("GET /dashboard/live", s.perm(rbac.ClientsView, s.handleDashboardLive))

	// Clients.
	mux.Handle("GET /clients", s.perm(rbac.ClientsView, s.handleClients))
	mux.Handle("GET /clients/new", s.perm(rbac.ClientsCreate, s.handleClientNew))
	mux.Handle("POST /clients", s.perm(rbac.ClientsCreate, s.handleClientCreate))
	mux.Handle("POST /clients/bulk", s.perm(rbac.ClientsView, s.handleClientsBulk))
	mux.Handle("GET /clients/import", s.perm(rbac.ClientsImport, s.handleClientsImport))
	mux.Handle("POST /clients/import", s.perm(rbac.ClientsImport, s.handleClientsImportPost))
	mux.Handle("GET /clients/{id}", s.perm(rbac.ClientsView, s.handleClientDetail))
	mux.Handle("GET /clients/{id}/edit", s.perm(rbac.ClientsEdit, s.handleClientEdit))
	mux.Handle("POST /clients/{id}", s.perm(rbac.ClientsEdit, s.handleClientUpdate))
	mux.Handle("POST /clients/{id}/delete", s.perm(rbac.ClientsDelete, s.handleClientDelete))
	mux.Handle("POST /clients/{id}/bandwidth", s.perm(rbac.ResourcesManage, s.handleClientBandwidthReset))
	mux.Handle("POST /clients/{id}/enable", s.perm(rbac.ClientsState, s.handleClientEnable))
	mux.Handle("POST /clients/{id}/disable", s.perm(rbac.ClientsState, s.handleClientDisable))
	mux.Handle("GET /clients/{id}/config", s.perm(rbac.ClientsSecrets, s.handleClientConfig))
	mux.Handle("GET /clients/{id}/qr.png", s.perm(rbac.ClientsSecrets, s.handleClientQR))
	mux.Handle("POST /clients/{id}/keys", s.perm(rbac.ClientsSecrets, s.handleClientKeys))
	mux.Handle("POST /clients/{id}/psk", s.perm(rbac.ClientsSecrets, s.handleClientPSK))
	mux.Handle("POST /clients/{id}/otl", s.perm(rbac.ClientsSecrets, s.handleClientOTL))
	mux.Handle("GET /clients/{id}/stats.json", s.perm(rbac.ClientsView, s.handleClientStats))
	mux.Handle("GET /clients/{id}/usage.json", s.perm(rbac.ClientsView, s.handleClientUsage))
	mux.Handle("GET /activity", s.perm(rbac.ClientsView, s.handleActivity))

	// Users and groups (admin).
	mux.Handle("GET /users", s.perm(rbac.UsersManage, s.handleUsers))
	mux.Handle("GET /users/new", s.perm(rbac.UsersManage, s.handleUserNew))
	mux.Handle("GET /users/import", s.perm(rbac.UsersManage, s.handleUsersImport))
	mux.Handle("POST /users/import", s.perm(rbac.UsersManage, s.handleUsersImportPost))
	mux.Handle("POST /users", s.perm(rbac.UsersManage, s.handleUserCreate))
	mux.Handle("GET /users/{id}", s.perm(rbac.UsersManage, s.handleUserEdit))
	mux.Handle("POST /users/{id}", s.perm(rbac.UsersManage, s.handleUserUpdate))
	mux.Handle("POST /users/{id}/action", s.perm(rbac.UsersManage, s.handleUserAction))
	mux.Handle("GET /groups", s.perm(rbac.GroupsManage, s.handleGroups))
	mux.Handle("GET /groups/new", s.perm(rbac.GroupsManage, s.handleGroupNew))
	mux.Handle("POST /groups", s.perm(rbac.GroupsManage, s.handleGroupCreate))
	mux.Handle("GET /groups/{id}", s.perm(rbac.GroupsManage, s.handleGroupEdit))
	mux.Handle("POST /groups/{id}", s.perm(rbac.GroupsManage, s.handleGroupUpdate))
	mux.Handle("POST /groups/{id}/delete", s.perm(rbac.GroupsManage, s.handleGroupDelete))
	mux.Handle("GET /resources", s.perm(rbac.ResourcesManage, s.handleResources))
	mux.Handle("GET /resources/new", s.perm(rbac.ResourcesManage, s.handleResourceNew))
	mux.Handle("POST /resources", s.perm(rbac.ResourcesManage, s.handleResourceCreate))
	mux.Handle("POST /resources/no-group", s.perm(rbac.ResourcesManage, s.handleNoGroupAccess))
	mux.Handle("GET /resources/{id}", s.perm(rbac.ResourcesManage, s.handleResourceEdit))
	mux.Handle("POST /resources/{id}", s.perm(rbac.ResourcesManage, s.handleResourceUpdate))
	mux.Handle("POST /resources/{id}/delete", s.perm(rbac.ResourcesManage, s.handleResourceDelete))

	// Settings and audit (admin).
	mux.Handle("GET /alerts", s.perm(rbac.SettingsManage, s.handleAlerts))
	mux.Handle("GET /alerts/channels/new", s.perm(rbac.SettingsManage, s.handleChannelNew))
	mux.Handle("POST /alerts/channels", s.perm(rbac.SettingsManage, s.handleChannelCreate))
	mux.Handle("GET /alerts/channels/{id}", s.perm(rbac.SettingsManage, s.handleChannelEdit))
	mux.Handle("POST /alerts/channels/{id}", s.perm(rbac.SettingsManage, s.handleChannelUpdate))
	mux.Handle("POST /alerts/channels/{id}/test", s.perm(rbac.SettingsManage, s.handleChannelTest))
	mux.Handle("POST /alerts/channels/{id}/delete", s.perm(rbac.SettingsManage, s.handleChannelDelete))
	mux.Handle("GET /settings", s.perm(rbac.SettingsManage, s.handleSettings))
	mux.Handle("POST /settings", s.perm(rbac.SettingsManage, s.handleSettingsSave))
	mux.Handle("POST /settings/amnezia/randomize", s.perm(rbac.SettingsManage, s.handleAmneziaRandomize))
	mux.Handle("GET /settings/takeover", s.perm(rbac.SettingsManage, s.handleTakeOver))
	mux.Handle("POST /settings/takeover", s.perm(rbac.SettingsManage, s.handleTakeOverPreview))
	mux.Handle("POST /settings/takeover/confirm", s.perm(rbac.SettingsManage, s.handleTakeOverPost))
	mux.Handle("POST /settings/mail", s.perm(rbac.SettingsManage, s.handleSMTPSave))
	mux.Handle("POST /settings/mail/test", s.perm(rbac.SettingsManage, s.handleSMTPTest))
	mux.Handle("GET /backup", s.perm(rbac.BackupDownload, s.handleBackupPage))
	mux.Handle("POST /backup", s.perm(rbac.BackupDownload, s.handleBackupDownload))
	mux.Handle("GET /audit", s.perm(rbac.AuditView, s.handleAudit))
	mux.Handle("POST /audit/export", s.perm(rbac.AuditView, s.handleAuditExport))
	mux.Handle("GET /locations", s.perm(rbac.LocationsManage, s.distributed(s.handleLocations)))
	mux.Handle("GET /locations/new", s.perm(rbac.LocationsManage, s.distributed(s.handleLocationNew)))
	mux.Handle("POST /locations", s.perm(rbac.LocationsManage, s.distributed(s.handleLocationCreate)))
	mux.Handle("GET /locations/{id}", s.perm(rbac.LocationsManage, s.distributed(s.handleLocationEdit)))
	mux.Handle("POST /locations/{id}", s.perm(rbac.LocationsManage, s.distributed(s.handleLocationUpdate)))
	mux.Handle("POST /locations/{id}/token", s.perm(rbac.LocationsManage, s.distributed(s.handleLocationToken)))
	mux.Handle("POST /locations/{id}/delete", s.perm(rbac.LocationsManage, s.distributed(s.handleLocationDelete)))

	// Own profile (any signed-in user; reachable while gated).
	mux.Handle("GET /unlock", s.authed(s.handleUnlockPage))
	mux.Handle("POST /unlock", s.authed(s.handleUnlock))
	mux.Handle("GET /profile", s.authed(s.handleProfile))
	mux.Handle("POST /profile", s.authed(s.handleProfileSave))
	mux.Handle("GET /profile/password", s.authed(s.handlePasswordPage))
	mux.Handle("POST /profile/password", s.authed(s.handlePasswordChange))
	mux.Handle("GET /profile/2fa", s.authed(s.handle2FAPage))
	mux.Handle("POST /profile/2fa/setup", s.authed(s.handle2FASetup))
	mux.Handle("POST /profile/2fa/enable", s.authed(s.handle2FAEnable))
	mux.Handle("POST /profile/2fa/disable", s.authed(s.handle2FADisable))
	mux.Handle("POST /profile/2fa/recovery", s.authed(s.handle2FARecovery))
	mux.Handle("POST /profile/passkeys/begin", s.authed(s.handlePasskeyAddBegin))
	mux.Handle("POST /profile/passkeys", s.authed(s.handlePasskeyAdd))
	mux.Handle("POST /profile/passkeys/{id}/rename", s.authed(s.handlePasskeyRename))
	mux.Handle("POST /profile/passkeys/{id}/delete", s.authed(s.handlePasskeyDelete))
	mux.Handle("POST /profile/sessions", s.authed(s.handleSessionEnd))
	mux.Handle("GET /reauth", s.authed(s.handleReauthPage))
	mux.Handle("POST /reauth", s.authed(s.handleReauth))
	mux.Handle("POST /reauth/passkey/begin", s.authed(s.handlePasskeyConfirmBegin))
	mux.Handle("POST /reauth/passkey", s.authed(s.handlePasskeyConfirm))
}

func (s *Server) staticHandler() http.Handler {
	fsrv := http.StripPrefix("/static/", http.FileServerFS(s.static))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r) // no directory listings
			return
		}
		switch r.URL.Query().Get("v") {
		case s.assetVer:
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		case "":
			w.Header().Set("Cache-Control", "public, max-age=3600")
		default: // of another version, which has other files
			w.Header().Set("Cache-Control", "no-store")
		}
		// A cache gives these to everyone, and a cookie is for one browser.
		w.Header().Del("Set-Cookie")
		fsrv.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if err := s.svc.Store.Ping(r.Context()); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("unhealthy\n"))
		return
	}
	_, _ = w.Write([]byte("ok\n"))
}

// render executes a page template into a buffer and writes it.
func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, p *Page) {
	t, ok := s.pages[name]
	if !ok {
		s.log.Error("unknown template", "name", name)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	p.init(s, r)
	entry := "layout"
	if p.Partial != "" {
		entry = p.Partial
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, entry, p); err != nil {
		s.log.Error("render failed", "template", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

// errorPage renders a translated error page.
func (s *Server) errorPage(w http.ResponseWriter, r *http.Request, status int, msgKey string) {
	p := &Page{Title: "error.title", AuthCentered: true, Data: map[string]any{"Status": status, "Message": msgKey}}
	s.render(w, r, status, "error", p)
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	s.errorPage(w, r, http.StatusNotFound, "error.not_found")
}

func (s *Server) forbidden(w http.ResponseWriter, r *http.Request) {
	s.errorPage(w, r, http.StatusForbidden, "error.forbidden")
}

// logPath is the path of r for the log, without the secret token of a link:
// one that was not used up still works.
func logPath(r *http.Request) string {
	// The router redirects "//l/…" to the cleaned path, token and all.
	p := path.Clean("/" + r.URL.Path)
	for _, prefix := range []string{"/l/", "/account/"} {
		if rest, ok := strings.CutPrefix(p, prefix); ok {
			_, after, more := strings.Cut(rest, "/")
			if more {
				after = "/" + after
			}
			return prefix + "[token]" + after
		}
	}
	return r.URL.Path
}

func (s *Server) serverError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, auth.ErrBusy) {
		s.errorPage(w, r, http.StatusServiceUnavailable, "login.err_rate_limited")
		return
	}
	if !left(r, err) {
		s.log.Error("request failed", "path", logPath(r), "err", err)
	}
	s.errorPage(w, r, http.StatusInternalServerError, "error.internal")
}

// left reports whether err only says that the browser no longer waits for the
// answer: another page was opened, or the next letter typed in a search.
func left(r *http.Request, err error) bool {
	return errors.Is(err, context.Canceled) && r.Context().Err() != nil
}

func containsStr(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

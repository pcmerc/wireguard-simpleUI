package web

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime/debug"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

type ctxKey struct{}

// reqCtx carries per-request state.
type reqCtx struct {
	ip string
	// unsure: ip is that of a proxy, which named a client whose address
	// cannot be read (see Server.clientIP).
	unsure bool
	// unnamed: ip is that of a trusted proxy, which named no client.
	unnamed  bool
	csrf     string
	session  *store.Session
	rawToken string
	user     *store.User
	subject  rbac.Subject
	// away: the role of the account cannot be used from this address (see
	// Server.subjectOf).
	away     bool
	settings *core.Settings
	lang     string
	// bodyErr is why the body of a change could not be read
	// (requestContext); the request is then refused (csrfMiddleware).
	bodyErr error
	// sessionErr is why the session could not be read (requestContext).
	sessionErr error
}

func getRC(r *http.Request) *reqCtx {
	rc, _ := r.Context().Value(ctxKey{}).(*reqCtx)
	if rc == nil {
		rc = &reqCtx{}
	}
	return rc
}

// maxBodyBytes bounds the body of a request, which is read before anything
// else is done, and maxUnknownBody the one of a request without a session:
// anyone can send that.
const (
	maxBodyBytes   = 1 << 20
	maxUnknownBody = 64 << 10
)

func (s *Server) cookieName(base string) string {
	if s.cfg.SecureCookies() {
		return "__Host-" + base
	}
	return base
}

// detachedTimeout bounds the work of a request that no longer ends when its
// client goes away.
const detachedTimeout = 5 * time.Minute

// changes reports whether r may change something: every method but GET,
// HEAD and OPTIONS, which the CSRF check lets through.
func changes(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return true
}

// detached reports whether r is carried out whatever its client does
// meanwhile: changes, and the single sign-on callbacks, which create
// sessions and accounts.
func detached(r *http.Request) bool {
	return changes(r) || strings.HasPrefix(r.URL.Path, "/auth/")
}

// plainURL reports whether the path and the query of u are text that every
// database takes: PostgreSQL refuses invalid UTF-8 and the character 0.
func plainURL(u *url.URL) bool { return plainText(u.Path) && plainValues(u.Query()) }

func plainText(s string) bool { return utf8.ValidString(s) && !strings.Contains(s, "\x00") }

func plainValues(form url.Values) bool {
	for name, values := range form {
		if !plainText(name) || slices.ContainsFunc(values, func(v string) bool { return !plainText(v) }) {
			return false
		}
	}
	return true
}

// requestContext resolves the client IP, CSRF token and session, and reads
// the body of a change in full before the session.
func (s *Server) requestContext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if detached(r) {
			// net/http cancels a request's context when its client
			// closes its side of the connection, yet still sends the
			// response. A change must not stop halfway because of that,
			// and a failed sign-in must still count towards the lockout
			// and reach the audit log.
			ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), detachedTimeout)
			defer cancel()
			r = r.WithContext(ctx)
		}
		if !plainURL(r.URL) {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		rc := &reqCtx{}
		rc.ip, rc.unsure = s.clientIP(r)
		rc.unnamed = r.Header.Get("X-Forwarded-For") == "" && s.cfg.TrustedProxy(sentFrom(r))
		most := int64(maxBodyBytes)
		if (r.ContentLength < 0 || r.ContentLength > maxUnknownBody) && !s.hasSession(r) {
			most = maxUnknownBody
		}
		r.Body = http.MaxBytesReader(w, r.Body, most)
		if changes(r) {
			// The whole body first, then the session: a change is made
			// with the account and session as they are once it has
			// arrived, so one held back while its sender was disabled,
			// demoted or signed out is not then made with what they
			// could do before.
			if body, err := io.ReadAll(r.Body); err != nil {
				rc.bodyErr = err
				r.Body = http.NoBody
			} else {
				r.Body = io.NopCloser(bytes.NewReader(body))
			}
		}

		// CSRF token (double-submit cookie, SameSite=Strict, HttpOnly).
		if c, err := r.Cookie(s.cookieName("wgsui_csrf")); err == nil && len(c.Value) == 43 {
			rc.csrf = c.Value
		} else {
			rc.csrf = secure.RandomToken(32)
			http.SetCookie(w, &http.Cookie{
				Name: s.cookieName("wgsui_csrf"), Value: rc.csrf, Path: "/",
				HttpOnly: true, Secure: s.cfg.SecureCookies(), SameSite: http.SameSiteStrictMode,
			})
		}
		if rc.bodyErr == nil {
			if rc.sessionErr = s.loadSession(w, r, rc); rc.sessionErr != nil {
				rc.session, rc.user = nil, nil
			}
		}
		ctx := auth.From(r.Context(), networkKey(rc.ip), false)
		if rc.user != nil && !rc.session.MFAPending {
			ctx = auth.From(ctx, rc.user.ID, true)
		}
		ctx = context.WithValue(ctx, ctxKey{}, rc)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// sessionToken returns the token that r has for a session, or "".
func (s *Server) sessionToken(r *http.Request) string {
	c, err := r.Cookie(s.cookieName("wgsui_session"))
	if err != nil || len(c.Value) != 43 {
		return ""
	}
	return c.Value
}

// hasSession reports whether r is of a signed-in session. What it may do is
// for loadSession to say, once the body was read.
func (s *Server) hasSession(r *http.Request) bool {
	token := s.sessionToken(r)
	if token == "" {
		return false
	}
	sess, err := s.svc.Store.GetSession(r.Context(), secure.HashToken(token))
	return err == nil && !sess.MFAPending && time.Now().Unix() < sess.ExpiresAt
}

// loadSession sets the session and account of r in rc. An error is one of the
// database: whether there is a session is not known then, and it stays.
func (s *Server) loadSession(w http.ResponseWriter, r *http.Request, rc *reqCtx) error {
	token := s.sessionToken(r)
	if token == "" {
		return nil
	}
	ctx := r.Context()
	hash := secure.HashToken(token)
	sess, err := s.svc.Store.GetSession(ctx, hash)
	if errors.Is(err, store.ErrNotFound) {
		// The cookie is worthless, and stays: the session can just have
		// got another token (newToken), whose cookie the browser has by
		// the time this answer arrives.
		return nil
	} else if err != nil {
		return err
	}
	now := time.Now()
	if now.Unix() >= sess.ExpiresAt || now.Sub(time.Unix(sess.LastSeen, 0)) > s.cfg.Session.IdleTimeout || sess.Ahead(now) {
		_ = s.svc.Store.DeleteSession(ctx, hash)
		s.clearSessionCookie(w)
		return nil
	}
	u, err := s.svc.Store.GetUser(ctx, sess.UserID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	} else if err != nil || u.Disabled {
		_ = s.svc.Store.DeleteSession(ctx, hash)
		s.clearSessionCookie(w)
		return nil
	}
	if now.Unix()-sess.LastSeen >= 60 && !polls(r) {
		_ = s.svc.Store.TouchSession(ctx, hash, now.Unix())
	}
	groups, err := s.svc.Store.UserGroupIDs(ctx, u.ID)
	if err != nil {
		return err
	}
	rc.session, rc.rawToken, rc.user = sess, token, u
	rc.subject, rc.away = s.subjectOf(ctx, u, groups, rc)
	return nil
}

// subjectOf returns what the account u, a member of groups, may do in the
// request of rc, and whether that is less than its role gives:
// administrators (and operators, if the settings say so) can be limited to
// networks. Settings that cannot be read refuse the role: a database error
// must not lift the limit.
func (s *Server) subjectOf(ctx context.Context, u *store.User, groups []string, rc *reqCtx) (_ rbac.Subject, away bool) {
	sub, away, _ := s.subjectNow(ctx, u, groups, rc)
	return sub, away
}

// subjectNow is subjectOf, and returns the error of settings that cannot be
// read too.
func (s *Server) subjectNow(ctx context.Context, u *store.User, groups []string, rc *reqCtx) (_ rbac.Subject, away bool, _ error) {
	sub := rbac.Subject{UserID: u.ID, Role: u.Role, GroupIDs: groups}
	if u.Role != rbac.RoleAdmin && u.Role != rbac.RoleOperator {
		return sub, false, nil
	}
	if st, err := s.svc.Settings(ctx); err != nil || !s.mayWorkFrom(&st, u.Role, rc) {
		return sub.Elsewhere(), true, err
	}
	return sub, false, nil
}

// auditSignIn records that u signed in, and how.
func (s *Server) auditSignIn(r *http.Request, u *store.User, how string) {
	if _, away := s.subjectOf(r.Context(), u, nil, getRC(r)); away {
		how += "; from outside the networks its role can be used from"
	}
	s.audit(r, "login.success", u.Username, how)
}

// mayWorkFrom reports whether st lets accounts with role use it from where
// the request of rc comes from. The networks of the configuration come before
// those of the settings page: a taken-over account cannot change them, and
// whoever runs the server gets back in with them.
func (s *Server) mayWorkFrom(st *core.Settings, role string, rc *reqCtx) bool {
	if role != rbac.RoleAdmin && !(role == rbac.RoleOperator && st.AdminNetworksOperators) {
		return true
	}
	list := s.cfg.AdminNetworks
	if len(list) == 0 {
		list = st.AdminNetworks
	}
	if len(list) == 0 {
		return true
	}
	nets, err := wg.ParsePrefixes(list)
	addr, aerr := netip.ParseAddr(rc.ip)
	ok := err == nil && aerr == nil && !rc.unsure && slices.ContainsFunc(nets, func(n netip.Prefix) bool { return n.Contains(addr) })
	if ok && rc.unnamed {
		s.unnamed.Do(func() {
			s.log.Warn("administration is allowed from the address of a trusted proxy, and a request came from it without X-Forwarded-For: if the proxy never sends that header, everyone behind it may administer", "proxy", rc.ip)
		})
	}
	return ok
}

// sentFrom returns the address that the connection of r comes from: that of
// a proxy, if there is one.
func sentFrom(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, _ := netip.ParseAddr(host)
	return addr.Unmap()
}

// adminAddrs returns the addresses that the host must go on to reach without
// the VPN for r: where the connection comes from and, if that is a proxy on
// the same host, where the proxy says that the request comes from.
func adminAddrs(r *http.Request) []netip.Addr {
	from := sentFrom(r)
	out := []netip.Addr{from}
	if rc := getRC(r); !rc.unsure && ownAddr(from) {
		if a, err := netip.ParseAddr(rc.ip); err == nil && a != from {
			out = append(out, a)
		}
	}
	return out
}

// ownAddr reports whether a is an address of this host.
func ownAddr(a netip.Addr) bool {
	if a.IsLoopback() {
		return true
	}
	own, err := net.InterfaceAddrs()
	return err == nil && slices.ContainsFunc(own, func(o net.Addr) bool {
		p, err := netip.ParsePrefix(o.String())
		return err == nil && p.Addr().Unmap() == a.WithZone("")
	})
}

// cutsOff names the networks of the VPN and behind clients in st, and not in
// had, that rt finds to cut this server off, in the language lang.
func (s *Server) cutsOff(rt *core.Routing, st, had *core.Settings, lang string) []string {
	var out []string
	added := false
	check := func(now, before []string, cuts func(netip.Prefix) (netip.Addr, bool)) {
		old, _ := wg.ParsePrefixes(before)
		for _, n := range now {
			p, err := wg.ParsePrefix(n)
			if err != nil || slices.ContainsFunc(old, func(o netip.Prefix) bool { return o.Masked() == p.Masked() }) {
				continue // the former is said when they are validated
			}
			added = true
			if a, cut := cuts(p.Masked()); cut {
				out = append(out, s.i18n.T(lang, "settings.err_routed_cut", p.Masked().String(), a.String()))
			}
		}
	}
	check(st.Addresses, had.Addresses, rt.CutsOffVPN)
	check(st.RoutedNetworks, had.RoutedNetworks, rt.CutsOff)
	if added && rt.Unknown {
		out = append(out, s.i18n.T(lang, "settings.err_routed_database"))
	}
	return out
}

// routeErrors says that the host has no route to some networks behind
// clients, in the language of r.
func (s *Server) routeErrors(r *http.Request) []string {
	err := s.svc.RouteErr()
	if err == nil {
		return nil
	}
	return []string{s.tr(r, "dashboard.route_error") + " " + err.Error()}
}

// shutsOut returns why the administrator who sent r must not save the
// networks in st, which were had before ("" when they may): they would shut
// themselves out, or nobody, as every request seems to come from a proxy.
func (s *Server) shutsOut(r *http.Request, st, had *core.Settings) string {
	rc := getRC(r)
	if len(st.AdminNetworks) == 0 || slices.Equal(st.AdminNetworks, had.AdminNetworks) {
		return ""
	}
	if _, err := wg.ParsePrefixes(st.AdminNetworks); err != nil {
		return "" // said when they are validated
	}
	if (r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Forwarded") != "") && !s.cfg.TrustedProxy(sentFrom(r)) {
		return "settings.err_admin_proxy"
	}
	// A trusted proxy that did not say whose request this is may never do so.
	if rc.unsure || rc.unnamed {
		return "settings.err_admin_unsure"
	}
	if !s.mayWorkFrom(st, rc.subject.Role, rc) {
		return "settings.err_admin_self"
	}
	return ""
}

// polls reports whether r is made by an open page again and again. It does
// not keep a session from being idle: nobody may be there.
func polls(r *http.Request) bool {
	return r.URL.Path == "/dashboard/live" || strings.HasPrefix(r.URL.Path, "/clients/") && strings.HasSuffix(r.URL.Path, "/stats.json")
}

// senderCheck tells a request that writes many times (an import, a bulk
// action) whether its sender may still write: whether the request's
// session still exists and its account is still enabled, with the role,
// and for a role scoped by groups the groups, it was authorized with.
// Signing the account out, disabling it or changing its role or groups
// then stops a request that is already running, after the write in
// progress. So does a database error (err), which says nothing about the
// sender.
type senderCheck struct {
	s       *Server
	r       *http.Request
	stopped bool
	err     error
}

func (s *Server) senderCheck(r *http.Request) *senderCheck { return &senderCheck{s: s, r: r} }

// ok reports whether the sender may still write; once false it stays false.
func (c *senderCheck) ok() bool {
	if c.stopped || c.err != nil {
		return false
	}
	same, err := c.s.sameSender(c.r.Context(), getRC(c.r))
	if err != nil {
		c.s.log.Error("checking whether the sender of a request may still write failed; nothing more is written", "err", err)
		c.err = err
		return false
	}
	c.stopped = !same
	return same
}

// stoppedNote marks the audit entry of a request that the sender check
// stopped.
func stoppedNote(c *senderCheck) string {
	if c.stopped {
		return " (stopped: the sender was signed out or their account changed)"
	}
	if c.err != nil {
		return " (stopped: the database failed)"
	}
	return ""
}

func (s *Server) sameSender(ctx context.Context, rc *reqCtx) (bool, error) {
	if rc.session == nil || rc.user == nil {
		return false, nil
	}
	sess, err := s.svc.Store.GetSession(ctx, rc.session.IDHash)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	if err != nil || sess.UserID != rc.user.ID || sess.MFAPending || time.Now().Unix() >= sess.ExpiresAt || sess.Ahead(time.Now()) {
		return false, nil
	}
	u, err := s.svc.Store.GetUser(ctx, rc.user.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	if err != nil || u.Disabled {
		return false, nil
	}
	groups, err := s.svc.Store.UserGroupIDs(ctx, u.ID)
	if err != nil {
		return false, err
	}
	now, _, err := s.subjectNow(ctx, u, groups, rc)
	if err != nil {
		return false, err
	}
	if now.Role != rc.subject.Role {
		return false, nil
	}
	switch now.Role {
	case rbac.RoleOperator, rbac.RoleViewer:
		a, b := slices.Clone(now.GroupIDs), slices.Clone(rc.subject.GroupIDs)
		slices.Sort(a)
		slices.Sort(b)
		if !slices.Equal(slices.Compact(a), slices.Compact(b)) {
			return false, nil
		}
	}
	return true, nil
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName("wgsui_session"), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.cfg.SecureCookies(), SameSite: http.SameSiteLaxMode,
	})
}

// startSession creates a new session (always a fresh token, preventing
// fixation) and sets the cookie. Any session in the request is destroyed:
// with want.Replaces, in the transaction that creates the new one. The
// session is created only if the account is still enabled and as want
// requires (store.CreateSession); otherwise it returns store.ErrUserChanged
// or store.ErrNotFound, and sets no cookie.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, u *store.User, mfaPending bool, want store.SessionFor) error {
	rc := getRC(r)
	if rc.session != nil && want.Replaces == "" {
		// The session the request came with ends first; a sign-in that
		// cannot end it creates none.
		if err := s.svc.Store.DeleteSession(r.Context(), rc.session.IDHash); err != nil {
			return err
		}
	}
	token := secure.RandomToken(32)
	now := time.Now()
	exp := now.Add(s.cfg.Session.AbsoluteTimeout)
	if mfaPending {
		exp = now.Add(5 * time.Minute)
	}
	sess := &store.Session{
		IDHash: secure.HashToken(token), UserID: u.ID, MFAPending: mfaPending,
		CreatedAt: now.Unix(), LastSeen: now.Unix(), ExpiresAt: exp.Unix(),
		IP: rc.ip, UserAgent: r.UserAgent(),
	}
	if err := s.svc.Store.CreateSession(r.Context(), sess, want); err != nil {
		if rc.session != nil && want.Replaces == "" {
			// Destroyed above.
			s.clearSessionCookie(w)
			rc.session, rc.rawToken, rc.user = nil, "", nil
		}
		return err
	}
	s.setSessionCookie(w, token)
	rc.session, rc.rawToken, rc.user = sess, token, u
	return nil
}

// newToken returns another token for the session of r, which goes on when its
// user sets a new password, and its hash, for the change of the password. Once
// that is saved, use makes it the token of the session: whoever has a copy of
// its cookie is signed out like the other sessions.
func (s *Server) newToken(w http.ResponseWriter, r *http.Request) (hash string, use func()) {
	token := secure.RandomToken(32)
	hash = secure.HashToken(token)
	return hash, func() {
		rc := getRC(r)
		renewed := *rc.session
		renewed.IDHash = hash
		s.stepUp.move(rc.session.IDHash, hash)
		s.setSessionCookie(w, token)
		rc.session, rc.rawToken = &renewed, token
	}
}

func (s *Server) setSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName("wgsui_session"), Value: token, Path: "/",
		HttpOnly: true, Secure: s.cfg.SecureCookies(), SameSite: http.SameSiteLaxMode,
	})
}

// mfaAttemptsPerHour bounds second-factor guesses per account: with a
// 6-digit code and a window of three codes, this keeps the chance of
// guessing below 0.1% per day, and below 0.3% with confirmsPerHour, for
// whoever has many sessions. Whoever knows only the password can use up
// the attempts at sign-in, so those of the sessions that are signed in, to
// confirm an identity or change the password, are counted on their own: each
// session has as many, so that whoever has one of them does not use up those
// of the others, and all together have confirmsPerHour.
const (
	mfaAttemptsPerHour = 10
	confirmsPerHour    = 3 * mfaAttemptsPerHour
)

// mayConfirm reports whether the session of rc may try once more to confirm
// the identity of its user, with something that it could guess.
func (s *Server) mayConfirm(rc *reqCtx) bool {
	return s.mfa.Allow("confirm:"+rc.session.IDHash) && s.mfaSession.Allow(rc.session.IDHash) && s.mfaUser.Allow(rc.user.ID)
}

// writesPerHour bounds what a user who is no administrator can change. Each
// change is recorded, and most are applied to the interface and the firewall,
// one after the other for everyone.
const writesPerHour = 300

// ownWritesPerHour is the limit for each of a user's sessions to change their
// own account (see ownAccount), and secretsPerHour the one for each user to
// see or download client configurations. Each of these is recorded too.
const (
	ownWritesPerHour = 100
	secretsPerHour   = 300
)

// addressChangesPerDay bounds how often a user can change the email address
// of their own account: each change writes to the address before, and tells
// whether another account has the new one.
const addressChangesPerDay = 5

// ipKey is the rate-limiting key for a client address: IPv6 clients are
// limited per /64, since one host commonly holds a whole /64.
func ipKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Unmap().Is4() {
		return ip
	}
	p, _ := a.WithZone("").Prefix(64)
	return p.String()
}

// networkSignIns is how many times as many sign-ins as from one address come
// from a whole IPv6 /48: whoever has one has 65,536 networks to send from.
const networkSignIns = 10

// maySignIn counts a sign-in from ip and reports whether it may go on.
func (s *Server) maySignIn(ip string) bool {
	if !s.loginIP.Allow(ipKey(ip)) {
		return false
	}
	a, err := netip.ParseAddr(ip)
	return err != nil || a.Unmap().Is4() || s.loginNet.Allow(networkKey(ip))
}

// networkKey is the network that ip is of, as one organization or provider has
// it: those of one network take turns when many sign in at the same time.
func networkKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a, bits := a.Unmap().WithZone(""), 48
	if a.Is4() {
		bits = 24
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

// clientIP returns the client address, honouring X-Forwarded-For only from
// configured trusted proxies. It is unsure when one of these names a client
// whose address cannot be read: then it is that of the proxy, which says
// nothing about where the client is.
func (s *Server) clientIP(r *http.Request) (_ string, unsure bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return host, false
	}
	// Trust is decided on the address with its zone: a link-local address
	// names a host only together with its interface. The zone names an
	// interface of the host that wrote it and can be of any length, so the
	// address returned never carries one.
	addr = addr.Unmap()
	if !s.cfg.HasTrustedProxies() || !s.cfg.TrustedProxy(addr) {
		return addr.WithZone("").String(), false
	}
	// Walk X-Forwarded-For from the right, skipping trusted proxies. A
	// forwarded address with a zone names an interface of another host:
	// it is never a trusted proxy.
	xff := r.Header.Values("X-Forwarded-For")
	if len(xff) == 0 {
		return addr.WithZone("").String(), false
	}
	parts := strings.Split(strings.Join(xff, ","), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		a, ok := forwardedAddr(parts[i])
		if !ok {
			// Those before it are what the client may have written.
			return addr.WithZone("").String(), true
		}
		if a.Zone() != "" || !s.cfg.TrustedProxy(a) {
			return a.Unmap().WithZone("").String(), false
		}
		addr = a.Unmap()
	}
	return addr.WithZone("").String(), false
}

// forwardedAddr reads an entry of X-Forwarded-For: an address, to which some
// proxies add the port, and then or always brackets if it is of IPv6.
func forwardedAddr(v string) (netip.Addr, bool) {
	v = strings.TrimSpace(v)
	if a, err := netip.ParseAddr(v); err == nil {
		return a, true
	}
	if p, err := netip.ParseAddrPort(v); err == nil {
		return p.Addr(), true
	}
	if in, ok := strings.CutPrefix(v, "["); ok {
		if in, ok = strings.CutSuffix(in, "]"); ok {
			a, err := netip.ParseAddr(in)
			return a, err == nil && a.Is6()
		}
	}
	return netip.Addr{}, false
}

// securityHeaders sets strict browser security headers on every response.
func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		img := "'self' data:"
		if s.gravatarEnabled(r) {
			img += " https://www.gravatar.com"
		}
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src "+img+
			"; connect-src 'self'; font-src 'self'; manifest-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if s.cfg.SecureCookies() {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "no-store")
			h.Set("Pragma", "no-cache")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) gravatarEnabled(r *http.Request) bool {
	st := s.settings(r)
	return st != nil && st.Gravatar
}

// requires2FA reports whether users with role must use a second factor.
// Settings that cannot be read require it of everyone: a database error or
// an unreadable value must not switch mandatory 2FA off.
func (s *Server) requires2FA(r *http.Request, role string) bool {
	st := s.settings(r)
	return st == nil || st.Requires2FA(role)
}

// requiresPasskey reports whether users with role must sign in with a
// passkey. Like requires2FA, settings that cannot be read require it of
// everyone; without passkeys (see auth.NewPasskeys) nobody can be
// required to use them, and requires2FA still applies.
func (s *Server) requiresPasskey(r *http.Request, role string) bool {
	if s.passkeys == nil {
		return false
	}
	st := s.settings(r)
	return st == nil || st.RequiresPasskey(role)
}

// needsPasskey reports whether u must still enrol a passkey: one made for
// another host name (see store.SetPasskeySite) does not count.
func (s *Server) needsPasskey(r *http.Request, u *store.User) bool {
	return !s.usesPasskey(u) && s.requiresPasskey(r, u.Role)
}

// needs2FA reports whether u must still enrol a second factor that can be
// used on this server.
func (s *Server) needs2FA(r *http.Request, u *store.User) bool {
	return !u.Usable2FA() && s.requires2FA(r, u.Role)
}

// settings returns cached runtime settings for the request.
func (s *Server) settings(r *http.Request) *core.Settings {
	rc := getRC(r)
	if rc.settings == nil {
		st, err := s.svc.Settings(r.Context())
		if err != nil {
			return nil
		}
		rc.settings = &st
	}
	return rc.settings
}

// csrfOf says, in the form token of a page, which account the page is shown to.
func (rc *reqCtx) csrfOf() string { return secure.HashToken(rc.csrf + rc.user.ID)[:16] }

// csrfMiddleware validates the CSRF token on state-changing requests.
func (s *Server) csrfMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !changes(r) {
			next.ServeHTTP(w, r)
			return
		}
		rc := getRC(r)
		if rc.bodyErr != nil {
			status := http.StatusBadRequest
			if errors.As(rc.bodyErr, new(*http.MaxBytesError)) {
				status = http.StatusRequestEntityTooLarge
			}
			s.errorPage(w, r, status, "error.bad_request")
			return
		}
		token, sent := r.Header.Get("X-CSRF-Token"), r.PostFormValue("csrf_token")
		if token == "" {
			token = sent
		}
		token, of, _ := strings.Cut(token, ".")
		// A page of somebody who was signed in before is not sent as the
		// account that is now. Signing out always works.
		others := of != "" && rc.user != nil && !secure.Equal(of, rc.csrfOf()) && r.URL.Path != "/logout"
		c, err := r.Cookie(s.cookieName("wgsui_csrf"))
		if err != nil || token == "" || !secure.Equal(token, c.Value) || !secure.Equal(token, rc.csrf) || others {
			s.log.Warn("CSRF validation failed", "path", logPath(r), "ip", rc.ip)
			s.errorPage(w, r, http.StatusForbidden, "error.csrf")
			return
		}
		// A sign-in with such a name is an attempt, and recorded as one.
		if rc.user != nil && !plainValues(r.PostForm) {
			s.errorPage(w, r, http.StatusBadRequest, "error.bad_request")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if err, ok := v.(error); ok && errors.Is(err, http.ErrAbortHandler) {
					panic(v)
				}
				s.log.Error("panic", "value", v, "stack", string(debug.Stack()))
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// gatePaths are reachable while a user must change their password or
// enrol in 2FA (enrolment may first ask them to confirm their identity).
var gatePaths = []string{"/profile/password", "/profile/2fa", "/profile/2fa/setup", "/profile/2fa/enable",
	"/profile/passkeys/begin", "/profile/passkeys", "/reauth", "/reauth/passkey/begin", "/reauth/passkey", "/logout"}

// authed requires a fully authenticated session and enforces the password
// change and mandatory 2FA gates.
func (s *Server) authed(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := getRC(r)
		if rc.sessionErr != nil {
			s.serverError(w, r, rc.sessionErr)
			return
		}
		if rc.user == nil || rc.session == nil {
			if r.Header.Get("HX-Request") == "true" {
				w.Header().Set("HX-Redirect", "/login")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if changes(r) {
				back := s.pageOf(r)
				if back == "/reauth" { // signing in is what it asks for
					back = safeNext(r.PostFormValue("next"))
				}
				// Say so, or it looks as if it had been done.
				http.Redirect(w, r, "/login?error=login.err_not_saved&next="+urlQueryEscape(back), http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, "/login?next="+urlQueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
			return
		}
		if rc.session.MFAPending {
			gate(w, r, "/login/2fa")
			return
		}
		if !containsStr(gatePaths, r.URL.Path) {
			// Without sign-in by password, nobody needs to know it.
			if rc.user.MustChangePassword && rc.user.PasswordHash != "" && s.cfg.Auth.LocalLogin {
				gate(w, r, "/profile/password")
				return
			}
			if s.needs2FA(r, rc.user) || s.needsPasskey(r, rc.user) {
				gate(w, r, "/profile/2fa")
				return
			}
		}
		if changes(r) && !s.mayWrite(w, r) {
			return
		}
		h(w, r)
	})
}

// gate sends the user of r to the page at to first: the whole browser, as htmx
// would put that page into the part that it asked for.
func gate(w http.ResponseWriter, r *http.Request, to string) {
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Redirect", to)
		w.WriteHeader(http.StatusForbidden)
		return
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// mayWrite counts a change that the user of r is about to make, and refuses
// the request when they made too many.
func (s *Server) mayWrite(w http.ResponseWriter, r *http.Request) bool {
	rc := getRC(r)
	if rc.subject.IsAdmin() {
		return true
	}
	limit, key := s.writes, rc.user.ID
	if ownAccount(r.URL.Path) {
		limit, key = s.ownWrites, rc.session.IDHash
	}
	if !limit.Allow(key) {
		s.errorPage(w, r, http.StatusTooManyRequests, "error.rate_limited")
		return false
	}
	return true
}

// ownAccount reports whether a change at path is one of the user's own
// account. These secure it, so they are counted by session: they must work
// also when someone else who is signed in to the account used up its limit.
func ownAccount(path string) bool {
	return containsStr(gatePaths, path) || path == "/profile" || strings.HasPrefix(path, "/profile/")
}

// perm requires the role permission p (object scoping happens in handlers).
func (s *Server) perm(p rbac.Permission, h http.HandlerFunc) http.Handler {
	return s.authed(func(w http.ResponseWriter, r *http.Request) {
		if !getRC(r).subject.Can(p) {
			s.forbidden(w, r)
			return
		}
		h(w, r)
	})
}

// safeNext returns next if it is a path on this site, otherwise "/".
func safeNext(next string) string {
	if isLocalURL(next) {
		return next
	}
	return "/"
}

// isLocalURL reports whether next is a path on this site.
//
// Browsers treat a backslash like a slash, and http.Redirect cleans the path
// ("/a/../\x" becomes "/\x", which browsers read as "//x", another site).
// So backslashes and control characters are refused wherever they appear,
// not only at the start.
func isLocalURL(next string) bool {
	if next == "" || len(next) > 512 || next[0] != '/' || strings.HasPrefix(next, "//") || strings.HasPrefix(next, "/\\") {
		return false
	}
	for i := 0; i < len(next); i++ {
		if c := next[i]; c == '\\' || c < 0x20 || c == 0x7f {
			return false
		}
	}
	u, err := url.Parse(next)
	return err == nil && u.Scheme == "" && u.Host == "" && u.User == nil
}

// redirect issues a 303 redirect (htmx aware).
func redirect(w http.ResponseWriter, r *http.Request, to string) {
	if r.Header.Get("HX-Request") == "true" {
		w.Header().Set("HX-Redirect", to)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (s *Server) audit(r *http.Request, action, target, details string) {
	rc := getRC(r)
	s.svc.Audit(r.Context(), rc.user, rc.ip, action, target, details)
}

// auditSecret records that a secret is about to be shown or sent, and
// reports whether it may be: when the entry cannot be written, or a user who
// is no administrator asked too often, the secret is not sent and the
// request fails.
func (s *Server) auditSecret(w http.ResponseWriter, r *http.Request, action, target, details string) bool {
	rc := getRC(r)
	if rc.user != nil && !rc.subject.IsAdmin() && !s.secrets.Allow(rc.user.ID) {
		s.errorPage(w, r, http.StatusTooManyRequests, "error.rate_limited")
		return false
	}
	if err := s.svc.AuditErr(r.Context(), rc.user, rc.ip, action, target, details); err != nil {
		s.serverError(w, r, err)
		return false
	}
	return true
}

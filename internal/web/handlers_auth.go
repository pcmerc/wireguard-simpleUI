package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/i18n"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

type loginData struct {
	Username   string
	Next       string
	LocalLogin bool
	// Passkeys offers the sign-in with a passkey alone.
	Passkeys  bool
	Providers []*auth.Provider
	CanReset  bool
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request, status int, username, errKey string) {
	p := &Page{Title: "login.title", AuthCentered: true, Data: loginData{
		Username: username, Next: safeNext(r.FormValue("next")), LocalLogin: s.cfg.Auth.LocalLogin,
		Passkeys: s.cfg.Auth.LocalLogin && s.passkeys != nil, Providers: s.provList,
		CanReset: s.resetAvailable(r),
	}}
	if errKey != "" {
		p.Errors = []string{errKey}
	}
	s.render(w, r, status, "login", p)
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	rc := getRC(r)
	if rc.user != nil && rc.session != nil && !rc.session.MFAPending {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	// Only a key there is a text for: any other would be shown as sent,
	// and a link could put words on the sign-in page.
	errKey := ""
	if e := r.URL.Query().Get("error"); strings.HasPrefix(e, "login.err_") && s.i18n.T(i18n.Fallback, e) != e {
		errKey = e
	}
	s.loginPage(w, r, http.StatusOK, "", errKey)
}

// signInWait is how long a sign-in waits for others with the same name. The
// rate limits let few of them wait at a time, each for the check of a password.
const signInWait = 20 * time.Second

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	rc := getRC(r)
	// A session that is sent along does not make a sign-in go first.
	ctx := auth.From(r.Context(), networkKey(rc.ip), false)
	if !s.cfg.Auth.LocalLogin {
		s.forbidden(w, r)
		return
	}
	username := core.NormalizeUsername(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	// Trimmed again after the cut: MySQL compares names ignoring trailing
	// spaces, which would give one account many rate-limit keys.
	username = core.NormalizeUsername(truncateStr(username, 128))
	refused := func(status int) {
		// Counted in the summary, by account, whether the account
		// exists or not: the same work either way.
		account := ""
		if u, err := s.svc.Store.GetUserByUsername(ctx, username); err == nil {
			account = u.Username
		}
		s.countRateLimited(r, account)
		s.loginPage(w, r, status, username, "login.err_rate_limited")
	}
	if !s.maySignIn(rc.ip) || !s.loginUser.Allow(username) {
		refused(http.StatusTooManyRequests)
		return
	}
	// One password at a time for a name: of guesses sent at the same moment,
	// each would otherwise find the account as it was before the first of
	// them locked it. For names without an account too, so that the time an
	// answer takes does not tell which exist.
	wait, cancel := context.WithTimeout(ctx, signInWait)
	defer cancel()
	release, ok := s.signIns.Lock(wait, username)
	if !ok {
		refused(http.StatusServiceUnavailable)
		return
	}
	defer release()
	// A password that was not checked, because too many others wait, is not a
	// wrong one: it neither counts towards a lockout nor says whether there
	// is such an account.
	busy := func() {
		release()
		refused(http.StatusServiceUnavailable)
	}
	// Not held while the answer is sent, which can take as long as the
	// client likes.
	invalid := func() {
		release()
		// One generic message: never reveal whether the user exists, is
		// disabled or locked.
		s.loginPage(w, r, http.StatusUnauthorized, username, "login.err_invalid")
	}
	u, err := s.svc.Store.GetUserByUsername(ctx, username)
	// PostgreSQL gives another error for a name that nobody can have.
	if err != nil && !errors.Is(err, store.ErrNotFound) && plainText(username) {
		release()
		s.serverError(w, r, err)
		return
	}
	if err != nil {
		if auth.VerifyDummy(wait, password) != nil {
			busy()
			return
		}
		s.auditFailure(r, "login.failed", username, "unknown user")
		invalid()
		return
	}
	ok, err = auth.VerifyPassword(wait, u.PasswordHash, password)
	if err != nil {
		busy()
		return
	}
	locked := u.Locked(time.Now())
	if !ok || locked || u.Disabled {
		reason := "bad password"
		switch {
		case locked:
			reason = "account locked"
		case u.Disabled && ok:
			reason = "account disabled"
		}
		if !ok && !locked {
			failures := u.FailedLogins + 1
			until := int64(0)
			if d := auth.LockoutDuration(failures, int64(s.cfg.Auth.LockoutThreshold)); d > 0 {
				until = time.Now().Add(d).Unix()
				reason += fmt.Sprintf("; locked for %s", d)
			}
			_ = s.svc.Store.RecordLoginFailure(ctx, u.ID, until)
			if until > 0 {
				// At most one lockout email per account and hour.
				if first, _ := s.svc.Store.MarkNotified(ctx, "lockout", fmt.Sprintf("%s:%d", u.ID, time.Now().Unix()/3600)); first {
					s.svc.NotifySecurity(ctx, u, core.NoticeLocked, rc.ip)
				}
			}
		}
		s.auditAccountFailure(r, u, "login.failed", reason)
		invalid()
		return
	}
	// Only if the password is still the one checked, and the account
	// still enabled: a sign-in that checked the password an administrator
	// reset meanwhile, or that ran into a disable, gets no session.
	switch err := s.startSession(w, r, u, u.Has2FA(), store.SessionFor{PasswordHash: u.PasswordHash}); {
	case errors.Is(err, store.ErrUserChanged), errors.Is(err, store.ErrNotFound):
		s.auditAccountFailure(r, u, "login.failed", "account changed during sign-in")
		invalid()
		return
	case err != nil:
		release()
		s.serverError(w, r, err)
		return
	}
	_ = s.svc.Store.RecordLoginSuccess(ctx, u.ID)
	release()
	next := safeNext(r.PostFormValue("next"))
	if u.Has2FA() {
		s.audit(r, "login.password_ok", username, "awaiting second factor")
		http.Redirect(w, r, "/login/2fa?next="+urlQueryEscape(next), http.StatusSeeOther)
		return
	}
	s.markRecentAuth(r)
	s.auditSignIn(r, u, "password")
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// mfaData is the second sign-in step's page.
type mfaData struct {
	Next string
	// Passkey offers the account's passkeys; Code takes an authenticator
	// app code (otherwise only a recovery code).
	Passkey, Code bool
}

func (s *Server) mfaPage(w http.ResponseWriter, r *http.Request, status int, errKey string) {
	u := getRC(r).user
	p := &Page{Title: "mfa.title", Data: mfaData{Next: safeNext(r.FormValue("next")), Passkey: s.usesPasskey(u), Code: s.totpAccepted(r, u)}}
	if errKey != "" {
		p.Errors = []string{errKey}
	}
	s.render(w, r, status, "login_2fa", p)
}

func (s *Server) handleMFAPage(w http.ResponseWriter, r *http.Request) {
	rc := getRC(r)
	if rc.session == nil || !rc.session.MFAPending {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.mfaPage(w, r, http.StatusOK, "")
}

func (s *Server) handleMFA(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rc := getRC(r)
	if rc.session == nil || !rc.session.MFAPending {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	u := rc.user
	fail := func(status int, key string) { s.mfaPage(w, r, status, key) }
	// Per session, per network and per account: an attacker who knows the
	// password cannot spread code guesses over many sessions or addresses.
	if !s.mfa.Allow(rc.session.IDHash) || !s.mfa.Allow("ip:"+ipKey(rc.ip)) || !s.mfaSignIn.Allow(u.ID) {
		// Too many attempts: kill the half-authenticated session.
		_ = s.svc.Store.DeleteSession(ctx, rc.session.IDHash)
		s.clearSessionCookie(w)
		s.audit(r, "login.mfa_rate_limited", u.Username, "")
		http.Redirect(w, r, "/login?error=login.err_rate_limited", http.StatusSeeOther)
		return
	}
	code := strings.TrimSpace(r.PostFormValue("code"))
	verified, method, details := false, "", ""
	var err error // of the database: the code may be right
	switch digits := len(strings.ReplaceAll(code, " ", "")) == 6; {
	case digits && !s.totpAccepted(r, u):
		// Once a role that must use passkeys has one, an app code (which
		// a fake sign-in page can ask for) no longer signs it in.
		if u.TOTPEnabled {
			details = "authenticator app code refused: passkey required"
		}
	case digits:
		if secret, e := s.svc.Box.OpenString(u.TOTPSecret, "user:"+u.ID+":totp"); e == nil {
			if step, ok := auth.ValidateTOTP(secret, code, time.Now()); ok {
				// Reject replays of an already used code.
				verified, err = s.svc.Store.AdvanceTOTPStep(ctx, u.ID, step)
				method = "totp"
			}
		}
	case code != "":
		verified, err = s.svc.Store.UseRecoveryCode(ctx, u.ID, auth.HashRecoveryCode(s.svc.Box, u.ID, code))
		method = "recovery code"
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !verified {
		s.audit(r, "login.mfa_failed", u.Username, details)
		fail(http.StatusUnauthorized, "mfa.err_invalid")
		return
	}
	// Rotate the session id, replacing the half-authenticated session: only
	// if it still exists (a password reset, a 2FA reset or a disable ends
	// it) and the password is still the one it was created for.
	switch err := s.startSession(w, r, u, false, store.SessionFor{PasswordHash: u.PasswordHash, Replaces: rc.session.IDHash}); {
	case errors.Is(err, store.ErrUserChanged), errors.Is(err, store.ErrNotFound):
		_ = s.svc.Store.DeleteSession(ctx, rc.session.IDHash)
		s.clearSessionCookie(w)
		s.audit(r, "login.mfa_failed", u.Username, "account changed during sign-in")
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	s.markRecentAuth(r)
	s.auditSignIn(r, u, "second factor: "+method)
	http.Redirect(w, r, safeNext(r.PostFormValue("next")), http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	rc := getRC(r)
	if rc.sessionErr != nil {
		s.serverError(w, r, rc.sessionErr) // as below
		return
	}
	if rc.session != nil {
		// A session that could not be ended still works: say so, rather
		// than clear the cookie and seem signed out.
		if err := s.svc.Store.DeleteSession(r.Context(), rc.session.IDHash); err != nil {
			s.serverError(w, r, err)
			return
		}
		if rc.user != nil {
			s.audit(r, "logout", rc.user.Username, "")
		}
	}
	s.clearSessionCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handleLang(w http.ResponseWriter, r *http.Request) {
	s.setLang(w, r.URL.Query().Get("l"))
	http.Redirect(w, r, safeNext(r.URL.Query().Get("next")), http.StatusSeeOther)
}

// setLang remembers the language l in the browser, if there is one.
func (s *Server) setLang(w http.ResponseWriter, l string) {
	if s.i18n.Has(l) {
		http.SetCookie(w, &http.Cookie{Name: "wgsui_lang", Value: l, Path: "/", MaxAge: 365 * 86400,
			HttpOnly: true, Secure: s.cfg.SecureCookies(), SameSite: http.SameSiteLaxMode})
	}
}

// inLang is h, for a page whose address has a secret: it changes the language
// itself, so that the secret is not in the query of /lang, which proxies log
// under another path.
func (s *Server) inLang(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if l := r.URL.Query().Get("lang"); l != "" {
			s.setLang(w, l)
			http.Redirect(w, r, safeNext(r.URL.Path), http.StatusSeeOther)
			return
		}
		h(w, r)
	}
}

// ---- SSO ----

// maxAnswered bounds the single sign-ons remembered as answered; when there
// are more, the oldest are forgotten first.
const maxAnswered = 20000

// answeredSSO remembers the single sign-ons whose callback was answered, by
// their state, for as long as a state is valid: each is answered once.
type answeredSSO struct {
	mu    sync.Mutex
	seen  map[string]bool // by hash, so that a long state takes no more room
	order []answeredState
}

type answeredState struct {
	key string
	at  time.Time
}

// first records that the sign-on with state is answered at now, and reports
// whether it was not before.
func (a *answeredSSO) first(state string, now time.Time) bool {
	k := secure.HashToken("sso:" + state)
	a.mu.Lock()
	defer a.mu.Unlock()
	drop := 0
	for drop < len(a.order) && (len(a.order)-drop >= maxAnswered || now.Sub(a.order[drop].at) > 2*auth.StateTTL) {
		delete(a.seen, a.order[drop].key)
		drop++
	}
	a.order = a.order[drop:]
	if a.seen[k] {
		return false
	}
	if a.seen == nil {
		a.seen = map[string]bool{}
	}
	a.seen[k] = true
	a.order = append(a.order, answeredState{k, now})
	return true
}

type ssoCookie struct {
	auth.LoginState
	Next string `json:"x"`
	// StepUp is set when the sign-in confirms the user's identity for a
	// sensitive action ("Confirm it's you").
	StepUp bool `json:"su,omitempty"`
}

const ssoAAD = "sso:state"

func (s *Server) handleSSOStart(w http.ResponseWriter, r *http.Request) {
	p, ok := s.providers[r.PathValue("provider")]
	if !ok {
		s.notFound(w, r)
		return
	}
	if !s.maySignIn(getRC(r).ip) {
		http.Redirect(w, r, "/login?error=login.err_rate_limited", http.StatusSeeOther)
		return
	}
	stepUp := r.URL.Query().Get("reauth") == "1"
	u, st, err := p.AuthURL(r.Context(), stepUp)
	if err != nil {
		s.log.Error("SSO start failed", "provider", p.Cfg.ID, "err", err)
		http.Redirect(w, r, "/login?error=login.err_sso", http.StatusSeeOther)
		return
	}
	raw, _ := json.Marshal(ssoCookie{LoginState: *st, Next: safeNext(r.URL.Query().Get("next")), StepUp: stepUp})
	sealed, err := s.svc.Box.Seal(raw, ssoAAD)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName("wgsui_sso"), Value: sealed, Path: "/", MaxAge: int(auth.StateTTL.Seconds()),
		HttpOnly: true, Secure: s.cfg.SecureCookies(), SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, u, http.StatusFound)
}

func (s *Server) handleSSOCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, ok := s.providers[r.PathValue("provider")]
	if !ok {
		s.notFound(w, r)
		return
	}
	// Apart from the limit of sign-ins started, which one user's failed
	// passwords may have reached while they were at the provider.
	if !s.ssoCallback.Allow(ipKey(getRC(r).ip)) {
		s.countRateLimited(r, "")
		http.Redirect(w, r, "/login?error=login.err_rate_limited", http.StatusSeeOther)
		return
	}
	// fail records a refused sign-in; account is the existing account it
	// was for, if known.
	failFor := func(account *store.User, reason string, err error) {
		s.log.Warn("SSO login rejected", "provider", p.Cfg.ID, "reason", reason, "err", err)
		if account != nil {
			s.auditAccountFailure(r, account, "login.sso_failed", "sso: "+p.Cfg.ID+": "+reason)
		} else {
			s.auditFailure(r, "login.sso_failed", p.Cfg.ID, reason)
		}
		http.Redirect(w, r, "/login?error=login.err_sso", http.StatusSeeOther)
	}
	fail := func(reason string, err error) { failFor(nil, reason, err) }
	c, err := r.Cookie(s.cookieName("wgsui_sso"))
	// The state cookie is single use.
	http.SetCookie(w, &http.Cookie{Name: s.cookieName("wgsui_sso"), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.cfg.SecureCookies(), SameSite: http.SameSiteLaxMode})
	if err != nil {
		fail("missing state cookie", err)
		return
	}
	raw, err := s.svc.Box.Open(c.Value, ssoAAD)
	if err != nil {
		fail("invalid state cookie", err)
		return
	}
	var st ssoCookie
	if err := json.Unmarshal(raw, &st); err != nil {
		fail("invalid state cookie", err)
		return
	}
	if e := r.URL.Query().Get("error"); e != "" {
		fail("provider returned an error", errors.New(truncateStr(e, 100)))
		return
	}
	// A cleared cookie can be sent again: the server remembers which
	// sign-ins were answered, as each answer asks the provider for tokens.
	if !s.ssoAnswered.first(st.State, s.now()) {
		fail("the sign-in was answered before", nil)
		return
	}
	id, err := p.Exchange(ctx, &st.LoginState, r.URL.Query().Get("state"), r.URL.Query().Get("code"))
	if err != nil {
		fail("exchange failed", err)
		return
	}
	decision := p.Authorize(id)
	if !decision.Allowed {
		if id.GroupsErr != nil && len(p.Cfg.RoleMappings)+len(p.Cfg.GroupMappings) > 0 {
			// One of the groups may allow it, but the provider did not tell.
			fail(s.ssoGroupsUnknown(p, id.Email, id.GroupsErr).Error(), nil)
			return
		}
		fail("identity not on allowlist: "+id.Email, nil)
		return
	}
	u, err := s.resolveSSOUser(r, p, id, decision)
	if err != nil {
		var ae *ssoAccountError
		if errors.As(err, &ae) {
			failFor(ae.user, ae.reason, nil)
		} else {
			s.serverError(w, r, err)
		}
		return
	}
	// Read again: an administrator may have disabled the account or reset
	// its 2FA while the sign-in was running.
	if fresh, err := s.svc.Store.GetUser(ctx, u.ID); errors.Is(err, store.ErrNotFound) {
		failFor(u, "account no longer exists: "+u.Username, nil)
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	} else if u = fresh; u.Disabled {
		failFor(u, "account disabled: "+u.Username, nil)
		return
	}
	// And once more with the session: only for an enabled account, and
	// while the identity is still linked to it.
	switch err := s.startSession(w, r, u, u.Has2FA(), store.SessionFor{SSOProvider: p.Cfg.ID, SSOSubject: id.Subject}); {
	case errors.Is(err, store.ErrUserChanged), errors.Is(err, store.ErrNotFound):
		failFor(u, "account changed during sign-in: "+u.Username, nil)
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	_ = s.svc.Store.RecordLoginSuccess(ctx, u.ID)
	if u.Has2FA() {
		http.Redirect(w, r, "/login/2fa?next="+urlQueryEscape(st.Next), http.StatusSeeOther)
		return
	}
	// A confirmation counts only when the provider was made to authenticate
	// the user again (checked in Exchange), or when GitHub is all the account
	// has. An ordinary SSO sign-in may have been silent.
	if st.StepUp && ssoProvesIdentity(p, u) {
		s.markRecentAuth(r)
		s.audit(r, "reauth.success", u.Username, "sso: "+p.Cfg.ID)
	}
	s.auditSignIn(r, u, "sso: "+p.Cfg.ID)
	http.Redirect(w, r, safeNext(st.Next), http.StatusSeeOther)
}

// ssoDisabled refuses a single sign-on to the disabled account u.
func ssoDisabled(u *store.User) error {
	return &ssoAccountError{u, "account disabled: " + u.Username}
}

// ssoDisplayName makes a provider's name fit the display name field: control
// characters become spaces, white space is collapsed and the result is cut
// to 128 characters. A name that still does not fit is dropped.
func ssoDisplayName(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(name, ""))
	name = strings.Join(strings.Fields(name), " ")
	if r := []rune(name); len(r) > 128 {
		name = strings.TrimSpace(string(r[:128]))
	}
	if clean, ok := core.CleanText(name, 128); ok {
		return clean
	}
	return ""
}

// ssoAccountError refuses a single sign-on, for the existing account user if
// there is one.
type ssoAccountError struct {
	user   *store.User
	reason string
}

func (e *ssoAccountError) Error() string { return e.reason }

func ssoRefused(reason string) error { return &ssoAccountError{nil, reason} }

// resolveSSOUser finds, links or provisions the account for an identity. An
// error that is no ssoAccountError refuses nobody: the database failed.
func (s *Server) resolveSSOUser(r *http.Request, p *auth.Provider, id *auth.Identity, d auth.Decision) (*store.User, error) {
	ctx := r.Context()
	var u *store.User
	if link, err := s.svc.Store.GetSSOIdentity(ctx, p.Cfg.ID, id.Subject); err == nil {
		if u, err = s.svc.Store.GetUser(ctx, link.UserID); errors.Is(err, store.ErrNotFound) {
			return nil, ssoRefused("linked account no longer exists")
		} else if err != nil {
			return nil, err
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if u == nil {
		// Link a pre-created account with the same email address, but only
		// if an administrator confirmed that address: users can type any
		// address into their profile, and linking on it would hand the
		// identity (and its mapped role) to whoever typed it.
		matches, err := s.svc.Store.FindUsersByEmail(ctx, id.Email)
		if err != nil {
			return nil, err
		}
		switch {
		case len(matches) == 1 && !matches[0].EmailVerified:
			return nil, &ssoAccountError{matches[0], "account " + matches[0].Username + " has this email address, but nobody confirmed that it is theirs; an administrator must confirm it if the account is this person's, and otherwise remove it from that account"}
		case len(matches) == 1 && matches[0].Disabled:
			return nil, ssoDisabled(matches[0])
		case len(matches) == 1:
			u = matches[0]
			// An account the provider already links is not linked again
			// by address: the address may now belong to someone else.
			// The address is checked again under the account's lock: an
			// administrator may have disabled the account, or withdrawn or
			// changed its address, since it was found.
			err := s.svc.Store.LinkSSOIdentityByEmail(ctx, &store.SSOIdentity{Provider: p.Cfg.ID, Subject: id.Subject, UserID: u.ID, Email: id.Email}, u.Email)
			switch {
			case errors.Is(err, store.ErrProviderLinked):
				return nil, &ssoAccountError{u, "account " + u.Username + " is already linked to another " + p.Cfg.ID + " identity; an administrator must unlink it first"}
			case errors.Is(err, store.ErrUserChanged):
				return nil, &ssoAccountError{u, "account " + u.Username + " was changed during the sign-in; try again"}
			case errors.Is(err, store.ErrNotFound):
				return nil, ssoRefused("account " + u.Username + " no longer exists")
			case err != nil:
				return nil, err
			}
			s.audit(r, "user.sso_linked", u.Username, fmt.Sprintf("sso %s, subject %s", p.Cfg.ID, id.Subject))
			s.svc.NotifySecurity(ctx, u, core.NoticeSSOLinked, getRC(r).ip, p.Cfg.DisplayName)
		case len(matches) > 1:
			return nil, ssoRefused("several accounts share this email address")
		case p.Cfg.AutoCreate:
			if len(p.Cfg.RoleMappings)+len(p.Cfg.GroupMappings) > 0 && id.GroupsErr != nil {
				return nil, s.ssoGroupsUnknown(p, id.Email, id.GroupsErr)
			}
			if !rbac.ValidRole(d.Role) {
				d.Role = rbac.RoleUser
			}
			username, err := s.uniqueUsername(r, id)
			if err != nil {
				return nil, err
			}
			var groups []string
			if len(p.Cfg.GroupMappings) > 0 {
				if groups, err = s.ssoGroups(r, username, d.GroupNames); err != nil {
					return nil, err
				}
			}
			u = &store.User{Username: username, Email: id.Email, EmailVerified: true, DisplayName: ssoDisplayName(id.Name), Role: d.Role, ClientQuota: -1}
			// Created, linked and put into its groups in one step: a
			// concurrent sign-in with the same address finds the account
			// already linked, and none finds it without its groups, which
			// later ones do not have to apply (sync_on_login).
			groups, err = s.svc.Store.CreateSSOUser(ctx, u, &store.SSOIdentity{Provider: p.Cfg.ID, Subject: id.Subject, Email: id.Email}, groups)
			if errors.Is(err, store.ErrEmailInUse) {
				return nil, ssoRefused("an account with this email address was created meanwhile")
			} else if errors.Is(err, store.ErrConflict) {
				return nil, ssoRefused("an account with the name " + username + " was created meanwhile; try again")
			} else if err != nil {
				return nil, err
			}
			s.audit(r, "user.provisioned", username, fmt.Sprintf("sso %s, role %s", p.Cfg.ID, d.Role))
			s.auditSSOGroups(r, u, nil, groups)
			return u, nil
		default:
			return nil, ssoRefused("no account for " + id.Email + " and auto_create is disabled")
		}
	} else if u.Disabled {
		// Refused before the sign-in changes anything: re-enabling the
		// account later must not bring back a role mapped meanwhile.
		return nil, ssoDisabled(u)
	}
	if p.Cfg.SyncOnLogin {
		if len(p.Cfg.RoleMappings) == 0 {
			d.Role = "" // what an administrator chose stays
		}
		if id.GroupsErr != nil {
			// Without the groups, mapped roles and groups would be taken
			// away or, where a mapping gives less than the default, given.
			had, err := s.svc.Store.UserGroupIDs(ctx, u.ID)
			if err != nil {
				return nil, err
			}
			if (d.Role != "" && d.Role != u.Role) || (len(p.Cfg.GroupMappings) > 0 && len(had) > 0) {
				if u.Role == rbac.RoleAdmin {
					// The last one would keep the role in any case, and
					// could not get in to put this right.
					if n, err := s.svc.Store.CountActiveAdmins(ctx); err != nil {
						return nil, err
					} else if n == 1 {
						s.log.Warn("the provider did not tell the groups of the last administrator; role and groups stay as they are", "provider", p.Cfg.ID, "user", u.Username, "err", id.GroupsErr)
						return u, nil
					}
				}
				return nil, &ssoAccountError{u, s.ssoGroupsUnknown(p, u.Username, id.GroupsErr).Error()}
			}
		}
		if err := s.applySSOMappings(r, u, d, len(p.Cfg.GroupMappings) > 0); err != nil {
			return nil, err
		}
	}
	return u, nil
}

// ssoGroupsUnknown refuses the sign-in of who, whose groups p did not tell
// because of err.
func (s *Server) ssoGroupsUnknown(p *auth.Provider, who string, err error) error {
	s.log.Warn("the provider did not tell the groups of a user; the sign-in was refused, as roles and groups depend on them", "provider", p.Cfg.ID, "err", err)
	return ssoRefused("the provider did not tell the groups of " + who + "; the log of the service says why")
}

// applySSOMappings applies the role and group claim mappings. Group
// memberships are replaced only when the provider defines group mappings, so
// manually assigned groups are otherwise preserved.
func (s *Server) applySSOMappings(r *http.Request, u *store.User, d auth.Decision, hasGroupMappings bool) error {
	ctx := r.Context()
	if rbac.ValidRole(d.Role) && d.Role != u.Role {
		// Only the role is written, and only while the account still has
		// the role read and is enabled: an administrator's change meanwhile
		// is kept, and the sign-in is refused. The last enabled
		// administrator, counted in the same transaction, keeps the role.
		switch err := s.svc.Store.SetUserRole(ctx, u.ID, u.Role, d.Role); {
		case errors.Is(err, store.ErrLastAdmin):
			s.log.Warn("SSO role sync would remove the last administrator; skipped", "user", u.Username)
		case errors.Is(err, store.ErrUserChanged):
			return &ssoAccountError{u, "account " + u.Username + " was changed during the sign-in; try again"}
		case errors.Is(err, store.ErrNotFound):
			return ssoRefused("account " + u.Username + " no longer exists")
		case err != nil:
			return err
		default:
			s.audit(r, "user.role_synced", u.Username, u.Role+" -> "+d.Role)
			u.Role = d.Role
		}
	}
	if !hasGroupMappings {
		return nil
	}
	ids, err := s.ssoGroups(r, u.Username, d.GroupNames)
	if err != nil {
		return err
	}
	before, after, err := s.svc.Store.SyncUserGroups(ctx, u.ID, ids)
	switch {
	case errors.Is(err, store.ErrUserChanged):
		return ssoDisabled(u)
	case errors.Is(err, store.ErrNotFound):
		return ssoRefused("account " + u.Username + " no longer exists")
	case err != nil:
		return err
	}
	s.auditSSOGroups(r, u, before, after)
	return nil
}

// auditSSOGroups records that single sign-on changed the groups of u.
func (s *Server) auditSSOGroups(r *http.Request, u *store.User, before, ids []string) {
	label := s.auditGroups(r)
	if b, a := label(before), label(ids); !slices.Equal(b, a) {
		det := &auditDetails{}
		det.change("groups", b, a)
		s.auditAll(r, "user.groups_synced", u.Username, det)
	}
}

// ssoGroups returns the IDs of the groups with the names that the mappings
// give username. Those that do not exist are made.
func (s *Server) ssoGroups(r *http.Request, username string, names []string) (ids []string, err error) {
	ctx := r.Context()
	for _, given := range names {
		name, ok := core.CleanText(given, 128)
		if !ok || name == "" {
			s.log.Warn("a group mapping of single sign-on is ignored: groups cannot have this name", "group", given)
			continue
		}
		// It can be from before 0.14.4, with characters that are left out now.
		g, err := s.svc.Store.GetGroupByName(ctx, strings.TrimSpace(given))
		if errors.Is(err, store.ErrNotFound) {
			g, err = s.svc.Store.GetGroupByName(ctx, name)
		}
		if errors.Is(err, store.ErrNotFound) {
			// Nobody decided what its clients reach: nothing, until an
			// administrator does. It may stand in for a restricted group
			// that was renamed.
			g = &store.Group{Name: name, ClientQuota: -1, Description: "Created from SSO group mapping"}
			access := store.GroupAccess{Restricted: true}
			switch err = s.svc.CreateGroup(ctx, g, nil, access); {
			case errors.Is(err, store.ErrConflict): // by another sign-in meanwhile
				if g, err = s.svc.Store.GetGroupByName(ctx, name); err != nil {
					return nil, err
				}
			case err != nil:
				return nil, err
			default:
				s.log.Warn("a group that single sign-on assigns did not exist; it was created, and its clients reach nothing until an administrator allows it", "group", name)
				det := &auditDetails{}
				det.text("sso mapping, for " + username)
				s.accessDetail(r, det, access)
				s.auditAll(r, "group.created", name, det)
			}
		} else if err != nil {
			return nil, err
		}
		if !slices.Contains(ids, g.ID) {
			ids = append(ids, g.ID)
		}
	}
	return ids, nil
}

func (s *Server) uniqueUsername(r *http.Request, id *auth.Identity) (string, error) {
	base := strings.ToLower(id.Username)
	if base == "" {
		base, _, _ = strings.Cut(id.Email, "@")
	}
	var b strings.Builder
	for _, c := range base {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' {
			b.WriteRune(c)
		}
	}
	base = strings.TrimLeft(b.String(), "._-")
	if len(base) < 2 {
		base = "user"
	}
	if len(base) > 48 {
		base = base[:48]
	}
	for i := 0; i < 1000; i++ {
		cand := base
		if i > 0 {
			cand = fmt.Sprintf("%s%d", base, i+1)
		}
		if cand == "system" {
			continue // the audit log calls the server this
		}
		if _, err := s.svc.Store.GetUserByUsername(r.Context(), cand); errors.Is(err, store.ErrNotFound) {
			return cand, nil
		} else if err != nil {
			return "", err
		}
	}
	return "", ssoRefused("could not allocate a username")
}

// truncateStr cuts s to at most n bytes, without cutting a UTF-8 sequence
// in half.
func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

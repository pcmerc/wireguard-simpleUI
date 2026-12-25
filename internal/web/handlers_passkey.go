package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
)

// Passkey ceremonies run in two requests. The "begin" request (fetch, with
// the CSRF header) answers with the WebAuthn options as JSON; the browser
// then asks the authenticator, and passkey.js posts its answer, as the
// form field "credential", in an ordinary form submission, whose response
// is a page or a redirect like any other form's.

// maxCredentialJSON bounds the browser's answer to a ceremony.
const maxCredentialJSON = 64 << 10

// maxPasskeyName bounds a passkey's name.
const maxPasskeyName = 64

// beginReply answers a ceremony's begin request: the options for the
// browser, a page to go to first, or a message to show.
type beginReply struct {
	Options  json.RawMessage `json:"options,omitempty"`
	Redirect string          `json:"redirect,omitempty"`
	Error    string          `json:"error,omitempty"`
}

func (s *Server) beginJSON(w http.ResponseWriter, status int, reply beginReply) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(reply)
}

func (s *Server) beginError(w http.ResponseWriter, r *http.Request, status int, key string) {
	s.beginJSON(w, status, beginReply{Error: s.tr(r, key)})
}

// tr translates key into the request's language.
func (s *Server) tr(r *http.Request, key string) string {
	rc := getRC(r)
	if rc.lang == "" {
		pref := ""
		if rc.user != nil {
			pref = rc.user.Language
		}
		rc.lang = s.i18n.Resolve(pref, r)
	}
	return s.i18n.T(rc.lang, key)
}

// credentialField returns the browser's answer posted with a form.
func credentialField(r *http.Request) []byte {
	c := r.PostFormValue("credential")
	if len(c) > maxCredentialJSON {
		return nil
	}
	return []byte(c)
}

var errAccountDisabled = errors.New("the account is disabled")

// passkeyUser returns the account u with its passkeys, as the ceremonies
// see it.
func (s *Server) passkeyUser(ctx context.Context, u *store.User) (*auth.PasskeyUser, error) {
	keys, err := s.svc.Store.ListPasskeys(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	// Only those made for this host name: no browser offers another here.
	keys = slices.DeleteFunc(keys, func(k *store.Passkey) bool { return s.passkeys == nil || k.RPID != s.passkeys.RPID() })
	return &auth.PasskeyUser{ID: u.ID, Name: u.Username, DisplayName: u.Name(), Passkeys: keys}, nil
}

// setPasskeySite tells the store which passkeys can be used on this server
// (see store.SetPasskeySite).
func (s *Server) setPasskeySite(ctx context.Context) error {
	rpID := ""
	if s.passkeys != nil {
		rpID = s.passkeys.RPID()
	}
	return s.svc.Store.SetPasskeySite(ctx, rpID)
}

// usesPasskey reports whether u has a passkey to use on this server.
func (s *Server) usesPasskey(u *store.User) bool { return s.passkeys != nil && u.UsablePasskeys > 0 }

// totpAccepted reports whether an authenticator app code signs u in, or
// confirms their identity: not once u has a passkey to use and their role
// must use one.
func (s *Server) totpAccepted(r *http.Request, u *store.User) bool {
	return u.TOTPEnabled && !(s.usesPasskey(u) && s.requiresPasskey(r, u.Role))
}

// ---- sign-in with a passkey alone ----

func (s *Server) handlePasskeySignInBegin(w http.ResponseWriter, r *http.Request) {
	rc := getRC(r)
	if s.passkeys == nil || !s.cfg.Auth.LocalLogin {
		s.beginError(w, r, http.StatusNotFound, "passkey.err_unavailable")
		return
	}
	// The same limit as password attempts: every sign-in starts here.
	if !s.maySignIn(rc.ip) {
		s.countRateLimited(r, "")
		s.beginError(w, r, http.StatusTooManyRequests, "login.err_rate_limited")
		return
	}
	opts, err := s.passkeys.BeginLogin(auth.CeremonySignIn, auth.SignInBinding(rc.csrf), nil)
	if err != nil {
		s.log.Error("passkey sign-in not started", "err", err)
		s.beginError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	s.beginJSON(w, http.StatusOK, beginReply{Options: opts})
}

func (s *Server) handlePasskeySignIn(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rc := getRC(r)
	if s.passkeys == nil || !s.cfg.Auth.LocalLogin {
		s.forbidden(w, r)
		return
	}
	// The account of the passkey the browser answered with: the one whose
	// passkey has its credential ID, which the user handle must name.
	var found *store.User
	var unread error // the database failed: the passkey may be right
	read := func(err error) error {
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			unread = err
		}
		return err
	}
	lookup := func(credID, userHandle []byte) (*auth.PasskeyUser, error) {
		k, err := s.svc.Store.GetPasskeyByCredential(ctx, credID)
		if read(err) != nil {
			return nil, err
		}
		if k.UserID != string(userHandle) {
			return nil, errors.New("the user handle names another account")
		}
		u, err := s.svc.Store.GetUser(ctx, k.UserID)
		if read(err) != nil {
			return nil, err
		}
		found = u
		// Before its signature is verified: a disabled account's passkey
		// is refused like one that is not known.
		if u.Disabled {
			return nil, errAccountDisabled
		}
		pu, err := s.passkeyUser(ctx, u)
		return pu, read(err)
	}
	_, use, err := s.passkeys.FinishLogin(auth.CeremonySignIn, auth.SignInBinding(rc.csrf), nil, lookup, credentialField(r))
	if unread != nil {
		s.serverError(w, r, unread)
		return
	}
	if err != nil {
		s.log.Info("passkey sign-in refused", "ip", rc.ip, "reason", err.Error())
		// A failed passkey never counts towards the lockout: whoever
		// knows a credential ID could lock its account out.
		if found != nil {
			reason := "passkey not accepted"
			if found.Disabled {
				reason = "account disabled"
			}
			s.auditAccountFailure(r, found, "login.failed", reason)
		} else {
			s.auditFailure(r, "login.failed", "", "passkey not accepted")
		}
		s.loginPage(w, r, http.StatusUnauthorized, "", "login.err_passkey")
		return
	}
	u := found
	// A passkey proves both factors: a full session at once, if the
	// account is still enabled and the passkey still its own, with its
	// counter recorded (store.CreateSession).
	switch err := s.startSession(w, r, u, false, store.SessionFor{Passkey: &use}); {
	case errors.Is(err, store.ErrUserChanged), errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrPasskeyCounter):
		reason := "account changed during sign-in"
		if errors.Is(err, store.ErrPasskeyCounter) {
			reason = "passkey signature counter did not advance"
		}
		s.auditAccountFailure(r, u, "login.failed", reason)
		s.loginPage(w, r, http.StatusUnauthorized, "", "login.err_passkey")
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	_ = s.svc.Store.RecordLoginSuccess(ctx, u.ID)
	s.markRecentAuth(r)
	s.auditSignIn(r, u, "passkey")
	http.Redirect(w, r, safeNext(r.PostFormValue("next")), http.StatusSeeOther)
}

// ---- passkey as the second sign-in step ----

func (s *Server) handlePasskeySecondBegin(w http.ResponseWriter, r *http.Request) {
	rc := getRC(r)
	if rc.session == nil || !rc.session.MFAPending {
		s.beginJSON(w, http.StatusUnauthorized, beginReply{Redirect: "/login"})
		return
	}
	if !s.usesPasskey(rc.user) {
		s.beginError(w, r, http.StatusBadRequest, "passkey.err_none")
		return
	}
	pu, err := s.passkeyUser(r.Context(), rc.user)
	if err != nil {
		s.beginError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	opts, err := s.passkeys.BeginLogin(auth.CeremonySecond, rc.session.IDHash, pu)
	if err != nil {
		s.log.Error("passkey second step not started", "err", err)
		s.beginError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	s.beginJSON(w, http.StatusOK, beginReply{Options: opts})
}

func (s *Server) handlePasskeySecond(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rc := getRC(r)
	if rc.session == nil || !rc.session.MFAPending {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	u := rc.user
	if !s.usesPasskey(u) {
		s.mfaPage(w, r, http.StatusBadRequest, "passkey.err_none")
		return
	}
	// The limits of the code step: per session, network and account.
	if !s.mfa.Allow(rc.session.IDHash) || !s.mfa.Allow("ip:"+ipKey(rc.ip)) || !s.mfaSignIn.Allow(u.ID) {
		_ = s.svc.Store.DeleteSession(ctx, rc.session.IDHash)
		s.clearSessionCookie(w)
		s.audit(r, "login.mfa_rate_limited", u.Username, "")
		http.Redirect(w, r, "/login?error=login.err_rate_limited", http.StatusSeeOther)
		return
	}
	pu, err := s.passkeyUser(ctx, u)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	_, use, err := s.passkeys.FinishLogin(auth.CeremonySecond, rc.session.IDHash, pu, nil, credentialField(r))
	if err != nil {
		s.log.Info("passkey second step refused", "user", u.Username, "reason", err.Error())
		s.audit(r, "login.mfa_failed", u.Username, "passkey not accepted")
		s.mfaPage(w, r, http.StatusUnauthorized, "login.err_passkey")
		return
	}
	// As with a code: the pending session is replaced, if it still exists
	// and the password is still the one it was created for; and the
	// passkey must still be the account's.
	switch err := s.startSession(w, r, u, false, store.SessionFor{PasswordHash: u.PasswordHash, Replaces: rc.session.IDHash, Passkey: &use}); {
	case errors.Is(err, store.ErrUserChanged), errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrPasskeyCounter):
		_ = s.svc.Store.DeleteSession(ctx, rc.session.IDHash)
		s.clearSessionCookie(w)
		reason := "account changed during sign-in"
		if errors.Is(err, store.ErrPasskeyCounter) {
			reason = "passkey signature counter did not advance"
		}
		s.audit(r, "login.mfa_failed", u.Username, reason)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	s.markRecentAuth(r)
	s.auditSignIn(r, u, "second factor: passkey")
	http.Redirect(w, r, safeNext(r.PostFormValue("next")), http.StatusSeeOther)
}

// ---- confirming one's identity with a passkey ----

func (s *Server) handlePasskeyConfirmBegin(w http.ResponseWriter, r *http.Request) {
	rc := getRC(r)
	if !s.usesPasskey(rc.user) {
		s.beginError(w, r, http.StatusBadRequest, "passkey.err_none")
		return
	}
	pu, err := s.passkeyUser(r.Context(), rc.user)
	if err != nil {
		s.beginError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	opts, err := s.passkeys.BeginLogin(auth.CeremonyConfirm, rc.session.IDHash, pu)
	if err != nil {
		s.log.Error("passkey confirmation not started", "err", err)
		s.beginError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	s.beginJSON(w, http.StatusOK, beginReply{Options: opts})
}

func (s *Server) handlePasskeyConfirm(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rc := getRC(r)
	d := s.reauthData(r)
	fail := func(why string) {
		s.auditUnconfirmed(r, "reauth.failed", rc.user.Username, "passkey", why)
		s.render(w, r, http.StatusUnprocessableEntity, "reauth", &Page{Title: "reauth.title", Data: d, Errors: []string{why}})
	}
	if !s.mayConfirm(rc) {
		fail(errReauthLimited)
		return
	}
	if !s.usesPasskey(rc.user) {
		fail("flash.err_reauth_passkey")
		return
	}
	pu, err := s.passkeyUser(ctx, rc.user)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	_, use, err := s.passkeys.FinishLogin(auth.CeremonyConfirm, rc.session.IDHash, pu, nil, credentialField(r))
	if err == nil {
		// Recorded only while the passkey is still the account's.
		err = s.svc.Store.UsePasskey(ctx, use)
	}
	if err != nil {
		s.log.Info("passkey confirmation refused", "user", rc.user.Username, "reason", err.Error())
		fail("flash.err_reauth_passkey")
		return
	}
	s.markRecentAuth(r)
	s.audit(r, "reauth.success", rc.user.Username, "passkey")
	redirect(w, r, d.Next+flashSep(d.Next)+"flash=flash.reauth_done")
}

// ---- managing one's passkeys ----

func (s *Server) handlePasskeyAddBegin(w http.ResponseWriter, r *http.Request) {
	rc := getRC(r)
	if s.passkeys == nil {
		s.beginError(w, r, http.StatusNotFound, "passkey.err_unavailable")
		return
	}
	// Like the authenticator app: a stolen session alone must not add a
	// lasting second factor.
	if !s.recentAuth(r) {
		s.auditAsked(r)
		s.beginJSON(w, http.StatusOK, beginReply{Redirect: "/reauth?next=/profile/2fa"})
		return
	}
	if rc.user.Passkeys >= store.MaxPasskeys {
		s.beginError(w, r, http.StatusUnprocessableEntity, "flash.err_passkey_limit")
		return
	}
	pu, err := s.passkeyUser(r.Context(), rc.user)
	if err != nil {
		s.beginError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	opts, err := s.passkeys.BeginRegistration(rc.session.IDHash, pu)
	if err != nil {
		s.log.Error("passkey registration not started", "err", err)
		s.beginError(w, r, http.StatusInternalServerError, "error.internal")
		return
	}
	s.beginJSON(w, http.StatusOK, beginReply{Options: opts})
}

func (s *Server) handlePasskeyAdd(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rc := getRC(r)
	u := rc.user
	if s.passkeys == nil {
		s.notFound(w, r)
		return
	}
	if !s.requireRecentAuth(w, r, "/profile/2fa") {
		return
	}
	if !s.mfa.Allow("enrol:" + u.ID) {
		redirect(w, r, "/profile/2fa?flash=flash.err_rate_limited")
		return
	}
	name, ok := core.CleanText(r.PostFormValue("name"), maxPasskeyName)
	if !ok {
		name = ""
	}
	pu, err := s.passkeyUser(ctx, u)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	k, err := s.passkeys.FinishRegistration(rc.session.IDHash, pu, credentialField(r), name)
	if err != nil {
		s.log.Info("passkey registration refused", "user", u.Username, "reason", err.Error())
		s.audit(r, "passkey.add_failed", u.Username, "passkey not accepted")
		redirect(w, r, "/profile/2fa?flash=flash.err_passkey")
		return
	}
	// Stored only while this session still exists, past its second step:
	// an administrator's 2FA reset, disable or sign-out made meanwhile is
	// not undone. The account's other sessions end with it.
	codes, hashes := s.newRecoveryCodes(u.ID)
	first, err := s.svc.Store.AddPasskey(ctx, k, hashes, rc.session.IDHash)
	switch {
	case errors.Is(err, store.ErrTooManyPasskeys):
		redirect(w, r, "/profile/2fa?flash=flash.err_passkey_limit")
		return
	case errors.Is(err, store.ErrConflict):
		redirect(w, r, "/profile/2fa?flash=flash.err_passkey_exists")
		return
	case errors.Is(err, store.ErrUserChanged), errors.Is(err, store.ErrNotFound):
		redirect(w, r, "/profile/2fa?flash=flash.err_2fa_changed")
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "passkey.added", u.Username, passkeyDetails(k))
	s.svc.NotifySecurity(ctx, u, core.NoticePasskeyAdded, rc.ip)
	if first {
		// The account's first second factor: its recovery codes, shown
		// once, as when the authenticator app is enabled first.
		s.render(w, r, http.StatusOK, "twofa", &Page{Title: "mfa.setup_title", Active: "profile", Flash: "flash.passkey_added", FlashKind: "success",
			Data: &twoFAData{Codes: codes}})
		return
	}
	redirect(w, r, "/profile/2fa?flash=flash.passkey_added")
}

// passkeyDetails describes a passkey in the audit log.
func passkeyDetails(k *store.Passkey) string {
	d := "passkey"
	if k.Name != "" {
		d += " " + strconv.Quote(k.Name) // quoted always: more follows it
	}
	if k.BackupEligible {
		d += " (synced)"
	}
	return d
}

func (s *Server) handlePasskeyRename(w http.ResponseWriter, r *http.Request) {
	rc := getRC(r)
	name, ok := core.CleanText(r.PostFormValue("name"), maxPasskeyName)
	if !ok {
		redirect(w, r, "/profile/2fa?flash=flash.err_passkey_name")
		return
	}
	// Only one's own passkeys: another account's is not found.
	switch err := s.svc.Store.RenamePasskey(r.Context(), rc.user.ID, r.PathValue("id"), name); {
	case errors.Is(err, store.ErrNotFound):
		s.notFound(w, r)
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "passkey.renamed", rc.user.Username, "passkey "+strconv.Quote(name))
	redirect(w, r, "/profile/2fa?flash=flash.passkey_renamed")
}

func (s *Server) handlePasskeyDelete(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rc := getRC(r)
	u := rc.user
	id := r.PathValue("id")
	keys, err := s.svc.Store.ListPasskeys(ctx, u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var k *store.Passkey
	for _, p := range keys {
		if p.ID == id {
			k = p
		}
	}
	if k == nil {
		s.notFound(w, r)
		return
	}
	// Removing a second factor needs a recent sign-in, like adding one.
	if !s.requireRecentAuth(w, r, "/profile/2fa") {
		return
	}
	// Not the last second factor of a role that must keep one, nor the
	// last passkey of a role that must use passkeys, counted in the same
	// transaction. The account's other sessions end with it.
	rule := store.FactorRule{Role: u.Role, Keep2FA: s.requires2FA(r, u.Role), KeepPasskey: s.requiresPasskey(r, u.Role)}
	switch err := s.svc.Store.DeletePasskey(ctx, u.ID, id, rule, rc.session.IDHash); {
	case errors.Is(err, store.ErrNotFound):
		s.notFound(w, r)
		return
	case errors.Is(err, store.ErrLastFactor):
		redirect(w, r, "/profile/2fa?flash=flash.err_passkey_last")
		return
	case errors.Is(err, store.ErrUserChanged):
		redirect(w, r, "/profile/2fa?flash=flash.err_2fa_changed")
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "passkey.removed", u.Username, passkeyDetails(k))
	s.svc.NotifySecurity(ctx, u, core.NoticePasskeyRemoved, rc.ip)
	redirect(w, r, "/profile/2fa?flash=flash.passkey_removed")
}

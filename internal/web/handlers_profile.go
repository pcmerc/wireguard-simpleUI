package web

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"slices"
	"strings"
	"time"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/pcmerc/wireguard-simpleui/internal/auth"
	"github.com/pcmerc/wireguard-simpleui/internal/core"
	"github.com/pcmerc/wireguard-simpleui/internal/mail"
	"github.com/pcmerc/wireguard-simpleui/internal/rbac"
	"github.com/pcmerc/wireguard-simpleui/internal/secure"
	"github.com/pcmerc/wireguard-simpleui/internal/store"
	"github.com/pcmerc/wireguard-simpleui/internal/wg"
)

func totpAAD(userID string) string { return "user:" + userID + ":totp" }

// ---- profile ----

type profileData struct {
	SSO      []*store.SSOIdentity
	Recovery int
	Groups   []string
	Required bool
	Sessions []sessionRow
	// Bandwidth is what limits all clients of the user together.
	Bandwidth []bandwidthRow
	Shown     string // see encodeShown
	Fields    profileFields
}

// profileFields is what the profile page shows and edits.
type profileFields struct {
	DisplayName string `json:"display_name"`
	Email       string `json:"email"`
	Language    string `json:"language"`
}

func shownProfile(u *store.User) profileFields {
	return profileFields{DisplayName: u.DisplayName, Email: u.Email, Language: u.Language}
}

// profilePage shows the profile, or what was entered in its form.
func (s *Server) profilePage(w http.ResponseWriter, r *http.Request, status int, errs []string, entered bool) {
	rc := getRC(r)
	d := profileData{Shown: encodeShown(shownProfile(rc.user)), Fields: shownProfile(rc.user)}
	if shown := r.PostFormValue("shown"); entered && shown != "" {
		// With what the form showed: what was not changed here stays.
		d.Shown = shown
		d.Fields = profileFields{DisplayName: r.PostFormValue("display_name"), Email: r.PostFormValue("email"), Language: r.PostFormValue("language")}
	}
	d.SSO, _ = s.svc.Store.ListSSOIdentities(r.Context(), rc.user.ID)
	d.Recovery, _ = s.svc.Store.CountRecoveryCodes(r.Context(), rc.user.ID)
	gm, _, _ := s.nameMaps(r)
	for _, id := range rc.subject.GroupIDs {
		d.Groups = append(d.Groups, gm[id])
	}
	d.Required = s.requires2FA(r, rc.user.Role)
	var err error
	if d.Sessions, err = s.sessionRows(r, rc.user.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	p := &Page{Title: "profile.title", Active: "profile", Errors: errs}
	if a := s.access(r); a != nil {
		if b := s.userBandwidth(r, p, a, rc.user.ID, rc.user.Username); b.Shown() {
			b.Reset = "" // on the page of the account
			d.Bandwidth = []bandwidthRow{b}
		}
	}
	p.Data = d
	s.render(w, r, status, "profile", p)
}

func (s *Server) handleProfile(w http.ResponseWriter, r *http.Request) {
	s.profilePage(w, r, http.StatusOK, nil, false)
}

func (s *Server) handleProfileSave(w http.ResponseWriter, r *http.Request) {
	rc := getRC(r)
	u := *rc.user
	var errs []string
	// The form sends the fields as it showed them, too: one that is still
	// that was not changed here, and stays what somebody else made of it
	// meanwhile. (A page of before an upgrade has none.)
	shown := shownProfile(rc.user)
	if v := r.PostFormValue("shown"); v != "" && !decodeShown(v, &shown) {
		errs = append(errs, "user.err_changed")
	}
	var ok bool
	if u.DisplayName, ok = core.CleanText(r.PostFormValue("display_name"), 128); !ok {
		errs = append(errs, "display name is invalid")
	}
	// An address the user enters is unverified: it never links SSO
	// identities until an administrator confirms it. Addresses compare
	// exactly: "ſam@" is not "sam@".
	u.Email, ok = core.NormalizeEmail(r.PostFormValue("email"))
	emailChanged := !mail.SameAddress(u.Email, shown.Email)
	if !ok {
		errs = append(errs, "email address is invalid")
	} // Without a change it stays as stored, also when the form spells its domain the other way.
	if l := r.PostFormValue("language"); l == "" || s.i18n.Has(l) {
		u.Language = l
	}
	// Changing the address that receives password reset links requires
	// re-authentication, so a hijacked session cannot take over the account.
	if len(errs) == 0 && emailChanged {
		if failed, handled := s.confirmChange(w, r, "/profile", "profile.err_reauth_email"); handled {
			// SSO-only accounts confirm by signing in again.
			return
		} else if failed != "" {
			s.auditUnconfirmed(r, "profile.email_change_failed", u.Username, "re-authentication failed", failed)
			errs = append(errs, failed)
		} else if u.Email != "" && !s.addresses.Allow(u.ID) {
			// Removing it always works: it tells nothing about other
			// accounts, and may be how the owner gets rid of a foreign one.
			errs = append(errs, "profile.err_email_limit")
		} else if inUse, err := s.svc.Store.EmailInUse(r.Context(), u.Email, u.ID); err != nil {
			s.serverError(w, r, err)
			return
		} else if inUse {
			// Only now: this tells that an account has the address.
			s.audit(r, "profile.email_change_failed", u.Username, "another account has the address")
			errs = append(errs, "user.err_email_in_use")
		}
	}
	if len(errs) > 0 {
		s.profilePage(w, r, http.StatusUnprocessableEntity, errs, !slices.Contains(errs, "user.err_changed"))
		return
	}
	// Only what was changed: u was loaded when the request started, and
	// writing the rest of it back would undo an administrator's change
	// (name, disabled, role, confirmation, password) made meanwhile. The
	// address changes only from the one the user saw and re-authenticated for.
	before, after, err := s.svc.Store.UpdateProfile(r.Context(), u.ID, store.ProfileChange{
		DisplayName: u.DisplayName, KeepName: u.DisplayName == shown.DisplayName,
		Language: u.Language, KeepLanguage: u.Language == shown.Language,
		SetEmail: emailChanged, OldEmail: shown.Email, Email: u.Email, Session: rc.session.IDHash})
	switch {
	case errors.Is(err, store.ErrEmailInUse):
		s.profilePage(w, r, http.StatusUnprocessableEntity, []string{"user.err_email_in_use"}, true)
		return
	case errors.Is(err, store.ErrUserChanged):
		s.profilePage(w, r, http.StatusUnprocessableEntity, []string{"user.err_changed"}, false)
		return
	case err != nil:
		s.found(w, r, err)
		return
	}
	d := &auditDetails{}
	d.fields(store.FormFields(before, nil), store.FormFields(after, nil))
	if after.Language != before.Language {
		d.text("language: " + cmp.Or(before.Language, "automatic") + " -> " + cmp.Or(after.Language, "automatic"))
	}
	s.auditAll(r, "profile.updated", after.Username, d)
	s.notifyEmailChange(r, before, after)
	redirect(w, r, "/profile?flash=flash.profile_saved")
}

func (s *Server) handlePasswordPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "password", &Page{Title: "password.title", Active: "profile"})
}

func (s *Server) handlePasswordChange(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rc := getRC(r)
	u := *rc.user
	current := r.PostFormValue("current_password")
	next := r.PostFormValue("new_password")
	confirm := r.PostFormValue("confirm_password")
	fail := func(key string) {
		s.render(w, r, http.StatusUnprocessableEntity, "password", &Page{Title: "password.title", Active: "profile", Errors: []string{key}})
	}
	// What is wrong with the new one costs no attempt.
	if next != confirm {
		fail("password.err_mismatch")
		return
	}
	if err := auth.CheckPasswordPolicy(next, u.Username); err != nil {
		fail(err.Error())
		return
	}
	if current != "" && current == next {
		fail("password.err_same")
		return
	}
	// Guesses of the password count as those of a confirmation do.
	if u.PasswordHash != "" && !s.mayConfirm(rc) {
		s.auditUnconfirmed(r, "password.change_failed", u.Username, "too many attempts", errReauthLimited)
		fail(errReauthLimited)
		return
	}
	// Accounts without a password (SSO only) may set one after a recent
	// sign-in, so a stolen session cannot add a lasting credential; everybody
	// else must prove knowledge of the current password.
	if u.PasswordHash == "" && !s.requireRecentAuth(w, r, "/profile/password") {
		return
	}
	if u.PasswordHash != "" {
		if ok, err := auth.VerifyPassword(ctx, u.PasswordHash, current); err != nil {
			fail(errReauthLimited)
			return
		} else if !ok {
			s.audit(r, "password.change_failed", u.Username, "wrong current password")
			fail("password.err_current")
			return
		}
	}
	h, err := auth.HashPassword(ctx, next)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	// Only the password, and only over the one just checked: an
	// administrator's reset made meanwhile is not undone. Every other
	// session of this user ends with it, and this one gets another token.
	hash, use := s.newToken(w, r)
	if err := s.svc.Store.ChangePassword(ctx, u.ID, rc.user.PasswordHash, h, rc.session.IDHash, hash); errors.Is(err, store.ErrUserChanged) {
		fail("user.err_changed")
		return
	} else if err != nil {
		s.found(w, r, err)
		return
	}
	use()
	u.PasswordHash, u.MustChangePassword = h, false
	s.audit(r, "password.changed", u.Username, "")
	s.svc.NotifySecurity(ctx, &u, core.NoticePasswordChanged, rc.ip)
	redirect(w, r, "/profile?flash=flash.password_changed")
}

// notifyEmailChange warns the previous address when an account's email
// address changes, so a hijacked account cannot silently redirect password
// reset emails.
func (s *Server) notifyEmailChange(r *http.Request, before, after *store.User) {
	if before.Email == "" || mail.SameAddress(before.Email, after.Email) {
		return
	}
	u := *after
	u.Email, u.EmailVerified = before.Email, before.EmailVerified
	ip := getRC(r).ip
	if getRC(r).user.ID != after.ID {
		ip = "" // an administrator's, which is not for others to know
	}
	if after.Email == "" || !before.EmailVerified {
		// The new address is text of the user's own, and not for one that
		// may be someone else's.
		s.svc.NotifySecurity(r.Context(), &u, core.NoticeEmailReplaced, ip)
		return
	}
	s.svc.NotifySecurity(r.Context(), &u, core.NoticeEmailChanged, ip, core.MaskEmail(after.Email))
}

// ---- 2FA ----

type twoFAData struct {
	// Enabled is the authenticator app's state; Has2FA the account's.
	Enabled bool
	Has2FA  bool
	// Required: the role must use 2FA; PasskeyRequired: passkeys.
	Required        bool
	PasskeyRequired bool
	// NeedPasskey: the role must use passkeys and the account has none.
	NeedPasskey bool
	// SetupApp shows the app's enrolment (Secret, QR); OfferApp a link to
	// it.
	SetupApp bool
	OfferApp bool
	Secret   string
	QR       template.URL
	Codes    []string
	Recovery int
	// PasskeysOn: passkeys can be used on this site.
	PasskeysOn bool
	Passkeys   []*store.Passkey
	// Site is the host name passkeys work under here.
	Site       string
	MaxReached bool
	// Inline: the account can confirm a change with its password or an
	// app code on the form; otherwise it signs in again first.
	Inline bool
	// CanDisableApp: turning the app off leaves what the role requires.
	CanDisableApp bool
}

func (s *Server) handle2FAPage(w http.ResponseWriter, r *http.Request) {
	s.twoFAPage(w, r, http.StatusOK, "", nil)
}

// twoFAPage shows the second factors of the user, and the secret of the app
// that is being set up, if any.
func (s *Server) twoFAPage(w http.ResponseWriter, r *http.Request, status int, secret string, errs []string) {
	ctx := r.Context()
	rc := getRC(r)
	u := rc.user
	d := &twoFAData{Enabled: u.TOTPEnabled, Has2FA: u.Has2FA(), PasskeysOn: s.passkeys != nil,
		Inline: s.confirmsOnForm(r, u)}
	d.Required = s.requires2FA(r, u.Role)
	d.PasskeyRequired = s.requiresPasskey(r, u.Role)
	d.NeedPasskey = s.needsPasskey(r, u)
	d.CanDisableApp = !d.Required || s.usesPasskey(u)
	var err error
	if d.Passkeys, err = s.svc.Store.ListPasskeys(ctx, u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	d.MaxReached = len(d.Passkeys) >= store.MaxPasskeys
	if s.passkeys != nil {
		d.Site = s.passkeys.RPID()
	}
	d.Recovery, _ = s.svc.Store.CountRecoveryCodes(ctx, u.ID)
	// The app is offered unless the role must use passkeys (which an app
	// code no longer replaces once there is one).
	d.OfferApp = !u.TOTPEnabled && !d.PasskeyRequired
	if d.OfferApp && secret != "" {
		png, err := qrcode.Encode(auth.TOTPURL("wireguard-simpleUI", u.Username, secret), qrcode.Medium, 256)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		d.OfferApp, d.SetupApp, d.Secret = false, true, secret
		d.QR = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png))
	}
	s.render(w, r, status, "twofa", &Page{Title: "mfa.setup_title", Active: "profile", Data: d, Errors: errs})
}

// handle2FASetup starts to set up an app: it stores a new secret, sealed but
// not yet active, and shows it.
func (s *Server) handle2FASetup(w http.ResponseWriter, r *http.Request) {
	u := getRC(r).user
	if u.TOTPEnabled || s.requiresPasskey(r, u.Role) {
		redirect(w, r, "/profile/2fa")
		return
	}
	// Enrolling a second factor needs a recent sign-in: with a stolen
	// session alone, an attacker could otherwise add their own
	// authenticator and use it to pass every identity confirmation.
	if !s.requireRecentAuth(w, r, "/profile/2fa") {
		return
	}
	secret := auth.NewTOTPSecret()
	sealed, err := s.svc.Box.SealString(secret, totpAAD(u.ID))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	// Not over an enrolment confirmed since this request loaded the
	// account (in another tab, say): that would turn 2FA off.
	if err := s.svc.Store.SetPendingTOTP(r.Context(), u.ID, sealed); errors.Is(err, store.ErrUserChanged) {
		redirect(w, r, "/profile/2fa")
		return
	} else if err != nil {
		s.found(w, r, err)
		return
	}
	s.twoFAPage(w, r, http.StatusOK, secret, nil)
}

func (s *Server) handle2FAEnable(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rc := getRC(r)
	u, err := s.svc.Store.GetUser(ctx, rc.user.ID)
	if err != nil {
		s.found(w, r, err)
		return
	}
	if u.TOTPEnabled {
		redirect(w, r, "/profile/2fa")
		return
	}
	if !s.requireRecentAuth(w, r, "/profile/2fa") {
		return
	}
	if !s.mfa.Allow("enrol:" + u.ID) {
		redirect(w, r, "/profile/2fa?flash=flash.err_rate_limited")
		return
	}
	secret, err := s.svc.Box.OpenString(u.TOTPSecret, totpAAD(u.ID))
	step, ok := auth.ValidateTOTP(secret, r.PostFormValue("code"), time.Now())
	if err != nil || secret == "" || !ok {
		// Once more, with the secret that the app may have by now.
		s.twoFAPage(w, r, http.StatusUnprocessableEntity, secret, []string{"flash.err_code_invalid"})
		return
	}
	// Enabled with the secret the code was checked against, and only
	// while that secret is still the pending one: an administrator's 2FA
	// reset (or another enrolment) made while the code was checked is not
	// undone. The account's other sessions, signed in without it, end
	// with it. The account's first second factor brings recovery codes.
	codes, hashes := s.newRecoveryCodes(u.ID)
	first, err := s.svc.Store.EnableTOTP(ctx, u.ID, u.TOTPSecret, step, hashes, rc.session.IDHash)
	if errors.Is(err, store.ErrUserChanged) {
		redirect(w, r, "/profile/2fa?flash=flash.err_2fa_changed")
		return
	} else if err != nil {
		s.found(w, r, err)
		return
	}
	s.audit(r, "2fa.enabled", u.Username, "")
	s.svc.NotifySecurity(ctx, u, core.Notice2FAEnabled, rc.ip)
	if !first {
		redirect(w, r, "/profile/2fa?flash=flash.2fa_enabled")
		return
	}
	s.render(w, r, http.StatusOK, "twofa", &Page{Title: "mfa.setup_title", Active: "profile", Flash: "flash.2fa_enabled", FlashKind: "success",
		Data: &twoFAData{Enabled: true, Has2FA: true, Codes: codes}})
}

// confirmsOnForm reports whether u confirms a sensitive change on its form:
// with their password, or an app code where one is accepted (totpAccepted).
func (s *Server) confirmsOnForm(r *http.Request, u *store.User) bool {
	return u.PasswordHash != "" || s.totpAccepted(r, u)
}

// confirmChange confirms the identity of the signed-in user for a sensitive
// change made from page: on the form where they can (confirmsOnForm),
// otherwise with a recent sign-in, or a passkey (it then sends them to
// confirm first, with handled true, as when it could not be checked and the
// answer says so). failed is "" or the text that says why not, which is wrong
// when that is what they gave on the form.
func (s *Server) confirmChange(w http.ResponseWriter, r *http.Request, page, wrong string) (failed string, handled bool) {
	u := getRC(r).user
	if s.confirmsOnForm(r, u) {
		failed, err := s.reauth(r, u)
		if err != nil {
			s.found(w, r, err)
			return "", true
		}
		if failed == errReauth {
			failed = wrong
		}
		return failed, false
	}
	return "", !s.requireRecentAuth(w, r, page)
}

// newRecoveryCodes returns new recovery codes for the account userID and
// the hashes to store.
func (s *Server) newRecoveryCodes(userID string) (codes, hashes []string) {
	codes = auth.NewRecoveryCodes(10)
	hashes = make([]string, len(codes))
	for i, c := range codes {
		hashes[i] = auth.HashRecoveryCode(s.svc.Box, userID, c)
	}
	return codes, hashes
}

// The texts that say why a confirmation was refused.
const (
	errReauth        = "flash.err_reauth"
	errReauthLimited = "flash.err_reauth_limited"
)

// reauth confirms the identity of u with the password or the app code of
// the request's form, or returns the text that says why not; with an error it
// could not be checked. A code is no proof for an account that must use its passkey, as at sign-in
// (totpAccepted): a fake page can ask for one.
func (s *Server) reauth(r *http.Request, u *store.User) (failed string, err error) {
	if !s.mayConfirm(getRC(r)) {
		return errReauthLimited, nil
	}
	switch ok, err := s.proven(r, u); {
	case errors.Is(err, auth.ErrBusy):
		return errReauthLimited, nil
	case err != nil:
		return "", err
	case !ok:
		return errReauth, nil
	}
	return "", nil
}

// proven reports whether the password or code of r is that of u; with an error
// it was not checked.
func (s *Server) proven(r *http.Request, u *store.User) (bool, error) {
	ctx := r.Context()
	if pw := r.PostFormValue("password"); pw != "" && u.PasswordHash != "" {
		return auth.VerifyPassword(ctx, u.PasswordHash, pw)
	}
	if code := r.PostFormValue("code"); code != "" && s.totpAccepted(r, u) {
		secret, err := s.svc.Box.OpenString(u.TOTPSecret, totpAAD(u.ID))
		if err != nil {
			return false, nil
		}
		if step, ok := auth.ValidateTOTP(secret, code, time.Now()); ok {
			return s.svc.Store.AdvanceTOTPStep(ctx, u.ID, step)
		}
	}
	return false, nil
}

func (s *Server) handle2FADisable(w http.ResponseWriter, r *http.Request) {
	rc := getRC(r)
	if !rc.user.TOTPEnabled { // sent twice
		redirect(w, r, "/profile/2fa")
		return
	}
	rule := store.FactorRule{Role: rc.user.Role, Keep2FA: s.requires2FA(r, rc.user.Role)}
	if rule.Keep2FA && !s.usesPasskey(rc.user) {
		redirect(w, r, "/profile/2fa?flash=flash.err_2fa_required")
		return
	}
	if failed, handled := s.confirmChange(w, r, "/profile/2fa", errReauth); handled {
		return
	} else if failed != "" {
		s.auditUnconfirmed(r, "2fa.disable_failed", rc.user.Username, "re-authentication failed", failed)
		redirect(w, r, "/profile/2fa?flash="+failed)
		return
	}
	// Only the app: the passkeys stay, and with them the recovery codes.
	// Not the last second factor of a role that must keep one, counted in
	// the same transaction. The account's other sessions end with it.
	switch err := s.svc.Store.DisableTOTP(r.Context(), rc.user.ID, rule, rc.session.IDHash); {
	case errors.Is(err, store.ErrLastFactor):
		redirect(w, r, "/profile/2fa?flash=flash.err_2fa_required")
		return
	case errors.Is(err, store.ErrUserChanged):
		redirect(w, r, "/profile/2fa?flash=flash.err_2fa_changed")
		return
	case err != nil:
		s.found(w, r, err)
		return
	}
	s.audit(r, "2fa.disabled", rc.user.Username, "authenticator app")
	s.svc.NotifySecurity(r.Context(), rc.user, core.Notice2FADisabled, rc.ip)
	if rc.user.Passkeys > 0 {
		redirect(w, r, "/profile/2fa?flash=flash.app_disabled")
		return
	}
	redirect(w, r, "/profile?flash=flash.2fa_disabled")
}

// totpSeen is the sealed app secret of u, read with the account, if the app
// is on; "" if it is off.
func totpSeen(u *store.User) string {
	if u.TOTPEnabled {
		return u.TOTPSecret
	}
	return ""
}

func (s *Server) handle2FARecovery(w http.ResponseWriter, r *http.Request) {
	rc := getRC(r)
	if !rc.user.Has2FA() {
		redirect(w, r, "/profile/2fa")
		return
	}
	if failed, handled := s.confirmChange(w, r, "/profile/2fa", errReauth); handled {
		return
	} else if failed != "" {
		s.auditUnconfirmed(r, "2fa.recovery_failed", rc.user.Username, "re-authentication failed", failed)
		redirect(w, r, "/profile/2fa?flash="+failed)
		return
	}
	codes, hashes := s.newRecoveryCodes(rc.user.ID)
	// Only while the second factors are still as read: an administrator
	// may have reset them meanwhile. The account's other sessions end
	// with the old codes.
	switch err := s.svc.Store.ReplaceRecoveryCodes(r.Context(), rc.user.ID, totpSeen(rc.user), hashes, rc.session.IDHash); {
	case errors.Is(err, store.ErrUserChanged):
		redirect(w, r, "/profile/2fa?flash=flash.err_2fa_changed")
		return
	case err != nil:
		s.found(w, r, err)
		return
	}
	s.audit(r, "2fa.recovery_regenerated", rc.user.Username, "")
	s.render(w, r, http.StatusOK, "twofa", &Page{Title: "mfa.setup_title", Active: "profile", Data: &twoFAData{Enabled: rc.user.TOTPEnabled, Has2FA: true, Codes: codes}})
}

// ---- one-time links (public) ----

// loadOTL returns the link of the request, found by get, and its client.
func (s *Server) loadOTL(w http.ResponseWriter, r *http.Request, get func(tokenHash string, at time.Time) (*store.OneTimeLink, error)) (*store.OneTimeLink, *store.Client, bool) {
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if !s.otl.Allow(ipKey(getRC(r).ip)) {
		s.errorPage(w, r, http.StatusTooManyRequests, "error.rate_limited")
		return nil, nil, false
	}
	token := r.PathValue("token")
	if len(token) != 43 {
		s.errorPage(w, r, http.StatusNotFound, "otl.invalid")
		return nil, nil, false
	}
	l, err := get(secure.HashToken(token), time.Now())
	var c *store.Client
	if err == nil {
		c, err = s.svc.Store.GetClient(r.Context(), l.ClientID)
	}
	if err == nil {
		err = s.mayStillLink(r.Context(), l.CreatedBy, c)
	}
	if err == nil {
		var off bool
		if off, err = s.ownerOff(r.Context(), c); off {
			err = store.ErrNotFound
		}
	}
	// A failure is not a link that does not work: whoever has it would
	// give it up.
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, r, err)
		return nil, nil, false
	}
	if err != nil || !c.Enabled || c.Expired(time.Now()) {
		s.errorPage(w, r, http.StatusNotFound, "otl.invalid")
		return nil, nil, false
	}
	return l, c, true
}

// unusedLink finds a link that was not used yet.
func (s *Server) unusedLink(r *http.Request) func(string, time.Time) (*store.OneTimeLink, error) {
	return func(hash string, at time.Time) (*store.OneTimeLink, error) {
		return s.svc.Store.GetOneTimeLink(r.Context(), hash, at.Unix())
	}
}

// mayStillLink returns nil if the account id, which made a link to c, could
// make one now, and store.ErrNotFound if not: a link works only as long as
// whoever made it has access to the client.
func (s *Server) mayStillLink(ctx context.Context, id string, c *store.Client) error {
	u, err := s.svc.Store.GetUser(ctx, id)
	if err != nil {
		return err
	}
	groups, err := s.svc.Store.UserGroupIDs(ctx, u.ID)
	if err != nil {
		return err
	}
	if u.Disabled || !(rbac.Subject{UserID: u.ID, Role: u.Role, GroupIDs: groups}).CanOnClient(rbac.ClientsSecrets, c) {
		return store.ErrNotFound
	}
	return nil
}

func (s *Server) handleOTLPage(w http.ResponseWriter, r *http.Request) {
	l, c, ok := s.loadOTL(w, r, s.unusedLink(r))
	if !ok {
		return
	}
	configs, err := s.svc.ClientConfigs(r.Context(), c)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if len(configs) == 0 {
		s.errorPage(w, r, http.StatusNotFound, "otl.no_location")
		return
	}
	unlock := "" // where to unlock the client, if that is needed
	if a := s.access(r); a != nil && a.SignInHours(c) > 0 {
		unlock = s.unlockURL()
	}
	// Viewing the page does not consume the link (link previews would
	// otherwise burn it); only the POST actions do.
	page := "otl"
	if l.Kind == store.LinkSetup {
		page = "setup"
	}
	s.render(w, r, http.StatusOK, page, &Page{Title: "otl.title", Data: map[string]any{
		"Name": c.Name, "Managed": c.Managed(), "Expires": l.ExpiresAt, "Token": r.PathValue("token"),
		"Locations": otlLocations(configs), "UnlockURL": unlock,
		"HasKey": !c.KeyPending, "Placeholder": wg.PrivateKeyPlaceholder,
	}})
}

// setupConfig is a configuration as the setup page receives it: the browser
// puts the device's private key in the place of the placeholder.
type setupConfig struct {
	Name string `json:"name"` // of the location; "" when there is only one
	File string `json:"file"`
	Text string `json:"text"`
}

// handleOTLSetup registers the public key that the browser made for the
// device behind a setup link, and returns the configuration for it. The
// private key never leaves the browser; it is not even asked for here. The
// browser may ask again with the same key when it got no answer.
func (s *Server) handleOTLSetup(w http.ResponseWriter, r *http.Request) {
	l, c, ok := s.loadOTL(w, r, func(hash string, at time.Time) (*store.OneTimeLink, error) {
		return s.svc.Store.GetSetupLink(r.Context(), hash, at.Unix(), at.Add(-core.SetupAgain).Unix())
	})
	if !ok {
		return
	}
	configs, ok, err := s.svc.SetupClient(r.Context(), l, c, r.PostFormValue("public_key"), getRC(r).ip)
	var ve *core.ValidationError
	switch {
	case errors.As(err, &ve): // the link keeps working
		s.errorPage(w, r, http.StatusBadRequest, "flash.err_key_invalid")
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	case !ok:
		s.errorPage(w, r, http.StatusGone, "otl.invalid")
		return
	case len(configs) == 0:
		s.errorPage(w, r, http.StatusNotFound, "otl.no_location")
		return
	}
	out := make([]setupConfig, len(configs))
	lang := s.i18n.Resolve("", r)
	for i, lc := range configs {
		out[i] = setupConfig{File: lc.Filename, Text: lc.Text}
		if len(configs) > 1 {
			if out[i].Name = lc.Location.Name; out[i].Name == "" {
				out[i].Name = s.i18n.T(lang, "location.main")
			}
		}
	}
	writeJSON(w, map[string]any{"configs": out})
}

// otlQR is one QR code on the one-time link page; Named when the client
// has several locations.
type otlQR struct {
	Named bool
	Name  string // "" for an unnamed main server
	Image template.URL
}

// otlLocations names the locations of configs ("" for an unnamed main
// server), or none for one location.
func otlLocations(configs []core.LocationConfig) []string {
	if len(configs) < 2 {
		return nil
	}
	var out []string
	for _, lc := range configs {
		out = append(out, lc.Location.Name)
	}
	return out
}

// consumeOTL uses up the link and returns the client's configs at all its
// locations. A client without any keeps its link.
//
// prepare makes the answer from the configs before the link is used up: one
// that cannot be made must not cost the link. It returns the translation key
// of the reason then.
func (s *Server) consumeOTL(w http.ResponseWriter, r *http.Request, prepare func([]core.LocationConfig) (string, error)) (*store.Client, []core.LocationConfig, bool) {
	l, c, ok := s.loadOTL(w, r, s.unusedLink(r))
	if !ok {
		return nil, nil, false
	}
	if l.Kind != store.LinkConfig {
		s.errorPage(w, r, http.StatusNotFound, "otl.invalid")
		return nil, nil, false
	}
	configs, err := s.svc.ClientConfigs(r.Context(), c)
	if err != nil {
		s.serverError(w, r, err)
		return nil, nil, false
	}
	if len(configs) == 0 {
		s.errorPage(w, r, http.StatusNotFound, "otl.no_location")
		return nil, nil, false
	}
	if why, err := prepare(configs); err != nil {
		if why == "" {
			s.serverError(w, r, err)
		} else {
			s.errorPage(w, r, http.StatusRequestEntityTooLarge, why)
		}
		return nil, nil, false
	}
	details := "one-time link consumed"
	if len(configs) > 1 {
		details += fmt.Sprintf("; locations=%d", len(configs))
	}
	// Used up and recorded in one step: a use that cannot be recorded
	// fails, and the link keeps working.
	used, err := s.svc.ConsumeOneTimeLink(r.Context(), l.TokenHash, c, getRC(r).ip, details)
	if err != nil {
		s.serverError(w, r, err)
		return nil, nil, false
	}
	if !used {
		s.errorPage(w, r, http.StatusGone, "otl.invalid")
		return nil, nil, false
	}
	return c, configs, true
}

func (s *Server) handleOTLDownload(w http.ResponseWriter, r *http.Request) {
	var zipped []byte
	c, configs, ok := s.consumeOTL(w, r, func(configs []core.LocationConfig) (_ string, err error) {
		if len(configs) > 1 {
			zipped, err = zipConfigs(configs)
		}
		return "", err
	})
	if !ok {
		return
	}
	if len(configs) > 1 {
		writeZip(w, c, zipped)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, configs[0].Filename))
	_, _ = w.Write([]byte(configs[0].Text))
}

func (s *Server) handleOTLQR(w http.ResponseWriter, r *http.Request) {
	_, c, ok := s.loadOTL(w, r, s.unusedLink(r))
	if !ok {
		return
	}
	if !c.Managed() {
		s.errorPage(w, r, http.StatusBadRequest, "client.qr_unavailable")
		return
	}
	var codes []otlQR
	c, _, ok = s.consumeOTL(w, r, func(configs []core.LocationConfig) (string, error) {
		codes = nil
		for _, lc := range configs {
			png, err := configQR(lc.Text)
			if err != nil {
				return "client.qr_too_large", err
			}
			codes = append(codes, otlQR{
				Named: len(configs) > 1, Name: lc.Location.Name,
				Image: template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png)),
			})
		}
		return "", nil
	})
	if !ok {
		return
	}
	s.render(w, r, http.StatusOK, "otl", &Page{Title: "otl.title", Data: map[string]any{
		"Name": c.Name, "QRs": codes, "Used": true,
	}})
}

// ---- metrics ----

func (s *Server) metricsAuthorized(w http.ResponseWriter, r *http.Request) bool {
	if !s.cfg.Metrics.Enabled {
		http.NotFound(w, r)
		return false
	}
	if s.cfg.Metrics.AllowUnauthenticated && s.cfg.Metrics.Token == "" {
		return true
	}
	h := r.Header.Get("Authorization")
	token, ok := strings.CutPrefix(h, "Bearer ")
	// An empty configured token never matches (config validation also
	// refuses one unless allow_unauthenticated is set).
	if !ok || s.cfg.Metrics.Token == "" || !secure.Equal(token, s.cfg.Metrics.Token) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if s.metricsAuthorized(w, r) {
		s.metricsHandler.ServeHTTP(w, r)
	}
}

func (s *Server) handleMetricsJSON(w http.ResponseWriter, r *http.Request) {
	if !s.metricsAuthorized(w, r) {
		return
	}
	snap, err := s.metricsSrc.Build(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(snap)
}
